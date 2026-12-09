//! JAR v1 signing for `entry.jar` without `jarsigner`/`apksigner`.

use std::io::{Read, Write};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignatureValue,
    SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::oid::ObjectIdentifier;
use der::{Any, Decode};
use rsa::PrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::sha2::{Digest, Sha256};
use rsa::signature::{SignatureEncoding, Signer};
use thiserror::Error;
use x509_cert::Certificate;
use x509_cert::spki::AlgorithmIdentifierOwned;

#[derive(Debug, Error)]
pub enum JarSignError {
    #[error("invalid key or certificate: {0}")]
    Key(String),
    #[error("CMS error: {0}")]
    Cms(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
}

fn oid(value: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(value)
}

pub(crate) fn sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid("2.16.840.1.101.3.4.2.1"),
        parameters: Some(Any::null()),
    }
}

pub(crate) fn rsa_sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid("1.2.840.113549.1.1.11"),
        parameters: Some(Any::null()),
    }
}

pub(crate) fn ecdsa_sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid("1.2.840.10045.4.3.2"),
        parameters: None,
    }
}

fn digest_base64(bytes: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(bytes))
}

/// Signs a single-entry JAR (`entry.jar`) with RSA PKCS#1 v1.5 / SHA-256.
pub fn sign_jar_v1(
    entry_name: &str,
    entry_bytes: &[u8],
    key_pem: &str,
    cert_pem: &str,
    alias: &str,
    out: &Path,
) -> Result<(), JarSignError> {
    sign_entries_v1(
        &[(entry_name.to_owned(), entry_bytes.to_vec())],
        key_pem,
        cert_pem,
        alias,
        out,
    )
}

/// Adds JAR v1 signatures to every entry of an existing APK/ZIP.
pub fn sign_apk_v1(
    input: &Path,
    out: &Path,
    key_pem: &str,
    cert_pem: &str,
    alias: &str,
) -> Result<(), JarSignError> {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(input)?)?;
    let mut entries = Vec::new();
    for index in 0..archive.len() {
        let mut item = archive.by_index(index)?;
        let name = item.name()?.into_owned();
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("META-INF/")
            && (upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with("MANIFEST.MF"))
        {
            continue;
        }
        let mut data = Vec::new();
        item.read_to_end(&mut data)?;
        entries.push((name, data));
    }
    sign_entries_v1(&entries, key_pem, cert_pem, alias, out)
}

pub trait JarKey {
    fn cert_der(&self) -> &[u8];
    fn sign_sha256(&self, data: &[u8]) -> Result<Vec<u8>, JarSignError>;
    fn signature_algorithm(&self) -> AlgorithmIdentifierOwned {
        rsa_sha256_alg()
    }
    fn signature_block_extension(&self) -> &'static str {
        "RSA"
    }
}

struct PemKey {
    key: PrivateKey,
    cert_der: Vec<u8>,
}

impl JarKey for PemKey {
    fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn sign_sha256(&self, data: &[u8]) -> Result<Vec<u8>, JarSignError> {
        Ok(SigningKey::<Sha256>::new(self.key.clone())
            .sign(data)
            .to_vec())
    }
}

pub fn sign_entries_v1(
    entries: &[(String, Vec<u8>)],
    key_pem: &str,
    cert_pem: &str,
    alias: &str,
    out: &Path,
) -> Result<(), JarSignError> {
    let key = PrivateKey::from_pkcs8_pem(key_pem)
        .map_err(|error| JarSignError::Key(error.to_string()))?;
    let cert_der = pem_der(cert_pem, "CERTIFICATE")?;
    sign_entries_v1_with_key(entries, &PemKey { key, cert_der }, alias, out)
}

pub fn sign_jar_v1_with_key(
    entry_name: &str,
    entry_bytes: &[u8],
    key: &dyn JarKey,
    alias: &str,
    out: &Path,
) -> Result<(), JarSignError> {
    sign_entries_v1_with_key(
        &[(entry_name.to_owned(), entry_bytes.to_vec())],
        key,
        alias,
        out,
    )
}

pub fn sign_entries_v1_with_key(
    entries: &[(String, Vec<u8>)],
    key: &dyn JarKey,
    alias: &str,
    out: &Path,
) -> Result<(), JarSignError> {
    let cert = Certificate::from_der(key.cert_der())
        .map_err(|error| JarSignError::Key(error.to_string()))?;

    let mut main_attributes = attribute("Manifest-Version", "1.0");
    main_attributes.push_str(&attribute("Created-By", "apksigner-rs"));
    main_attributes.push('\r');
    main_attributes.push('\n');
    let mut manifest = main_attributes.clone();
    let mut sf_sections = String::new();
    for (name, data) in entries {
        let section = format!(
            "{}{}\r\n",
            attribute("Name", name),
            attribute("SHA-256-Digest", &digest_base64(data))
        );
        manifest.push_str(&section);
        sf_sections.push_str(&attribute("Name", name));
        sf_sections.push_str(&attribute(
            "SHA-256-Digest",
            &digest_base64(section.as_bytes()),
        ));
        sf_sections.push_str("\r\n");
    }
    let mut sf = attribute("Signature-Version", "1.0");
    sf.push_str(&attribute("Created-By", "apksigner-rs"));
    sf.push_str(&attribute(
        "SHA-256-Digest-Manifest",
        &digest_base64(manifest.as_bytes()),
    ));
    sf.push_str(&attribute(
        "SHA-256-Digest-Manifest-Main-Attributes",
        &digest_base64(main_attributes.as_bytes()),
    ));
    sf.push('\r');
    sf.push('\n');
    sf.push_str(&sf_sections);

    let signature = key.sign_sha256(sf.as_bytes())?;
    let pkcs7 = pkcs7(sf.as_bytes(), &cert, signature, key.signature_algorithm())?;

    let file = std::fs::File::create(out)?;
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in [
        ("META-INF/MANIFEST.MF".to_owned(), manifest.into_bytes()),
        (
            format!("META-INF/{}.SF", alias.to_uppercase()),
            sf.into_bytes(),
        ),
        (
            format!(
                "META-INF/{}.{}",
                alias.to_uppercase(),
                key.signature_block_extension()
            ),
            pkcs7,
        ),
    ] {
        zip.start_file(name, options)?;
        zip.write_all(&bytes)?;
    }
    for (name, bytes) in entries {
        zip.start_file(name, options)?;
        zip.write_all(bytes)?;
    }
    zip.finish()?;
    Ok(())
}

fn attribute(name: &str, value: &str) -> String {
    let mut line = format!("{name}: {value}");
    let mut out = String::new();
    let mut first = true;
    loop {
        let max = if first { 72 } else { 71 };
        if line.len() <= max {
            if !first {
                out.push(' ');
            }
            out.push_str(&line);
            out.push_str("\r\n");
            break;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&line[..max]);
        out.push_str("\r\n");
        line = line[max..].to_owned();
        first = false;
    }
    out
}

fn pkcs7(
    content: &[u8],
    cert: &Certificate,
    signature: Vec<u8>,
    signature_algorithm: AlgorithmIdentifierOwned,
) -> Result<Vec<u8>, JarSignError> {
    let signer = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate.issuer.clone(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        }),
        digest_alg: sha256_alg(),
        signed_attrs: None,
        signature_algorithm,
        signature: SignatureValue::new(signature.clone())
            .map_err(|error| JarSignError::Cms(error.to_string()))?,
        unsigned_attrs: None,
    };
    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![sha256_alg()])
            .map_err(|error| JarSignError::Cms(error.to_string()))?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: oid("1.2.840.113549.1.7.1"),
            econtent: None,
        },
        certificates: Some(
            CertificateSet::try_from(vec![CertificateChoices::Certificate(cert.clone())])
                .map_err(|error| JarSignError::Cms(error.to_string()))?,
        ),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![signer])
            .map_err(|error| JarSignError::Cms(error.to_string()))?,
    };
    let content_info = ContentInfo {
        content_type: oid("1.2.840.113549.1.7.2"),
        content: Any::encode_from(&signed_data)
            .map_err(|error| JarSignError::Cms(error.to_string()))?,
    };
    let _ = content;
    der::Encode::to_der(&content_info).map_err(|error| JarSignError::Cms(error.to_string()))
}

fn pem_der(pem: &str, label: &str) -> Result<Vec<u8>, JarSignError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| JarSignError::Key(format!("missing {label} PEM")))?;
    let rest = &pem[start + begin.len()..];
    let end = rest
        .find(&end)
        .ok_or_else(|| JarSignError::Key(format!("missing {label} PEM end")))?;
    <base64::engine::general_purpose::GeneralPurpose as base64::Engine>::decode(
        &STANDARD,
        rest[..end].split_whitespace().collect::<String>(),
    )
    .map_err(|error| JarSignError::Key(error.to_string()))
}

impl From<der::Error> for JarSignError {
    fn from(error: der::Error) -> Self {
        Self::Cms(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pem_parser_rejects_missing_label() {
        assert!(super::pem_der("no pem", "CERTIFICATE").is_err());
    }
}
