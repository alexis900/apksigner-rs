//! JAR v1 signing for `entry.jar` without `jarsigner`/`apksigner`.

use std::io::Write;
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

fn sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid("2.16.840.1.101.3.4.2.1"),
        parameters: Some(Any::null()),
    }
}

fn rsa_sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: oid("1.2.840.113549.1.1.11"),
        parameters: Some(Any::null()),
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
    let key = PrivateKey::from_pkcs8_pem(key_pem)
        .map_err(|error| JarSignError::Key(error.to_string()))?;
    let cert = Certificate::from_der(&pem_der(cert_pem, "CERTIFICATE")?)
        .map_err(|error| JarSignError::Key(error.to_string()))?;

    let manifest_entry = format!(
        "Name: {entry_name}\r\nSHA-256-Digest: {}\r\n\r\n",
        digest_base64(entry_bytes)
    );
    let manifest =
        format!("Manifest-Version: 1.0\r\nCreated-By: apksigner-rs\r\n\r\n{manifest_entry}");
    let sf = format!(
        "Signature-Version: 1.0\r\nCreated-By: apksigner-rs\r\nSHA-256-Digest-Manifest: {}\r\nSHA-256-Digest-Manifest-Main-Attributes: {}\r\n\r\n{manifest_entry}",
        digest_base64(manifest.as_bytes()),
        digest_base64(b"Manifest-Version: 1.0\r\nCreated-By: apksigner-rs\r\n\r\n"),
    );
    let signature = SigningKey::<Sha256>::new(key).sign(sf.as_bytes());
    let pkcs7 = pkcs7(sf.as_bytes(), &cert, signature.to_vec())?;

    let file = std::fs::File::create(out)?;
    let mut zip = zip::ZipWriter::new(file);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, bytes) in [
        ("META-INF/MANIFEST.MF".to_owned(), manifest.into_bytes()),
        (
            format!("META-INF/{}.SF", alias.to_uppercase()),
            sf.into_bytes(),
        ),
        (format!("META-INF/{}.RSA", alias.to_uppercase()), pkcs7),
        (entry_name.to_owned(), entry_bytes.to_vec()),
    ] {
        zip.start_file(name, options)?;
        zip.write_all(&bytes)?;
    }
    zip.finish()?;
    Ok(())
}

fn pkcs7(content: &[u8], cert: &Certificate, signature: Vec<u8>) -> Result<Vec<u8>, JarSignError> {
    let signer = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate.issuer.clone(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        }),
        digest_alg: sha256_alg(),
        signed_attrs: None,
        signature_algorithm: rsa_sha256_alg(),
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
