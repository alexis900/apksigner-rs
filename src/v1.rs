//! Native JAR/APK Signature Scheme v1 verification.

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::asn1::OctetString;
use der::{Decode, Encode};
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::DecodePublicKey as _;
use rsa::sha2::{Digest, Sha256, Sha512};
use rsa::signature::Verifier;
use sha1_11::Sha1;
use x509_cert::Certificate;

use crate::{NativeSignature, SignatureError};

const MANIFEST: &str = "META-INF/MANIFEST.MF";
const MESSAGE_DIGEST_OID: &str = "1.2.840.113549.1.9.4";

fn invalid(message: impl Into<String>) -> SignatureError {
    SignatureError::Invalid(message.into())
}

/// Verifies the v1 (JAR) signature of an APK.
pub fn verify_apk_v1(path: &Path) -> Result<NativeSignature, SignatureError> {
    let bytes = std::fs::read(path)?;
    verify_apk_v1_bytes(&bytes)
}

/// Verifies the v1 (JAR) signature from in-memory APK bytes.
pub fn verify_apk_v1_bytes(bytes: &[u8]) -> Result<NativeSignature, SignatureError> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|error| invalid(error.to_string()))?;
    let mut entries = BTreeMap::new();
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|error| invalid(error.to_string()))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry
            .name()
            .map_err(|error| invalid(error.to_string()))?
            .into_owned();
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut data)?;
        entries.insert(name, data);
    }
    let manifest = entries
        .get(MANIFEST)
        .ok_or_else(|| invalid("APK has no META-INF/MANIFEST.MF"))?
        .clone();
    let (sf_name, block_name) = entries
        .keys()
        .find_map(|name| {
            let upper = name.to_ascii_uppercase();
            if !upper.starts_with("META-INF/") || !upper.ends_with(".SF") {
                return None;
            }
            let stem = &name[..name.len() - 3];
            let candidate = format!("{stem}.RSA");
            entries
                .contains_key(&candidate)
                .then(|| (name.clone(), candidate))
        })
        .ok_or_else(|| invalid("APK has no v1 signature block"))?;
    let sf = &entries[&sf_name];
    let block = &entries[&block_name];

    let content = ContentInfo::from_der(block)
        .map_err(|error| invalid(format!("invalid PKCS#7: {error}")))?;
    let signed: SignedData = content
        .content
        .decode_as()
        .map_err(|error| invalid(format!("invalid SignedData: {error}")))?;
    let certificate = first_certificate(&signed)?;
    let signer = signed
        .signer_infos
        .0
        .iter()
        .next()
        .ok_or_else(|| invalid("PKCS#7 has no signer"))?;
    let digest_oid = signer.digest_alg.oid.to_string();
    let digest = digest_bytes(&digest_oid, sf)?;
    let signed_bytes = if let Some(signed_attrs) = signer.signed_attrs.as_ref() {
        let mut message_digest = None;
        for attribute in signed_attrs.iter() {
            if attribute.oid.to_string() == MESSAGE_DIGEST_OID {
                if let Some(value) = attribute.values.iter().next() {
                    message_digest = value
                        .decode_as::<OctetString>()
                        .ok()
                        .map(|value| value.as_bytes().to_vec());
                }
            }
        }
        let message_digest =
            message_digest.ok_or_else(|| invalid("PKCS#7 has no messageDigest"))?;
        if message_digest != digest {
            return Err(invalid("PKCS#7 messageDigest does not match .SF"));
        }
        signed_attrs
            .to_der()
            .map_err(|error| invalid(error.to_string()))?
    } else {
        sf.to_vec()
    };
    rsa_verify(
        &certificate,
        &signed_bytes,
        &signer.signature.as_bytes().to_vec(),
        &digest_oid,
    )?;

    verify_manifest_digest(&manifest, &sf, &digest_oid)?;
    verify_manifest_entries(&manifest, &entries, &digest_oid)?;

    let cert_der = certificate
        .to_der()
        .map_err(|error| invalid(error.to_string()))?;
    let signer_sha256 = Sha256::digest(&cert_der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(NativeSignature {
        signer_sha256,
        signer_certificate: cert_der,
        content_digest_sha256: Vec::new(),
        schemes: vec!["v1".to_owned()],
        has_multiple_signers: false,
    })
}

fn first_certificate(signed: &SignedData) -> Result<Certificate, SignatureError> {
    let certificates = signed
        .certificates
        .as_ref()
        .ok_or_else(|| invalid("PKCS#7 has no certificates"))?;
    for choice in certificates.0.as_slice() {
        if let CertificateChoices::Certificate(certificate) = choice {
            return Ok(certificate.clone());
        }
    }
    Err(invalid("PKCS#7 has no X.509 certificate"))
}

fn digest_bytes(oid: &str, data: &[u8]) -> Result<Vec<u8>, SignatureError> {
    match oid {
        "2.16.840.1.101.3.4.2.1" => Ok(Sha256::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.3" => Ok(Sha512::digest(data).to_vec()),
        "1.3.14.3.2.26" => Ok(Sha1::digest(data).to_vec()),
        _other => Err(SignatureError::Unsupported(0)),
    }
}

fn rsa_verify(
    certificate: &Certificate,
    data: &[u8],
    signature: &[u8],
    digest_oid: &str,
) -> Result<(), SignatureError> {
    let spki = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|error| invalid(error.to_string()))?;
    let key = RsaPublicKey::from_public_key_der(&spki)
        .map_err(|error| invalid(format!("not an RSA key: {error}")))?;
    let signature = RsaSignature::try_from(signature)
        .map_err(|error| invalid(format!("invalid RSA signature: {error}")))?;
    match digest_oid {
        "2.16.840.1.101.3.4.2.1" => RsaVerifyingKey::<Sha256>::new(key)
            .verify(data, &signature)
            .map_err(|error| invalid(format!("v1 signature: {error}"))),
        "2.16.840.1.101.3.4.2.3" => RsaVerifyingKey::<Sha512>::new(key)
            .verify(data, &signature)
            .map_err(|error| invalid(format!("v1 signature: {error}"))),
        "1.3.14.3.2.26" => RsaVerifyingKey::<Sha1>::new(key)
            .verify(data, &signature)
            .map_err(|error| invalid(format!("v1 signature: {error}"))),
        _ => Err(SignatureError::Unsupported(0)),
    }
}

fn digest_name(oid: &str) -> Option<&'static str> {
    match oid {
        "2.16.840.1.101.3.4.2.1" => Some("SHA-256"),
        "2.16.840.1.101.3.4.2.3" => Some("SHA-512"),
        "1.3.14.3.2.26" => Some("SHA-1"),
        _ => None,
    }
}

fn attributes(section: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in section.lines() {
        if line.starts_with(' ') {
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            map.insert(key.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    map
}

fn sections(manifest: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(manifest);
    text.split("\r\n\r\n")
        .flat_map(|part| part.split("\n\n"))
        .map(|section| {
            let name = section
                .lines()
                .find_map(|line| line.strip_prefix("Name: "))
                .unwrap_or_default()
                .trim()
                .to_owned();
            (name, section.to_owned())
        })
        .collect()
}

fn verify_manifest_digest(
    manifest: &[u8],
    sf: &[u8],
    digest_oid: &str,
) -> Result<(), SignatureError> {
    let name = digest_name(digest_oid).ok_or(SignatureError::Unsupported(0))?;
    let sf_text = String::from_utf8_lossy(sf);
    let main = sf_text.split("\r\n\r\n").next().unwrap_or(&sf_text);
    let attrs = attributes(main);
    let key = format!("{}-digest-manifest", name.to_ascii_lowercase());
    let value = attrs
        .get(&key)
        .ok_or_else(|| invalid(format!("SF has no {name}-Digest-Manifest")))?;
    let expected = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|error| invalid(format!("bad manifest digest: {error}")))?;
    if digest_bytes(digest_oid, manifest)? != expected {
        return Err(invalid("manifest digest does not match"));
    }
    Ok(())
}

fn verify_manifest_entries(
    manifest: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
    digest_oid: &str,
) -> Result<(), SignatureError> {
    let name = digest_name(digest_oid).ok_or(SignatureError::Unsupported(0))?;
    let key = format!("{}-digest", name.to_ascii_lowercase());
    for (entry_name, section) in sections(manifest) {
        if entry_name.is_empty() || entry_name.starts_with("META-INF/") {
            continue;
        }
        let attrs = attributes(&section);
        let Some(value) = attrs.get(&key) else {
            return Err(invalid(format!("{entry_name} has no {name}-Digest")));
        };
        let expected = base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|error| invalid(format!("bad digest for {entry_name}: {error}")))?;
        let data = entries
            .get(&entry_name)
            .ok_or_else(|| invalid(format!("manifest entry {entry_name} is missing")))?;
        if digest_bytes(digest_oid, data)? != expected {
            return Err(invalid(format!("digest mismatch for {entry_name}")));
        }
    }
    Ok(())
}
