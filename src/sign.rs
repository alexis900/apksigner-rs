//! APK v2/v3 signing with RSA PKCS#1 v1.5 or ECDSA P-256, SHA-256.
//!
//! The signer rewrites the ZIP without inherited v1 signature files, computes
//! the content digest, builds v2 and v3 signers and inserts the APK Signing
//! Block before the central directory.

use std::io::{Cursor, Read, Write};
use std::path::Path;

use base64::Engine;
use rsa::PrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rsa::sha2::{Digest, Sha256, Sha512};
use rsa::signature::{SignatureEncoding, Signer};
use thiserror::Error;

const V2_BLOCK_ID: u32 = 0x7109_871a;
const V3_BLOCK_ID: u32 = 0xf053_68c0;
const SIG_ALG_RSA_SHA256: u32 = 0x0103;
const SIG_ALG_ECDSA_SHA256: u32 = 0x0201;
const SIG_ALG_ECDSA_SHA512: u32 = 0x0202;
const CHUNK_SIZE: usize = 1024 * 1024;
const MAGIC: &[u8; 16] = b"APK Sig Block 42";

#[derive(Debug, Error)]
pub enum SignError {
    #[error("invalid key or certificate: {0}")]
    Key(String),
    #[error("invalid APK: {0}")]
    Invalid(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
}

/// Key used to sign the APK Signature Scheme v2/v3 blocks.
///
/// Implementations can be backed by a PEM key, a PKCS#11 HSM or any other
/// source that exposes the SubjectPublicKeyInfo and can sign SHA-256 data.
pub trait ApkSigner {
    /// APK signature algorithm id (`0x0103` RSA, `0x0201` ECDSA P-256).
    fn signature_algorithm(&self) -> u32;
    /// DER-encoded SubjectPublicKeyInfo.
    fn public_key_der(&self) -> &[u8];
    /// Signs `data` with the algorithm's hash (SHA-256 for both supported ids).
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignError>;
}

pub struct RsaPemSigner {
    signing: SigningKey<Sha256>,
    public_key: Vec<u8>,
}

impl RsaPemSigner {
    pub fn from_pem(key_pem: &str) -> Result<Self, SignError> {
        let key = PrivateKey::from_pkcs8_pem(key_pem)
            .map_err(|error| SignError::Key(error.to_string()))?;
        let public_key = key
            .to_public_key()
            .to_public_key_der()
            .map_err(|error| SignError::Key(error.to_string()))?
            .as_bytes()
            .to_vec();
        Ok(Self {
            signing: SigningKey::<Sha256>::new(key),
            public_key,
        })
    }
}

impl ApkSigner for RsaPemSigner {
    fn signature_algorithm(&self) -> u32 {
        SIG_ALG_RSA_SHA256
    }

    fn public_key_der(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignError> {
        Ok(self.signing.sign(data).to_vec())
    }
}

pub enum EcdsaPemSigner {
    P256(p256::ecdsa::SigningKey, Vec<u8>),
    P384(p384::ecdsa::SigningKey, Vec<u8>),
    P521(p521::ecdsa::SigningKey, Vec<u8>),
}

impl EcdsaPemSigner {
    pub fn from_pem(key_pem: &str) -> Result<Self, SignError> {
        if let Ok(signing) =
            <p256::ecdsa::SigningKey as p256::pkcs8::DecodePrivateKey>::from_pkcs8_pem(key_pem)
        {
            let public_key =
                <p256::ecdsa::VerifyingKey as p256::pkcs8::EncodePublicKey>::to_public_key_der(
                    signing.verifying_key(),
                )
                .map_err(|error| SignError::Key(error.to_string()))?
                .as_bytes()
                .to_vec();
            return Ok(Self::P256(signing, public_key));
        }
        if let Ok(signing) =
            <p384::ecdsa::SigningKey as p384::pkcs8::DecodePrivateKey>::from_pkcs8_pem(key_pem)
        {
            let public_key =
                <p384::ecdsa::VerifyingKey as p384::pkcs8::EncodePublicKey>::to_public_key_der(
                    signing.verifying_key(),
                )
                .map_err(|error| SignError::Key(error.to_string()))?
                .as_bytes()
                .to_vec();
            return Ok(Self::P384(signing, public_key));
        }
        let secret = <p521::SecretKey as p521::pkcs8::DecodePrivateKey>::from_pkcs8_pem(key_pem)
            .map_err(|error| SignError::Key(error.to_string()))?;
        let public = p521::PublicKey::from_secret_scalar(&secret.to_nonzero_scalar());
        let public_key =
            <p521::PublicKey as p521::pkcs8::EncodePublicKey>::to_public_key_der(&public)
                .map_err(|error| SignError::Key(error.to_string()))?
                .as_bytes()
                .to_vec();
        let signing = p521::ecdsa::SigningKey::from_slice(&secret.to_bytes())
            .map_err(|error| SignError::Key(error.to_string()))?;
        Ok(Self::P521(signing, public_key))
    }
}

impl ApkSigner for EcdsaPemSigner {
    fn signature_algorithm(&self) -> u32 {
        match self {
            Self::P256(..) => SIG_ALG_ECDSA_SHA256,
            Self::P384(..) | Self::P521(..) => SIG_ALG_ECDSA_SHA512,
        }
    }

    fn public_key_der(&self) -> &[u8] {
        match self {
            Self::P256(_, public_key) | Self::P384(_, public_key) | Self::P521(_, public_key) => {
                public_key
            }
        }
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignError> {
        match self {
            Self::P256(signing, _) => {
                use p256::ecdsa::signature::hazmat::PrehashSigner as _;
                let signature: p256::ecdsa::Signature = signing
                    .sign_prehash(&Sha256::digest(data))
                    .map_err(|error| SignError::Key(error.to_string()))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            Self::P384(signing, _) => {
                use p384::ecdsa::signature::hazmat::PrehashSigner as _;
                let signature: p384::ecdsa::Signature = signing
                    .sign_prehash(&Sha512::digest(data))
                    .map_err(|error| SignError::Key(error.to_string()))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            Self::P521(signing, _) => {
                use p521::ecdsa::signature::hazmat::PrehashSigner as _;
                let signature: p521::ecdsa::Signature = signing
                    .sign_prehash(&Sha512::digest(data))
                    .map_err(|error| SignError::Key(error.to_string()))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
        }
    }
}

/// Signs an APK with APK Signature Scheme v2 and v3, replacing v1 signatures.
pub fn sign_apk_v2_v3(
    input: &Path,
    output: &Path,
    key_pem: &str,
    cert_pem: &str,
    min_sdk: u32,
) -> Result<(), SignError> {
    sign_apk_internal(input, output, key_pem, cert_pem, min_sdk, true)
}

/// Signs an APK with v1 (JAR), v2 and v3.
pub fn sign_apk_v1_v2_v3(
    input: &Path,
    output: &Path,
    key_pem: &str,
    cert_pem: &str,
    alias: &str,
    min_sdk: u32,
) -> Result<(), SignError> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let temp = std::env::temp_dir().join(format!(
        "apksigner-rs-v1-{}-{nanos}.apk",
        std::process::id()
    ));
    crate::jar::sign_apk_v1(input, &temp, key_pem, cert_pem, alias)
        .map_err(|error| SignError::Key(error.to_string()))?;
    let result = sign_apk_internal(&temp, output, key_pem, cert_pem, min_sdk, false);
    let _ = std::fs::remove_file(&temp);
    result
}

/// Signs an APK with v2/v3 using an arbitrary [`ApkSigner`].
///
/// `cert_der` is the signer certificate that matches the signer's public key.
pub fn sign_apk_v2_v3_with_signer(
    input: &Path,
    output: &Path,
    signer: &dyn ApkSigner,
    cert_der: &[u8],
    min_sdk: u32,
) -> Result<(), SignError> {
    sign_apk_internal_with_signer(input, output, signer, cert_der, min_sdk, true)
}

fn sign_apk_internal(
    input: &Path,
    output: &Path,
    key_pem: &str,
    cert_pem: &str,
    min_sdk: u32,
    strip_v1: bool,
) -> Result<(), SignError> {
    let signer = RsaPemSigner::from_pem(key_pem)?;
    let cert = pem_der(cert_pem, "CERTIFICATE")?;
    sign_apk_internal_with_signer(input, output, &signer, &cert, min_sdk, strip_v1)
}

fn sign_apk_internal_with_signer(
    input: &Path,
    output: &Path,
    signer: &dyn ApkSigner,
    cert: &[u8],
    min_sdk: u32,
    strip_v1: bool,
) -> Result<(), SignError> {
    let input_bytes = std::fs::read(input)?;
    let unsigned = if strip_v1 {
        strip_v1_signatures(&input_bytes)?
    } else {
        input_bytes
    };
    let (cd_offset, eocd_offset) = zip_offsets(&unsigned)?;

    let entries = &unsigned[..cd_offset];
    let central_directory = &unsigned[cd_offset..eocd_offset];
    let mut signed_eocd = unsigned[eocd_offset..].to_vec();
    signed_eocd[16..20].copy_from_slice(&(cd_offset as u32).to_le_bytes());
    let sections = [entries, central_directory, signed_eocd.as_slice()];
    let digest = if signer.signature_algorithm() == SIG_ALG_ECDSA_SHA512 {
        chunked_digest::<Sha512>(&sections)
    } else {
        chunked_digest::<Sha256>(&sections)
    };

    let v2 = v2_value(signer, cert, &digest)?;
    let v3 = v3_value(signer, cert, &digest, min_sdk)?;
    let pairs = [pair(V2_BLOCK_ID, &v2), pair(V3_BLOCK_ID, &v3)].concat();
    let block = signing_block(&pairs);

    let mut out = Vec::with_capacity(unsigned.len() + block.len());
    out.extend_from_slice(entries);
    out.extend_from_slice(&block);
    out.extend_from_slice(central_directory);
    let mut final_eocd = signed_eocd;
    final_eocd[16..20].copy_from_slice(&((cd_offset + block.len()) as u32).to_le_bytes());
    out.extend_from_slice(&final_eocd);
    std::fs::write(output, out)?;
    Ok(())
}

fn strip_v1_signatures(bytes: &[u8]) -> Result<Vec<u8>, SignError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
    let output = Cursor::new(Vec::new());
    let mut zip = zip::ZipWriter::new(output);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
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
        zip.start_file(name, options)?;
        let mut data = Vec::new();
        item.read_to_end(&mut data)?;
        zip.write_all(&data)?;
    }
    Ok(zip.finish()?.into_inner())
}

fn zip_offsets(bytes: &[u8]) -> Result<(usize, usize), SignError> {
    let start = bytes.len().saturating_sub(65_557);
    for index in (start..bytes.len().saturating_sub(21)).rev() {
        if bytes[index..index + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let cd_size = u32_at(bytes, index + 12)? as usize;
            let cd_offset = u32_at(bytes, index + 16)? as usize;
            if cd_offset.checked_add(cd_size) != Some(index) {
                return Err(SignError::Invalid(
                    "central directory does not end at EOCD".to_owned(),
                ));
            }
            return Ok((cd_offset, index));
        }
    }
    Err(SignError::Invalid("EOCD not found".to_owned()))
}

fn v2_value(signer: &dyn ApkSigner, cert: &[u8], digest: &[u8]) -> Result<Vec<u8>, SignError> {
    let algorithm = signer.signature_algorithm();
    let signed_data = signed_data(cert, digest, algorithm, None)?;
    Ok(signers_value(signer_value(
        signer,
        &signed_data,
        algorithm,
        None,
    )?))
}

fn v3_value(
    signer: &dyn ApkSigner,
    cert: &[u8],
    digest: &[u8],
    min_sdk: u32,
) -> Result<Vec<u8>, SignError> {
    let algorithm = signer.signature_algorithm();
    let signed_data = signed_data(cert, digest, algorithm, Some((min_sdk, i32::MAX as u32)))?;
    Ok(signers_value(signer_value(
        signer,
        &signed_data,
        algorithm,
        Some((min_sdk, i32::MAX as u32)),
    )?))
}

fn signers_value(signer: Vec<u8>) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    value.extend_from_slice(&signer);
    value
}

fn signed_data(
    cert: &[u8],
    digest: &[u8],
    algorithm: u32,
    sdk: Option<(u32, u32)>,
) -> Result<Vec<u8>, SignError> {
    let mut digests = Vec::new();
    let mut item = Vec::new();
    item.extend_from_slice(&algorithm.to_le_bytes());
    item.extend_from_slice(&(digest.len() as u32).to_le_bytes());
    item.extend_from_slice(digest);
    digests.extend_from_slice(&(item.len() as u32).to_le_bytes());
    digests.extend_from_slice(&item);

    let mut certificates = Vec::new();
    certificates.extend_from_slice(&(cert.len() as u32).to_le_bytes());
    certificates.extend_from_slice(cert);

    let mut out = Vec::new();
    out.extend_from_slice(&(digests.len() as u32).to_le_bytes());
    out.extend_from_slice(&digests);
    out.extend_from_slice(&(certificates.len() as u32).to_le_bytes());
    out.extend_from_slice(&certificates);
    if let Some((min, max)) = sdk {
        out.extend_from_slice(&min.to_le_bytes());
        out.extend_from_slice(&max.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // additional attributes
    Ok(out)
}

fn signer_value(
    signer: &dyn ApkSigner,
    signed_data: &[u8],
    algorithm: u32,
    sdk: Option<(u32, u32)>,
) -> Result<Vec<u8>, SignError> {
    let signature = signer.sign(signed_data)?;
    let public_key = signer.public_key_der();
    let mut signatures = Vec::new();
    let mut item = Vec::new();
    item.extend_from_slice(&algorithm.to_le_bytes());
    item.extend_from_slice(&(signature.len() as u32).to_le_bytes());
    item.extend_from_slice(&signature);
    signatures.extend_from_slice(&(item.len() as u32).to_le_bytes());
    signatures.extend_from_slice(&item);

    let mut signer = Vec::new();
    signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
    signer.extend_from_slice(signed_data);
    if let Some((min, max)) = sdk {
        signer.extend_from_slice(&min.to_le_bytes());
        signer.extend_from_slice(&max.to_le_bytes());
    }
    signer.extend_from_slice(&(signatures.len() as u32).to_le_bytes());
    signer.extend_from_slice(&signatures);
    signer.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
    signer.extend_from_slice(public_key);

    let mut value = Vec::new();
    value.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    value.extend_from_slice(&signer);
    Ok(value)
}

fn pair(id: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((value.len() as u64 + 4).to_le_bytes()));
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(value);
    out
}

fn signing_block(pairs: &[u8]) -> Vec<u8> {
    let size = (pairs.len() + 24) as u64;
    let mut out = Vec::new();
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(pairs);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(MAGIC);
    out
}

fn chunked_digest<D: Digest + Default>(sections: &[&[u8]]) -> Vec<u8> {
    let chunks: Vec<Vec<u8>> = sections
        .iter()
        .flat_map(|section| section.chunks(CHUNK_SIZE))
        .map(|chunk| {
            let mut hasher = D::default();
            hasher.update([0xa5]);
            hasher.update((chunk.len() as u32).to_le_bytes());
            hasher.update(chunk);
            hasher.finalize().to_vec()
        })
        .collect();
    let mut digest = D::default();
    digest.update([0x5a]);
    digest.update((chunks.len() as u32).to_le_bytes());
    for chunk in chunks {
        digest.update(chunk);
    }
    digest.finalize().to_vec()
}

fn pem_der(pem: &str, label: &str) -> Result<Vec<u8>, SignError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| SignError::Key(format!("missing {label} PEM")))?;
    let rest = &pem[start + begin.len()..];
    let end = rest
        .find(&end)
        .ok_or_else(|| SignError::Key(format!("missing {label} PEM end")))?;
    base64::engine::general_purpose::STANDARD
        .decode(rest[..end].split_whitespace().collect::<String>())
        .map_err(|error| SignError::Key(error.to_string()))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, SignError> {
    bytes
        .get(offset..offset + 4)
        .map(|value| u32::from_le_bytes(value.try_into().unwrap_or_default()))
        .ok_or_else(|| SignError::Invalid("truncated APK".to_owned()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn signing_block_has_magic() {
        let block = super::signing_block(&super::pair(super::V2_BLOCK_ID, b"x"));
        assert!(block.ends_with(super::MAGIC));
    }
}
