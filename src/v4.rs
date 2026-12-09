//! APK Signature Scheme v4 (`.idsig`) writer.

use std::path::Path;

use der::{Decode, Encode};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::sha2::{Digest, Sha256};
use rsa::signature::{SignatureEncoding, Signer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum V4Error {
    #[error("v4 signing error: {0}")]
    Invalid(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

const BLOCK_SIZE: usize = 4096;
const HASH_ALGORITHM_SHA256: i32 = 1;
const LOG2_BLOCK_SIZE: u8 = 12;
const RSA_PKCS1_V1_5_SHA256: i32 = 0x0103;

/// fs-verity tree and root hash over the whole APK.
pub fn verity_tree(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut levels: Vec<Vec<u8>> = Vec::new();
    let mut current = data.to_vec();
    while current.len() > BLOCK_SIZE {
        let mut hashes = Vec::new();
        for chunk in current.chunks(BLOCK_SIZE) {
            let mut block = chunk.to_vec();
            block.resize(BLOCK_SIZE, 0);
            hashes.extend_from_slice(&Sha256::digest(&block));
        }
        levels.push(hashes.clone());
        current = hashes;
    }
    let mut root_input = current;
    root_input.resize(BLOCK_SIZE, 0);
    let root = Sha256::digest(&root_input).to_vec();
    (root, levels.concat())
}

fn sized(value: &[u8]) -> Vec<u8> {
    let mut output = (value.len() as i32).to_le_bytes().to_vec();
    output.extend_from_slice(value);
    output
}

fn push_sized(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&sized(value));
}

/// Writes `<apk>.idsig` for an RSA PKCS#8 PEM key and matching certificate.
pub fn sign_apk_v4(apk: &Path, idsig: &Path, key_pem: &str, cert_pem: &str) -> Result<(), V4Error> {
    let bytes = std::fs::read(apk)?;
    let signature =
        crate::verify_apk_signature(apk).map_err(|error| V4Error::Invalid(error.to_string()))?;
    let key = rsa::PrivateKey::from_pkcs8_pem(key_pem)
        .map_err(|error| V4Error::Invalid(format!("RSA key: {error}")))?;
    let cert_der = pem_der(cert_pem)?;
    let certificate = x509_cert::Certificate::from_der(&cert_der)
        .map_err(|error| V4Error::Invalid(format!("certificate: {error}")))?;
    let spki = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|error| V4Error::Invalid(format!("public key: {error}")))?;

    let (root_hash, tree) = verity_tree(&bytes);
    let mut hashing_info = Vec::new();
    hashing_info.extend_from_slice(&HASH_ALGORITHM_SHA256.to_le_bytes());
    hashing_info.push(LOG2_BLOCK_SIZE);
    push_sized(&mut hashing_info, &[]);
    push_sized(&mut hashing_info, &root_hash);

    let file_size = bytes.len() as i64;
    let mut signed = Vec::new();
    let size_placeholder = 0u32.to_le_bytes();
    signed.extend_from_slice(&size_placeholder);
    signed.extend_from_slice(&file_size.to_le_bytes());
    signed.extend_from_slice(&HASH_ALGORITHM_SHA256.to_le_bytes());
    signed.push(LOG2_BLOCK_SIZE);
    push_sized(&mut signed, &[]);
    push_sized(&mut signed, &root_hash);
    push_sized(&mut signed, &signature.content_digest_sha256);
    push_sized(&mut signed, &cert_der);
    push_sized(&mut signed, &[]);
    let size = (signed.len() as u32).to_le_bytes();
    signed[..4].copy_from_slice(&size);

    let signer = SigningKey::<Sha256>::new_unprefixed(key);
    let v4_signature = signer.sign(&signed).to_bytes().to_vec();

    let mut signing_info = Vec::new();
    push_sized(&mut signing_info, &signature.content_digest_sha256);
    push_sized(&mut signing_info, &cert_der);
    push_sized(&mut signing_info, &[]);
    push_sized(&mut signing_info, &spki);
    signing_info.extend_from_slice(&RSA_PKCS1_V1_5_SHA256.to_le_bytes());
    push_sized(&mut signing_info, &v4_signature);

    let mut output = Vec::new();
    output.extend_from_slice(&2i32.to_le_bytes());
    push_sized(&mut output, &hashing_info);
    push_sized(&mut output, &signing_info);
    push_sized(&mut output, &tree);
    std::fs::write(idsig, output)?;
    Ok(())
}

fn pem_der(pem: &str) -> Result<Vec<u8>, V4Error> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .map_err(|error| V4Error::Invalid(format!("PEM: {error}")))
}
