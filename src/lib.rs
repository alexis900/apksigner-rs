//! `apksigner-rs`: native APK Signature Scheme v2/v3 verification in Rust.
//!
//! This crate does not execute `apksigner`. It parses the APK Signing Block,
//! verifies the signer signature and recomputes the chunked content digest over
//! the ZIP entries, central directory and EOCD.

use der::{Decode, Encode};

pub mod hsm;
pub mod jar;
pub mod pkcs12;
pub mod sign;

use std::path::Path;

use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pss::VerifyingKey;
use rsa::sha2::{Digest, Sha256, Sha512};
use rsa::signature::Verifier;
use rsa::{PublicKey, pkcs8::DecodePublicKey};
use thiserror::Error;

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const V2_BLOCK_ID: u32 = 0x7109_871a;
const V3_BLOCK_ID: u32 = 0xf053_68c0;
const CHUNK_SIZE: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("invalid APK signature: {0}")]
    Invalid(String),
    #[error("unsupported APK signature algorithm: {0:#x}")]
    Unsupported(u32),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSignature {
    pub signer_sha256: String,
    pub signer_certificate: Vec<u8>,
    pub content_digest_sha256: Vec<u8>,
    pub schemes: Vec<String>,
    pub has_multiple_signers: bool,
}

pub mod v4;

pub fn verify_apk_signature(path: &Path) -> Result<NativeSignature, SignatureError> {
    let bytes = std::fs::read(path)?;
    verify_apk_signature_bytes(&bytes)
}

pub fn verify_apk_signature_bytes(bytes: &[u8]) -> Result<NativeSignature, SignatureError> {
    let eocd = find_eocd(bytes)?;
    let cd_size = u32_at(bytes, eocd + 12)? as usize;
    let cd_offset = u32_at(bytes, eocd + 16)? as usize;
    if cd_offset.checked_add(cd_size) != Some(eocd) {
        return Err(SignatureError::Invalid(
            "central directory does not end at EOCD".to_owned(),
        ));
    }
    if cd_offset < 32 || &bytes[cd_offset - 16..cd_offset] != APK_SIG_BLOCK_MAGIC {
        return Err(SignatureError::Invalid(
            "APK Signing Block magic not found".to_owned(),
        ));
    }
    let block_size = u64_at(bytes, cd_offset - 24)? as usize;
    if block_size < 24 || block_size > cd_offset - 8 {
        return Err(SignatureError::Invalid(
            "invalid APK Signing Block size".to_owned(),
        ));
    }
    let block_start = cd_offset - block_size - 8;
    if u64_at(bytes, block_start)? as usize != block_size {
        return Err(SignatureError::Invalid(
            "APK Signing Block sizes do not match".to_owned(),
        ));
    }
    let pairs = &bytes[block_start + 8..cd_offset - 24];
    let v2 = find_pair(pairs, V2_BLOCK_ID)?;
    let v3 = find_pair(pairs, V3_BLOCK_ID)?;
    if v2.is_none() && v3.is_none() {
        return Err(SignatureError::Invalid(
            "APK is not signed with v2 or v3".to_owned(),
        ));
    }

    let digest = content_digest(bytes, block_start, cd_offset, eocd)?;
    let mut signer = None;
    let mut schemes = Vec::new();
    let mut multiple_signers = false;
    if let Some(value) = v2 {
        let info = verify_v2(value, &digest)?;
        signer = Some((info.signer_sha256, info.signer_certificate));
        multiple_signers |= info.signers > 1;
        schemes.push("v2".to_owned());
    }
    if let Some(value) = v3 {
        let info = verify_v3(value, &digest)?;
        signer = Some((info.signer_sha256, info.signer_certificate));
        multiple_signers |= info.signers > 1;
        schemes.push("v3".to_owned());
    }
    if multiple_signers {
        return Err(SignatureError::Invalid(
            "APK has multiple signers".to_owned(),
        ));
    }
    let (signer_sha256, signer_certificate) = signer.unwrap_or_default();
    Ok(NativeSignature {
        signer_sha256,
        signer_certificate,
        content_digest_sha256: digest.sha256,
        schemes,
        has_multiple_signers: false,
    })
}

struct SignerInfo {
    signer_sha256: String,
    signer_certificate: Vec<u8>,
    signers: usize,
}

fn verify_v2(value: &[u8], digest: &ContentDigest) -> Result<SignerInfo, SignatureError> {
    let mut outer = Reader::new(value);
    let signers_bytes = outer.length_prefixed()?;
    let mut signers = Reader::new(signers_bytes);
    let mut signer = None;
    let mut count = 0usize;
    while !signers.is_empty() {
        let signer_bytes = signers.length_prefixed()?;
        let mut signer_reader = Reader::new(signer_bytes);
        let signed_data = signer_reader.length_prefixed()?;
        let signatures = signer_reader.length_prefixed()?;
        let public_key = signer_reader.length_prefixed()?;
        signer = Some(verify_signer(
            signed_data,
            signatures,
            public_key,
            digest,
            false,
        )?);
        count += 1;
    }
    if count == 0 {
        return Err(SignatureError::Invalid("v2 has no signers".to_owned()));
    }
    let (signer_sha256, signer_certificate) = signer.unwrap_or_default();
    Ok(SignerInfo {
        signer_sha256,
        signer_certificate,
        signers: count,
    })
}

fn verify_v3(value: &[u8], digest: &ContentDigest) -> Result<SignerInfo, SignatureError> {
    let mut outer = Reader::new(value);
    let signers_bytes = outer.length_prefixed()?;
    let mut signers = Reader::new(signers_bytes);
    let mut signer = None;
    let mut count = 0usize;
    while !signers.is_empty() {
        let signer_bytes = signers.length_prefixed()?;
        let mut signer_reader = Reader::new(signer_bytes);
        let signed_data = signer_reader.length_prefixed()?;
        let _min_sdk = signer_reader.u32()?;
        let _max_sdk = signer_reader.u32()?;
        let signatures = signer_reader.length_prefixed()?;
        let public_key = signer_reader.length_prefixed()?;
        signer = Some(verify_signer(
            signed_data,
            signatures,
            public_key,
            digest,
            true,
        )?);
        count += 1;
    }
    if count == 0 {
        return Err(SignatureError::Invalid("v3 has no signers".to_owned()));
    }
    let (signer_sha256, signer_certificate) = signer.unwrap_or_default();
    Ok(SignerInfo {
        signer_sha256,
        signer_certificate,
        signers: count,
    })
}

fn verify_signer(
    signed_data: &[u8],
    signatures: &[u8],
    public_key: &[u8],
    digest: &ContentDigest,
    v3: bool,
) -> Result<(String, Vec<u8>), SignatureError> {
    let mut data = Reader::new(signed_data);
    let digests = data.length_prefixed()?;
    let certificates = data.length_prefixed()?;
    if v3 {
        let _min_sdk = data.u32()?;
        let _max_sdk = data.u32()?;
    }
    let _attributes = data.length_prefixed()?;
    let first_certificate = {
        let mut certs = Reader::new(certificates);
        certs.length_prefixed()?
    };

    let mut signature_list = Reader::new(signatures);
    let mut verified = false;
    while !signature_list.is_empty() {
        let entry = signature_list.length_prefixed()?;
        let mut entry = Reader::new(entry);
        let algorithm = entry.u32()?;
        let signature = entry.length_prefixed()?;
        if verify_signature(algorithm, public_key, signed_data, signature).is_ok() {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(SignatureError::Invalid(
            "no valid signer signature".to_owned(),
        ));
    }

    let mut digest_list = Reader::new(digests);
    let mut digest_ok = false;
    while !digest_list.is_empty() {
        let entry = digest_list.length_prefixed()?;
        let mut entry = Reader::new(entry);
        let algorithm = entry.u32()?;
        let expected = entry.length_prefixed()?;
        if digest.matches(algorithm, expected) {
            digest_ok = true;
        }
    }
    if !digest_ok {
        return Err(SignatureError::Invalid(
            "APK content digest mismatch".to_owned(),
        ));
    }
    Ok((hex_sha256(first_certificate), first_certificate.to_vec()))
}

fn verify_signature(
    algorithm: u32,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    match algorithm {
        0x0103 => rsa_key(public_key)?
            .verify(
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(message),
                signature,
            )
            .map_err(|error| SignatureError::Invalid(error.to_string())),
        0x0104 => rsa_key(public_key)?
            .verify(
                Pkcs1v15Sign::new::<Sha512>(),
                &Sha512::digest(message),
                signature,
            )
            .map_err(|error| SignatureError::Invalid(error.to_string())),
        0x0101 => VerifyingKey::<Sha256>::new(rsa_key(public_key)?)
            .verify(
                message,
                &rsa::pss::Signature::try_from(signature)
                    .map_err(|error| SignatureError::Invalid(error.to_string()))?,
            )
            .map_err(|error| SignatureError::Invalid(error.to_string())),
        0x0102 => VerifyingKey::<Sha512>::new(rsa_key(public_key)?)
            .verify(
                message,
                &rsa::pss::Signature::try_from(signature)
                    .map_err(|error| SignatureError::Invalid(error.to_string()))?,
            )
            .map_err(|error| SignatureError::Invalid(error.to_string())),
        0x0201 | 0x0202 => verify_ecdsa(algorithm, public_key, message, signature),
        0x0301 => verify_dsa(public_key, message, signature),
        other => Err(SignatureError::Unsupported(other)),
    }
}

fn rsa_key(public_key: &[u8]) -> Result<PublicKey, SignatureError> {
    PublicKey::from_public_key_der(public_key)
        .map_err(|error| SignatureError::Invalid(error.to_string()))
}

fn verify_ecdsa(
    algorithm: u32,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
    let prehash = if algorithm == 0x0202 {
        Sha512::digest(message).to_vec()
    } else {
        Sha256::digest(message).to_vec()
    };
    if let Ok(key) =
        <p256::ecdsa::VerifyingKey as p256::pkcs8::DecodePublicKey>::from_public_key_der(public_key)
    {
        let signature = p256::ecdsa::Signature::from_der(signature)
            .map_err(|error| SignatureError::Invalid(error.to_string()))?;
        return key
            .verify_prehash(&prehash, &signature)
            .map_err(|error| SignatureError::Invalid(error.to_string()));
    }
    if let Ok(key) =
        <p384::ecdsa::VerifyingKey as p384::pkcs8::DecodePublicKey>::from_public_key_der(public_key)
    {
        let signature = p384::ecdsa::Signature::from_der(signature)
            .map_err(|error| SignatureError::Invalid(error.to_string()))?;
        return key
            .verify_prehash(&prehash, &signature)
            .map_err(|error| SignatureError::Invalid(error.to_string()));
    }
    if let Ok(spki) = <x509_cert::spki::SubjectPublicKeyInfoOwned as Decode>::from_der(public_key)
        && let Some(bytes) = spki.subject_public_key.as_bytes()
        && let Ok(key) = p521::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
    {
        let signature = p521::ecdsa::Signature::from_der(signature)
            .map_err(|error| SignatureError::Invalid(error.to_string()))?;
        return key
            .verify_prehash(&prehash, &signature)
            .map_err(|error| SignatureError::Invalid(error.to_string()));
    }
    Err(SignatureError::Invalid(
        "unsupported ECDSA public key".to_owned(),
    ))
}

fn verify_dsa(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
    use dsa::signature::hazmat::PrehashVerifier;
    let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(public_key)
        .map_err(|error| SignatureError::Invalid(error.to_string()))?;
    let parameters = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| SignatureError::Invalid("missing DSA parameters".to_owned()))?;
    let components = dsa::Components::from_der(
        &parameters
            .to_der()
            .map_err(|error| SignatureError::Invalid(error.to_string()))?,
    )
    .map_err(|error| SignatureError::Invalid(error.to_string()))?;
    let y = der::asn1::UintRef::from_der(spki.subject_public_key.raw_bytes())
        .map_err(|error| SignatureError::Invalid(error.to_string()))?;
    let y = dsa::BigUint::from_bytes_be(y.as_bytes());
    let key = dsa::VerifyingKey::from_components(components, y)
        .map_err(|error| SignatureError::Invalid(error.to_string()))?;
    let signature = dsa::Signature::from_der(signature)
        .map_err(|error| SignatureError::Invalid(error.to_string()))?;
    key.verify_prehash(&Sha256::digest(message), &signature)
        .map_err(|error| SignatureError::Invalid(error.to_string()))
}

struct ContentDigest {
    sha256: Vec<u8>,
    sha512: Vec<u8>,
}

impl ContentDigest {
    fn matches(&self, algorithm: u32, expected: &[u8]) -> bool {
        match algorithm {
            0x0101 | 0x0103 | 0x0201 | 0x0301 | 0x0421 => expected == self.sha256,
            0x0102 | 0x0104 | 0x0202 => expected == self.sha512,
            _ => false,
        }
    }
}

fn content_digest(
    bytes: &[u8],
    block_start: usize,
    cd_offset: usize,
    eocd: usize,
) -> Result<ContentDigest, SignatureError> {
    let entries = &bytes[..block_start];
    let central_directory = &bytes[cd_offset..eocd];
    let mut eocd_bytes = bytes[eocd..].to_vec();
    eocd_bytes[16..20].copy_from_slice(&(block_start as u32).to_le_bytes());
    let sections = [entries, central_directory, eocd_bytes.as_slice()];
    Ok(ContentDigest {
        sha256: chunked_digest::<Sha256>(&sections),
        sha512: chunked_digest::<Sha512>(&sections),
    })
}

fn chunked_digest<D: Digest + Default>(sections: &[&[u8]]) -> Vec<u8> {
    let chunks: Vec<Vec<u8>> = sections
        .iter()
        .flat_map(|section| section.chunks(CHUNK_SIZE))
        .map(|chunk| {
            let mut hasher = D::new();
            hasher.update([0xa5]);
            hasher.update((chunk.len() as u32).to_le_bytes());
            hasher.update(chunk);
            hasher.finalize().to_vec()
        })
        .collect();
    let mut finalizer = D::new();
    finalizer.update([0x5a]);
    finalizer.update((chunks.len() as u32).to_le_bytes());
    for chunk in chunks {
        finalizer.update(chunk);
    }
    finalizer.finalize().to_vec()
}

fn find_pair(pairs: &[u8], wanted: u32) -> Result<Option<&[u8]>, SignatureError> {
    let mut reader = Reader::new(pairs);
    while !reader.is_empty() {
        let length = reader.u64()? as usize;
        if length < 4 || length > reader.remaining() {
            return Err(SignatureError::Invalid(
                "invalid APK Signing Block pair".to_owned(),
            ));
        }
        let id = reader.u32()?;
        let value = reader.bytes(length - 4)?;
        if id == wanted {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn find_eocd(bytes: &[u8]) -> Result<usize, SignatureError> {
    let start = bytes.len().saturating_sub(65_557);
    for index in (start..bytes.len().saturating_sub(21)).rev() {
        if bytes[index..index + 4] == [0x50, 0x4b, 0x05, 0x06] {
            return Ok(index);
        }
    }
    Err(SignatureError::Invalid("EOCD not found".to_owned()))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, SignatureError> {
    bytes
        .get(offset..offset + 4)
        .map(|value| u32::from_le_bytes(value.try_into().unwrap_or_default()))
        .ok_or_else(|| SignatureError::Invalid("truncated APK".to_owned()))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, SignatureError> {
    bytes
        .get(offset..offset + 8)
        .map(|value| u64::from_le_bytes(value.try_into().unwrap_or_default()))
        .ok_or_else(|| SignatureError::Invalid("truncated APK".to_owned()))
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn is_empty(&self) -> bool {
        self.position >= self.data.len()
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], SignatureError> {
        let end = self
            .position
            .checked_add(length)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| {
                SignatureError::Invalid(format!(
                    "truncated signature block at {} length {} (data {})",
                    self.position,
                    length,
                    self.data.len()
                ))
            })?;
        let value = &self.data[self.position..end];
        self.position = end;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, SignatureError> {
        Ok(u32::from_le_bytes(
            self.bytes(4)?.try_into().unwrap_or_default(),
        ))
    }

    fn u64(&mut self) -> Result<u64, SignatureError> {
        Ok(u64::from_le_bytes(
            self.bytes(8)?.try_into().unwrap_or_default(),
        ))
    }

    fn length_prefixed(&mut self) -> Result<&'a [u8], SignatureError> {
        let length = self.u32()? as usize;
        self.bytes(length)
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_input() {
        assert!(verify_apk_signature_bytes(b"not an apk").is_err());
    }
}
