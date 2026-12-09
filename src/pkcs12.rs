//! PKCS#12 loading and PKCS#8 extraction in Rust.

use aes::Aes128;
use aes::Aes256;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use cms::content_info::ContentInfo;
use cms::encrypted_data::EncryptedData;
use der::asn1::OctetString;
use der::{Decode, Encode, Reader, SliceReader};
use pkcs12::cert_type::CertBag;
use pkcs12::pbe_params::{EncryptedPrivateKeyInfo, Pbes2Params, Pbkdf2Params};
use pkcs12::safe_bag::SafeBag;
use pkcs12::{PKCS_12_CERT_BAG_OID, PKCS_12_PKCS8_KEY_BAG_OID};
use sha1::Sha1;
use sha2::Sha256;
use thiserror::Error;

const DATA_OID: &str = "1.2.840.113549.1.7.1";
const ENCRYPTED_DATA_OID: &str = "1.2.840.113549.1.7.6";
const PBES2_OID: &str = "1.2.840.113549.1.5.13";
const PBKDF2_OID: &str = "1.2.840.113549.1.5.12";
const AES128_CBC_OID: &str = "2.16.840.1.101.3.4.1.2";
const AES256_CBC_OID: &str = "2.16.840.1.101.3.4.1.42";
const HMAC_SHA1_OID: &str = "1.2.840.113549.2.7";
const HMAC_SHA256_OID: &str = "1.2.840.113549.2.9";

#[derive(Debug, Error)]
pub enum Pkcs12Error {
    #[error("invalid PKCS#12: {0}")]
    Invalid(String),
    #[error("unsupported PKCS#12 algorithm: {0}")]
    Unsupported(String),
    #[error("PKCS#12 decryption failed")]
    Decryption,
}

#[derive(Clone)]
pub struct Pkcs12Identity {
    pub key_der: Vec<u8>,
    pub cert_der: Vec<u8>,
}

impl Pkcs12Identity {
    pub fn key_pem(&self) -> String {
        pem("PRIVATE KEY", &self.key_der)
    }

    pub fn cert_pem(&self) -> String {
        pem("CERTIFICATE", &self.cert_der)
    }
}

pub fn certificate_sha256(cert_pem: &str) -> Result<String, Pkcs12Error> {
    let der = pem_der(cert_pem, "CERTIFICATE")?;
    Ok(sha256_hex(&der))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn load_pkcs12(bytes: &[u8], password: &str) -> Result<Pkcs12Identity, Pkcs12Error> {
    let bags = parse_pkcs12(bytes, password)?;
    select_identity(&bags, None)
}

/// Loads the key/certificate pair whose PKCS#12 friendly name matches `alias`.
pub fn load_pkcs12_entry(
    bytes: &[u8],
    password: &str,
    alias: &str,
) -> Result<Pkcs12Identity, Pkcs12Error> {
    let bags = parse_pkcs12(bytes, password)?;
    select_identity(&bags, Some(alias))
}

fn parse_pkcs12(bytes: &[u8], password: &str) -> Result<ParsedBags, Pkcs12Error> {
    let pfx = pkcs12::pfx::Pfx::from_der(bytes)
        .map_err(|error| Pkcs12Error::Invalid(format!("pfx: {error}")))?;
    parse_authenticated_safe(&pfx.auth_safe, password)
}

#[derive(Default)]
struct ParsedBags {
    keys: Vec<(Option<String>, Vec<u8>)>,
    certs: Vec<(Option<String>, Vec<u8>)>,
}

fn select_identity(bags: &ParsedBags, alias: Option<&str>) -> Result<Pkcs12Identity, Pkcs12Error> {
    let matches = |name: &Option<String>| match alias {
        None => true,
        Some(alias) => name
            .as_deref()
            .is_some_and(|name| name == alias || name.eq_ignore_ascii_case(alias)),
    };
    let (key_alias, key) = bags
        .keys
        .iter()
        .find(|(name, _)| matches(name))
        .ok_or_else(|| match alias {
            Some(alias) => Pkcs12Error::Invalid(format!("no private key for alias {alias}")),
            None => Pkcs12Error::Invalid("no private key bag".to_owned()),
        })?;
    let cert = bags
        .certs
        .iter()
        .find(|(name, _)| match (name, key_alias, alias) {
            (Some(name), Some(key_alias), _) => name == key_alias,
            _ => matches(name),
        })
        .or_else(|| bags.certs.first())
        .map(|(_, cert)| cert.clone())
        .ok_or_else(|| Pkcs12Error::Invalid("no certificate bag".to_owned()))?;
    Ok(Pkcs12Identity {
        key_der: key.clone(),
        cert_der: cert,
    })
}

fn parse_authenticated_safe(
    content: &ContentInfo,
    password: &str,
) -> Result<ParsedBags, Pkcs12Error> {
    let mut bags_out = ParsedBags::default();
    let (tag, body, _) = read_tlv(content.content.value(), 0)?;
    if tag != 0x30 {
        return Err(Pkcs12Error::Invalid(
            "authSafe is not a sequence".to_owned(),
        ));
    }
    let mut position = 0;
    while position < body.len() {
        let (tag, body, full) = read_tlv(body, position)?;
        position = full;
        if tag != 0x30 {
            return Err(Pkcs12Error::Invalid(
                "contentInfo is not a sequence".to_owned(),
            ));
        }
        let (_, _oid_bytes, oid_full) = read_tlv(body, 0)?;
        let oid = der::asn1::ObjectIdentifier::from_der(&body[..oid_full])
            .map_err(|error| Pkcs12Error::Invalid(error.to_string()))?;
        let (context_tag, context_value, _) = read_tlv(body, oid_full)?;
        if context_tag != 0xa0 {
            return Err(Pkcs12Error::Invalid("content is not explicit".to_owned()));
        }
        let (_, inner_value, inner_full) = read_tlv(context_value, 0)?;
        let content = match oid.to_string().as_str() {
            DATA_OID => {
                let bags = decode_sequence_of(inner_value)
                    .map_err(|error| Pkcs12Error::Invalid(format!("safeContents: {error}")))?;
                ContentData::Bags(bags)
            }
            ENCRYPTED_DATA_OID => {
                let encrypted = EncryptedData::from_der(&context_value[..inner_full])
                    .map_err(|error| Pkcs12Error::Invalid(format!("encryptedData: {error}")))?;
                let ciphertext = encrypted
                    .enc_content_info
                    .encrypted_content
                    .as_ref()
                    .ok_or_else(|| Pkcs12Error::Invalid("missing encrypted content".to_owned()))?;
                let plaintext = decrypt(
                    &encrypted.enc_content_info.content_enc_alg,
                    ciphertext.as_bytes(),
                    password,
                )?;
                let bags = decode_sequence_of(&plaintext)
                    .map_err(|error| Pkcs12Error::Invalid(format!("safeContents: {error}")))?;
                ContentData::Bags(bags)
            }
            other => return Err(Pkcs12Error::Unsupported(other.to_owned())),
        };
        match content {
            ContentData::Bags(bags) => {
                for bag in bags {
                    let friendly = friendly_name(&bag);
                    if bag.bag_id == PKCS_12_PKCS8_KEY_BAG_OID {
                        let (_, inner, _) = read_tlv(&bag.bag_value, 0)?;
                        let encrypted = EncryptedPrivateKeyInfo::from_der(inner)
                            .map_err(|error| Pkcs12Error::Invalid(format!("key bag: {error}")))?;
                        bags_out.keys.push((
                            friendly,
                            decrypt(
                                &encrypted.encryption_algorithm,
                                encrypted.encrypted_data.as_bytes(),
                                password,
                            )?,
                        ));
                    } else if bag.bag_id == PKCS_12_CERT_BAG_OID {
                        let (_, inner, _) = read_tlv(&bag.bag_value, 0)?;
                        let cert_bag = CertBag::from_der(inner)
                            .map_err(|error| Pkcs12Error::Invalid(format!("cert bag: {error}")))?;
                        bags_out
                            .certs
                            .push((friendly, cert_bag.cert_value.as_bytes().to_vec()));
                    }
                }
            }
        }
    }
    if bags_out.keys.is_empty() {
        return Err(Pkcs12Error::Invalid("no private key bag".to_owned()));
    }
    Ok(bags_out)
}

const FRIENDLY_NAME_OID: &str = "1.2.840.113549.1.9.20";

fn friendly_name(bag: &SafeBag) -> Option<String> {
    let attributes = bag.bag_attributes.as_ref()?;
    for attribute in attributes.iter() {
        if attribute.oid.to_string() != FRIENDLY_NAME_OID {
            continue;
        }
        let value = attribute.values.iter().next()?;
        if let Ok(name) = value.decode_as::<der::asn1::BmpString>() {
            return Some(name.to_string());
        }
    }
    None
}

enum ContentData {
    Bags(Vec<SafeBag>),
}

fn read_tlv(bytes: &[u8], position: usize) -> Result<(u8, &[u8], usize), Pkcs12Error> {
    let tag = *bytes
        .get(position)
        .ok_or_else(|| Pkcs12Error::Invalid("truncated TLV".to_owned()))?;
    let first = *bytes
        .get(position + 1)
        .ok_or_else(|| Pkcs12Error::Invalid("truncated TLV length".to_owned()))?;
    let (length, offset) = if first & 0x80 == 0 {
        (first as usize, position + 2)
    } else {
        let count = (first & 0x7f) as usize;
        let start = position + 2;
        let value = bytes
            .get(start..start + count)
            .ok_or_else(|| Pkcs12Error::Invalid("truncated TLV length".to_owned()))?;
        let length = value
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | *byte as usize);
        (length, start + count)
    };
    let end = offset
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| Pkcs12Error::Invalid("truncated TLV value".to_owned()))?;
    Ok((tag, &bytes[offset..end], end))
}

fn decrypt(
    algorithm: &x509_cert::spki::AlgorithmIdentifierOwned,
    ciphertext: &[u8],
    password: &str,
) -> Result<Vec<u8>, Pkcs12Error> {
    if algorithm.oid.to_string() != PBES2_OID {
        return Err(Pkcs12Error::Unsupported(algorithm.oid.to_string()));
    }
    let parameters = algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| Pkcs12Error::Invalid("missing PBES2 parameters".to_owned()))?;
    let params = Pbes2Params::from_der(
        &parameters
            .to_der()
            .map_err(|error| Pkcs12Error::Invalid(error.to_string()))?,
    )
    .map_err(|error| Pkcs12Error::Invalid(format!("pbes2: {error}")))?;
    if params.kdf.oid.to_string() != PBKDF2_OID {
        return Err(Pkcs12Error::Unsupported(params.kdf.oid.to_string()));
    }
    let kdf_params = Pbkdf2Params::from_der(
        &params
            .kdf
            .parameters
            .as_ref()
            .ok_or_else(|| Pkcs12Error::Invalid("missing PBKDF2 parameters".to_owned()))?
            .to_der()
            .map_err(|error| Pkcs12Error::Invalid(error.to_string()))?,
    )
    .map_err(|error| Pkcs12Error::Invalid(format!("pbkdf2: {error}")))?;
    let encryption = params.encryption.oid.to_string();
    let key_len = match encryption.as_str() {
        AES128_CBC_OID => 16,
        AES256_CBC_OID => 32,
        _ => return Err(Pkcs12Error::Unsupported(encryption)),
    };
    let mut key = vec![0u8; key_len];
    match kdf_params.prf.oid.to_string().as_str() {
        HMAC_SHA256_OID => pbkdf2::pbkdf2_hmac::<Sha256>(
            password.as_bytes(),
            kdf_params.salt.as_bytes(),
            kdf_params.iteration_count,
            &mut key,
        ),
        HMAC_SHA1_OID => pbkdf2::pbkdf2_hmac::<Sha1>(
            password.as_bytes(),
            kdf_params.salt.as_bytes(),
            kdf_params.iteration_count,
            &mut key,
        ),
        other => return Err(Pkcs12Error::Unsupported(other.to_owned())),
    }
    let iv = params
        .encryption
        .parameters
        .as_ref()
        .and_then(|parameters| {
            parameters
                .to_der()
                .ok()
                .and_then(|der| OctetString::from_der(&der).ok())
        })
        .ok_or_else(|| Pkcs12Error::Invalid("missing AES IV".to_owned()))?;
    let iv: [u8; 16] = iv
        .as_bytes()
        .try_into()
        .map_err(|_| Pkcs12Error::Invalid("invalid AES IV".to_owned()))?;
    let plaintext = if key_len == 32 {
        cbc::Decryptor::<Aes256>::new_from_slices(&key, &iv)
            .map_err(|_| Pkcs12Error::Decryption)?
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .map_err(|_| Pkcs12Error::Decryption)?
    } else {
        cbc::Decryptor::<Aes128>::new_from_slices(&key, &iv)
            .map_err(|_| Pkcs12Error::Decryption)?
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .map_err(|_| Pkcs12Error::Decryption)?
    };
    Ok(plaintext)
}

fn decode_sequence_of<T: for<'a> Decode<'a>>(bytes: &[u8]) -> Result<Vec<T>, Pkcs12Error> {
    let bytes = sequence_content(bytes)?;
    let mut reader =
        SliceReader::new(bytes).map_err(|error| Pkcs12Error::Invalid(error.to_string()))?;
    let mut items = Vec::new();
    while !reader.is_finished() {
        items
            .push(T::decode(&mut reader).map_err(|error| Pkcs12Error::Invalid(error.to_string()))?);
    }
    Ok(items)
}

fn sequence_content(bytes: &[u8]) -> Result<&[u8], Pkcs12Error> {
    if bytes.first() != Some(&0x30) {
        return Err(Pkcs12Error::Invalid("expected SEQUENCE".to_owned()));
    }
    let first = *bytes
        .get(1)
        .ok_or_else(|| Pkcs12Error::Invalid("truncated SEQUENCE".to_owned()))?;
    let (length, offset) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        let header_end = 2 + count;
        let value = bytes
            .get(2..header_end)
            .ok_or_else(|| Pkcs12Error::Invalid("truncated SEQUENCE length".to_owned()))?;
        let length = value
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | *byte as usize);
        (length, header_end)
    };
    bytes
        .get(offset..offset + length)
        .ok_or_else(|| Pkcs12Error::Invalid("truncated SEQUENCE body".to_owned()))
}

fn pem_der(pem: &str, label: &str) -> Result<Vec<u8>, Pkcs12Error> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| Pkcs12Error::Invalid(format!("missing {label} PEM")))?;
    let rest = &pem[start + begin.len()..];
    let end = rest
        .find(&end)
        .ok_or_else(|| Pkcs12Error::Invalid(format!("missing {label} PEM end")))?;
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(rest[..end].split_whitespace().collect::<String>())
        .map_err(|error| Pkcs12Error::Invalid(error.to_string()))
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}
