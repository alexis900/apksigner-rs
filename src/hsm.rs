//! PKCS#11/HSM signing through `cryptoki`.
//!
//! Supports RSA keys (`CKM_SHA256_RSA_PKCS`) and ECDSA P-256 keys
//! (`CKM_ECDSA` over a SHA-256 digest). The private key never leaves the token.

use base64::Engine;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as Pkcs11Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, ObjectClass};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_cert::Certificate;

use crate::jar::{JarKey, JarSignError};

#[derive(Debug, Error)]
pub enum HsmError {
    #[error("PKCS#11 error: {0}")]
    Pkcs11(String),
    #[error("HSM configuration: {0}")]
    Configuration(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HsmAlgorithm {
    Rsa,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
}

pub struct HsmSigner {
    session: Session,
    key: cryptoki::object::ObjectHandle,
    cert_der: Vec<u8>,
    public_key_der: Vec<u8>,
    algorithm: HsmAlgorithm,
}

impl HsmSigner {
    pub fn open(
        module: &str,
        token_label: &str,
        pin: &str,
        key_label: &str,
        cert_pem: &str,
    ) -> Result<Self, HsmError> {
        let cert_der = pem_der(cert_pem)?;
        let (algorithm, public_key_der) = algorithm_from_certificate(&cert_der)?;
        let pkcs11 = Pkcs11::new(module).map_err(|error| HsmError::Pkcs11(error.to_string()))?;
        match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) => {}
            Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(error) => return Err(HsmError::Pkcs11(error.to_string())),
        }
        let slots = pkcs11
            .get_slots_with_token()
            .map_err(|error| HsmError::Pkcs11(error.to_string()))?;
        let slot = slots
            .into_iter()
            .find(|slot| {
                pkcs11
                    .get_token_info(*slot)
                    .map(|info| info.label().trim() == token_label)
                    .unwrap_or(false)
            })
            .ok_or_else(|| HsmError::Configuration(format!("token {token_label} not found")))?;
        let session = pkcs11
            .open_ro_session(slot)
            .map_err(|error| HsmError::Pkcs11(error.to_string()))?;
        session
            .login(UserType::User, Some(&AuthPin::new(pin.into())))
            .map_err(|error| HsmError::Pkcs11(error.to_string()))?;
        let keys = session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Label(key_label.as_bytes().to_vec()),
            ])
            .map_err(|error| HsmError::Pkcs11(error.to_string()))?;
        let key = keys
            .into_iter()
            .next()
            .ok_or_else(|| HsmError::Configuration(format!("key {key_label} not found")))?;
        Ok(Self {
            session,
            key,
            cert_der,
            public_key_der,
            algorithm,
        })
    }

    pub fn cert_pem(&self) -> String {
        pem("CERTIFICATE", &self.cert_der)
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn is_ecdsa(&self) -> bool {
        self.algorithm != HsmAlgorithm::Rsa
    }

    fn sign_rsa(&self, data: &[u8]) -> Result<Vec<u8>, JarSignError> {
        self.session
            .sign(&Mechanism::Sha256RsaPkcs, self.key, data)
            .map_err(|error| JarSignError::Key(format!("HSM sign: {error}")))
    }

    fn sign_ecdsa_digest(&self, digest: &[u8]) -> Result<Vec<u8>, JarSignError> {
        let raw = self
            .session
            .sign(&Mechanism::Ecdsa, self.key, digest)
            .map_err(|error| JarSignError::Key(format!("HSM sign: {error}")))?;
        match self.algorithm {
            HsmAlgorithm::EcdsaP256 => {
                let signature = p256::ecdsa::Signature::from_slice(&raw)
                    .map_err(|error| JarSignError::Key(error.to_string()))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            HsmAlgorithm::EcdsaP384 => {
                let signature = p384::ecdsa::Signature::from_slice(&raw)
                    .map_err(|error| JarSignError::Key(error.to_string()))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            HsmAlgorithm::EcdsaP521 => {
                let signature = p521::ecdsa::Signature::from_slice(&raw)
                    .map_err(|error| JarSignError::Key(error.to_string()))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            HsmAlgorithm::Rsa => Err(JarSignError::Key("not an ECDSA key".to_owned())),
        }
    }

    fn sign_sha256(&self, data: &[u8]) -> Result<Vec<u8>, JarSignError> {
        match self.algorithm {
            HsmAlgorithm::Rsa => self.sign_rsa(data),
            _ => self.sign_ecdsa_digest(&Sha256::digest(data)),
        }
    }
}

impl JarKey for HsmSigner {
    fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn sign_sha256(&self, data: &[u8]) -> Result<Vec<u8>, JarSignError> {
        HsmSigner::sign_sha256(self, data)
    }

    fn signature_algorithm(&self) -> x509_cert::spki::AlgorithmIdentifierOwned {
        match self.algorithm {
            HsmAlgorithm::Rsa => crate::jar::rsa_sha256_alg(),
            _ => crate::jar::ecdsa_sha256_alg(),
        }
    }

    fn signature_block_extension(&self) -> &'static str {
        match self.algorithm {
            HsmAlgorithm::Rsa => "RSA",
            _ => "EC",
        }
    }
}

impl crate::sign::ApkSigner for HsmSigner {
    fn signature_algorithm(&self) -> u32 {
        match self.algorithm {
            HsmAlgorithm::Rsa => 0x0103,
            HsmAlgorithm::EcdsaP256 => 0x0201,
            HsmAlgorithm::EcdsaP384 | HsmAlgorithm::EcdsaP521 => 0x0202,
        }
    }

    fn public_key_der(&self) -> &[u8] {
        &self.public_key_der
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, crate::sign::SignError> {
        let result = match self.algorithm {
            HsmAlgorithm::Rsa => self.sign_rsa(data),
            HsmAlgorithm::EcdsaP256 => self.sign_ecdsa_digest(&Sha256::digest(data)),
            HsmAlgorithm::EcdsaP384 => {
                let digest = sha2::Sha512::digest(data);
                self.sign_ecdsa_digest(&digest[..48])
            }
            HsmAlgorithm::EcdsaP521 => self.sign_ecdsa_digest(&sha2::Sha512::digest(data)),
        };
        result.map_err(|error| crate::sign::SignError::Key(error.to_string()))
    }
}

fn algorithm_from_certificate(cert_der: &[u8]) -> Result<(HsmAlgorithm, Vec<u8>), HsmError> {
    let certificate = Certificate::from_der(cert_der)
        .map_err(|error| HsmError::Configuration(format!("invalid certificate: {error}")))?;
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    let public_key_der = spki
        .to_der()
        .map_err(|error| HsmError::Configuration(format!("invalid public key: {error}")))?;
    let algorithm = spki.algorithm.oid.to_string();
    match algorithm.as_str() {
        "1.2.840.113549.1.1.1" => Ok((HsmAlgorithm::Rsa, public_key_der)),
        "1.2.840.10045.2.1" => {
            let parameters = spki
                .algorithm
                .parameters
                .as_ref()
                .ok_or_else(|| HsmError::Configuration("EC key has no curve".to_owned()))?;
            let curve: der::oid::ObjectIdentifier = parameters
                .decode_as()
                .map_err(|error| HsmError::Configuration(format!("invalid EC curve: {error}")))?;
            match curve.to_string().as_str() {
                "1.2.840.10045.3.1.7" => Ok((HsmAlgorithm::EcdsaP256, public_key_der)),
                "1.3.132.0.34" => Ok((HsmAlgorithm::EcdsaP384, public_key_der)),
                "1.3.132.0.35" => Ok((HsmAlgorithm::EcdsaP521, public_key_der)),
                other => Err(HsmError::Configuration(format!(
                    "unsupported EC curve {other}; supported: P-256, P-384, P-521"
                ))),
            }
        }
        other => Err(HsmError::Configuration(format!(
            "unsupported public key algorithm {other}"
        ))),
    }
}

fn pem_der(pem: &str) -> Result<Vec<u8>, HsmError> {
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = pem
        .find(begin)
        .ok_or_else(|| HsmError::Configuration("missing certificate PEM".to_owned()))?;
    let rest = &pem[start + begin.len()..];
    let end = rest
        .find(end)
        .ok_or_else(|| HsmError::Configuration("missing certificate PEM end".to_owned()))?;
    base64::engine::general_purpose::STANDARD
        .decode(rest[..end].split_whitespace().collect::<String>())
        .map_err(|error| HsmError::Configuration(error.to_string()))
}

fn pem(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}
