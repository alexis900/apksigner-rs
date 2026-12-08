//! PKCS#11/HSM signing through `cryptoki`.

use base64::Engine;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, ObjectClass};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use thiserror::Error;

use crate::jar::{JarKey, JarSignError};

#[derive(Debug, Error)]
pub enum HsmError {
    #[error("PKCS#11 error: {0}")]
    Pkcs11(String),
    #[error("HSM configuration: {0}")]
    Configuration(String),
}

pub struct HsmSigner {
    session: Session,
    key: cryptoki::object::ObjectHandle,
    cert_der: Vec<u8>,
}

impl HsmSigner {
    pub fn open(
        module: &str,
        token_label: &str,
        pin: &str,
        key_label: &str,
        cert_pem: &str,
    ) -> Result<Self, HsmError> {
        let pkcs11 = Pkcs11::new(module).map_err(|error| HsmError::Pkcs11(error.to_string()))?;
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|error| HsmError::Pkcs11(error.to_string()))?;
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
            cert_der: pem_der(cert_pem)?,
        })
    }

    pub fn cert_pem(&self) -> String {
        pem("CERTIFICATE", &self.cert_der)
    }
}

impl JarKey for HsmSigner {
    fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn sign_sha256(&self, data: &[u8]) -> Result<Vec<u8>, JarSignError> {
        self.session
            .sign(&Mechanism::Sha256RsaPkcs, self.key, data)
            .map_err(|error| JarSignError::Key(format!("HSM sign: {error}")))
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
