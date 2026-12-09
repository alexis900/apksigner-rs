use std::process::Command;
use std::sync::Mutex;

use apksigner_rs::hsm::HsmSigner;
use apksigner_rs::jar::sign_jar_v1_with_key;
use apksigner_rs::sign::sign_apk_v2_v3_with_signer;
use apksigner_rs::verify_apk_signature;

static HSM: Mutex<()> = Mutex::new(());

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn oracle_verify(apk: &std::path::Path, expected: &str) {
    let apksigner = env("APKSIGNER_RS_APKSIGNER").unwrap_or_else(|| "apksigner".to_owned());
    let output = Command::new(apksigner)
        .args(["verify", "--print-certs"])
        .arg(apk)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let certs = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    assert!(certs.contains(expected), "{certs}");
}

fn sign_and_verify(module: &str, token: &str, pin: &str, label: &str, cert: &str, apk: &str) {
    let cert_pem = std::fs::read_to_string(cert).unwrap();
    let expected = apksigner_rs::pkcs12::certificate_sha256(&cert_pem).unwrap();
    let signer = HsmSigner::open(module, token, pin, label, &cert_pem).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("signed.apk");
    sign_apk_v2_v3_with_signer(
        std::path::Path::new(apk),
        &out,
        &signer,
        signer.certificate_der(),
        26,
    )
    .unwrap();
    let signature = verify_apk_signature(&out).unwrap();
    assert_eq!(signature.signer_sha256, expected);
    assert!(
        signature.schemes.iter().any(|scheme| scheme == "v2"),
        "{:?}",
        signature.schemes
    );
    oracle_verify(&out, &expected);
}

#[test]
fn signs_apk_with_rsa_hsm() {
    let _guard = HSM.lock().unwrap();
    let (Some(module), Some(token), Some(pin), Some(key), Some(cert), Some(apk)) = (
        env("APKSIGNER_RS_SOFTHSM_MODULE"),
        env("APKSIGNER_RS_SOFTHSM_TOKEN"),
        env("APKSIGNER_RS_SOFTHSM_PIN"),
        env("APKSIGNER_RS_SOFTHSM_KEY"),
        env("APKSIGNER_RS_SOFTHSM_CERT"),
        env("APKSIGNER_RS_TEST_APK"),
    ) else {
        eprintln!("skipping: SoftHSM RSA or APK environment is not set");
        return;
    };
    sign_and_verify(&module, &token, &pin, &key, &cert, &apk);
}

#[test]
fn signs_apk_and_jar_with_ecdsa_hsm() {
    let _guard = HSM.lock().unwrap();
    let (Some(module), Some(token), Some(pin), Some(key), Some(cert), Some(apk), Some(jarsigner)) = (
        env("APKSIGNER_RS_SOFTHSM_MODULE"),
        env("APKSIGNER_RS_SOFTHSM_TOKEN"),
        env("APKSIGNER_RS_SOFTHSM_PIN"),
        env("APKSIGNER_RS_SOFTHSM_EC_KEY"),
        env("APKSIGNER_RS_SOFTHSM_EC_CERT"),
        env("APKSIGNER_RS_TEST_APK"),
        env("APKSIGNER_RS_JARSIGNER"),
    ) else {
        eprintln!("skipping: SoftHSM ECDSA or APK environment is not set");
        return;
    };
    sign_and_verify(&module, &token, &pin, &key, &cert, &apk);

    let cert_pem = std::fs::read_to_string(&cert).unwrap();
    let signer = HsmSigner::open(&module, &token, &pin, &key, &cert_pem).unwrap();
    assert!(signer.is_ecdsa());
    let dir = tempfile::tempdir().unwrap();
    let jar = dir.path().join("entry.jar");
    sign_jar_v1_with_key("entry.json", br#"{"timestamp":1}"#, &signer, "hsmec", &jar).unwrap();
    let output = Command::new(jarsigner)
        .args(["-verify"])
        .arg(&jar)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn signs_apk_with_p384_and_p521_hsm() {
    let _guard = HSM.lock().unwrap();
    let (Some(module), Some(token), Some(pin), Some(apk)) = (
        env("APKSIGNER_RS_SOFTHSM_MODULE"),
        env("APKSIGNER_RS_SOFTHSM_TOKEN"),
        env("APKSIGNER_RS_SOFTHSM_PIN"),
        env("APKSIGNER_RS_TEST_APK"),
    ) else {
        eprintln!("skipping: SoftHSM or APK environment is not set");
        return;
    };
    for (key_env, cert_env, label) in [
        (
            "APKSIGNER_RS_SOFTHSM_P384_KEY",
            "APKSIGNER_RS_SOFTHSM_P384_CERT",
            "P-384",
        ),
        (
            "APKSIGNER_RS_SOFTHSM_P521_KEY",
            "APKSIGNER_RS_SOFTHSM_P521_CERT",
            "P-521",
        ),
    ] {
        let (Some(key), Some(cert)) = (env(key_env), env(cert_env)) else {
            eprintln!("skipping: {label} environment is not set");
            continue;
        };
        sign_and_verify(&module, &token, &pin, &key, &cert, &apk);
    }
}
