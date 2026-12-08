use std::process::Command;

use apksigner_rs::hsm::HsmSigner;
use apksigner_rs::jar::sign_jar_v1_with_key;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn signs_entry_jar_with_soft_hsm() {
    let (Some(module), Some(token), Some(pin), Some(key_label), Some(cert), Some(jarsigner)) = (
        env("APKSIGNER_RS_SOFTHSM_MODULE"),
        env("APKSIGNER_RS_SOFTHSM_TOKEN"),
        env("APKSIGNER_RS_SOFTHSM_PIN"),
        env("APKSIGNER_RS_SOFTHSM_KEY"),
        env("APKSIGNER_RS_SOFTHSM_CERT"),
        env("APKSIGNER_RS_JARSIGNER"),
    ) else {
        eprintln!("skipping: provisioned SoftHSM environment is not set");
        return;
    };
    std::fs::metadata(&cert).expect("certificate file");
    let signer = HsmSigner::open(
        &module,
        &token,
        &pin,
        &key_label,
        &std::fs::read_to_string(&cert).unwrap(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let jar = dir.path().join("entry.jar");
    sign_jar_v1_with_key("entry.json", br#"{"timestamp":1}"#, &signer, "hsm", &jar).unwrap();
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
