use std::path::PathBuf;

use apksigner_rs::sign::sign_apk_v1_v2_v3;
use apksigner_rs::verify_apk_signature;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn signed_apk_verifies_with_apksigner_and_native_verifier() {
    let (Some(apk), Some(key), Some(cert), Some(apksigner)) = (
        env("APKSIGNER_RS_TEST_APK"),
        env("APKSIGNER_RS_TEST_KEY"),
        env("APKSIGNER_RS_TEST_CERT"),
        env("APKSIGNER_RS_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK, key, cert or apksigner env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let signed = dir.path().join("signed.apk");
    sign_apk_v1_v2_v3(
        &PathBuf::from(&apk),
        &signed,
        &std::fs::read_to_string(key).unwrap(),
        &std::fs::read_to_string(cert).unwrap(),
        "v1test",
        26,
    )
    .unwrap();

    std::fs::copy(&signed, "/tmp/rust-signed.apk").unwrap();
    let output = std::process::Command::new(apksigner)
        .args(["verify", "--verbose", "--print-certs"])
        .arg(&signed)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{text}");
    assert!(
        text.contains("Verified using v2 scheme (APK Signature Scheme v2): true"),
        "{text}"
    );
    assert!(
        text.contains("Verified using v3 scheme (APK Signature Scheme v3): true"),
        "{text}"
    );

    if let Some(jarsigner) = env("APKSIGNER_RS_JARSIGNER") {
        let output = std::process::Command::new(jarsigner)
            .args(["-verify"])
            .arg(&signed)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let native = verify_apk_signature(&signed).unwrap();
    assert_eq!(native.signer_sha256.len(), 64);
    assert_eq!(native.schemes, vec!["v2".to_owned(), "v3".to_owned()]);

    let mut bytes = std::fs::read(&signed).unwrap();
    let index = bytes.len() / 2;
    bytes[index] ^= 0xff;
    let tampered = dir.path().join("tampered.apk");
    std::fs::write(&tampered, bytes).unwrap();
    assert!(verify_apk_signature(&tampered).is_err());
}
