use std::process::Command;

use apksigner_rs::verify_apk_signature;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn verifies_ecdsa_v2_v3_apk_against_apksigner() {
    let (Some(apk), Some(apksigner), Some(openssl)) = (
        env("APKSIGNER_RS_TEST_APK"),
        env("APKSIGNER_RS_APKSIGNER"),
        env("APKSIGNER_RS_OPENSSL"),
    ) else {
        eprintln!("skipping: APK, apksigner or openssl env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("ec-key.pem");
    let cert = dir.path().join("ec-cert.pem");
    let p12 = dir.path().join("ec.p12");
    let signed = dir.path().join("ec.apk");
    let status = Command::new(&openssl)
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            "/CN=EC Test",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new(&openssl)
        .args([
            "pkcs12",
            "-export",
            "-inkey",
            key.to_str().unwrap(),
            "-in",
            cert.to_str().unwrap(),
            "-out",
            p12.to_str().unwrap(),
            "-passout",
            "pass:ectest",
            "-name",
            "ec",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new(&apksigner)
        .args([
            "sign",
            "--ks",
            p12.to_str().unwrap(),
            "--ks-pass",
            "pass:ectest",
            "--ks-key-alias",
            "ec",
            "--key-pass",
            "pass:ectest",
            "--v1-signing-enabled",
            "false",
            "--v2-signing-enabled",
            "true",
            "--v3-signing-enabled",
            "true",
            "--min-sdk-version",
            "26",
            "--out",
            signed.to_str().unwrap(),
            &apk,
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let native = verify_apk_signature(&signed).unwrap();
    assert_eq!(native.schemes, vec!["v2".to_owned(), "v3".to_owned()]);
    assert_eq!(native.signer_sha256.len(), 64);

    let output = Command::new(apksigner)
        .args(["verify", "--verbose"])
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
}
