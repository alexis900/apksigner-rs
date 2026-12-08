use std::process::Command;

use apksigner_rs::verify_apk_signature;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn verifies_dsa_v2_apk_against_apksigner() {
    let (Some(apk), Some(apksigner), Some(openssl)) = (
        env("APKSIGNER_RS_TEST_APK"),
        env("APKSIGNER_RS_APKSIGNER"),
        env("APKSIGNER_RS_OPENSSL"),
    ) else {
        eprintln!("skipping: APK, apksigner or openssl env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let params = dir.path().join("dsaparam.pem");
    let key = dir.path().join("dsa-key.pem");
    let cert = dir.path().join("dsa-cert.pem");
    let p12 = dir.path().join("dsa.p12");
    let signed = dir.path().join("dsa.apk");
    let run = |args: &[&str]| {
        let status = Command::new(&openssl).args(args).status().unwrap();
        assert!(status.success());
    };
    run(&["dsaparam", "-out", params.to_str().unwrap(), "2048"]);
    run(&[
        "gendsa",
        "-out",
        key.to_str().unwrap(),
        params.to_str().unwrap(),
    ]);
    run(&[
        "req",
        "-x509",
        "-key",
        key.to_str().unwrap(),
        "-out",
        cert.to_str().unwrap(),
        "-days",
        "2",
        "-subj",
        "/CN=DSA Test",
    ]);
    run(&[
        "pkcs12",
        "-export",
        "-inkey",
        key.to_str().unwrap(),
        "-in",
        cert.to_str().unwrap(),
        "-out",
        p12.to_str().unwrap(),
        "-passout",
        "pass:dsatest",
        "-name",
        "dsa",
    ]);
    let status = Command::new(&apksigner)
        .args([
            "sign",
            "--ks",
            p12.to_str().unwrap(),
            "--ks-pass",
            "pass:dsatest",
            "--ks-key-alias",
            "dsa",
            "--key-pass",
            "pass:dsatest",
            "--v1-signing-enabled",
            "false",
            "--v2-signing-enabled",
            "true",
            "--v3-signing-enabled",
            "false",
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
    assert_eq!(native.schemes, vec!["v2".to_owned()]);
    assert_eq!(native.signer_sha256.len(), 64);
}
