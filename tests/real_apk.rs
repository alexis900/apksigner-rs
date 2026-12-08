use std::path::PathBuf;

use apksigner_rs::verify_apk_signature;

fn fixture() -> Option<PathBuf> {
    std::env::var_os("APKSIGNER_RS_TEST_APK").map(PathBuf::from)
}

#[test]
fn verifies_real_apk_and_rejects_tampered_copy() {
    let Some(apk) = fixture() else {
        eprintln!("skipping: APKSIGNER_RS_TEST_APK is not set");
        return;
    };
    let native = verify_apk_signature(&apk).unwrap();
    assert_eq!(native.signer_sha256.len(), 64);
    assert!(native.schemes.contains(&"v2".to_owned()));

    let mut bytes = std::fs::read(&apk).unwrap();
    let index = bytes.len() / 2;
    bytes[index] ^= 0xff;
    let dir = tempfile::tempdir().unwrap();
    let tampered = dir.path().join("tampered.apk");
    std::fs::write(&tampered, bytes).unwrap();
    assert!(verify_apk_signature(&tampered).is_err());
}
