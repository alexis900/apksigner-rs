use apksigner_rs::jar::sign_jar_v1;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn signed_jar_verifies_with_jarsigner_and_keytool() {
    let (Some(key), Some(cert), Some(jarsigner), Some(keytool)) = (
        env("APKSIGNER_RS_TEST_KEY"),
        env("APKSIGNER_RS_TEST_CERT"),
        env("APKSIGNER_RS_JARSIGNER"),
        env("APKSIGNER_RS_KEYTOOL"),
    ) else {
        eprintln!("skipping: key, cert, jarsigner or keytool env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let jar = dir.path().join("entry.jar");
    sign_jar_v1(
        "entry.json",
        br#"{"timestamp":1,"version":30000}"#,
        &std::fs::read_to_string(key).unwrap(),
        &std::fs::read_to_string(cert).unwrap(),
        "test",
        &jar,
    )
    .unwrap();

    let output = std::process::Command::new(jarsigner)
        .args(["-verify", "-verbose", "-certs"])
        .arg(&jar)
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "jarsigner must verify entry.jar: {combined}"
    );
    assert!(combined.contains("jar verified"), "{combined}");
    let output = std::process::Command::new(keytool)
        .args([
            "-J-Duser.language=en",
            "-J-Duser.country=US",
            "-printcert",
            "-jarfile",
        ])
        .arg(&jar)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Certificate #1"), "{stdout}");
    assert!(stdout.contains("SHA256:"), "{stdout}");
}
