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

#[test]
fn pkcs12_identity_signs_jar_in_rust() {
    let Some(p12) = env("APKSIGNER_RS_TEST_P12") else {
        eprintln!("skipping: PKCS#12 env is not set");
        return;
    };
    let password = env("APKSIGNER_RS_TEST_P12_PASS").unwrap_or_default();
    let Some(jarsigner) = env("APKSIGNER_RS_JARSIGNER") else {
        eprintln!("skipping: jarsigner env is not set");
        return;
    };
    let identity =
        apksigner_rs::pkcs12::load_pkcs12(&std::fs::read(p12).unwrap(), &password).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let jar = dir.path().join("entry.jar");
    sign_jar_v1(
        "entry.json",
        b"{\"timestamp\":1}",
        &identity.key_pem(),
        &identity.cert_pem(),
        "pkcs12",
        &jar,
    )
    .unwrap();
    let output = std::process::Command::new(jarsigner)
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
fn pkcs12_selects_the_entry_requested_by_alias() {
    let (Some(keytool), Some(jarsigner)) =
        (env("APKSIGNER_RS_KEYTOOL"), env("APKSIGNER_RS_JARSIGNER"))
    else {
        eprintln!("skipping: keytool or jarsigner env is not set");
        return;
    };
    let password = "multi-alias-test";
    let dir = tempfile::tempdir().unwrap();
    let p12 = dir.path().join("multi.p12");
    for alias in ["alpha", "beta"] {
        let status = std::process::Command::new(&keytool)
            .args([
                "-genkeypair",
                "-keystore",
                p12.to_str().unwrap(),
                "-storetype",
                "PKCS12",
                "-alias",
                alias,
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "1000",
                "-dname",
                &format!("CN={alias}"),
                "-storepass",
                password,
                "-keypass",
                password,
                "-noprompt",
            ])
            .status()
            .unwrap();
        assert!(status.success(), "keytool could not create alias {alias}");
    }
    let bytes = std::fs::read(&p12).unwrap();
    let alpha = apksigner_rs::pkcs12::load_pkcs12_entry(&bytes, password, "alpha").unwrap();
    let beta = apksigner_rs::pkcs12::load_pkcs12_entry(&bytes, password, "beta").unwrap();
    assert_ne!(alpha.cert_der, beta.cert_der);

    for (alias, identity) in [("alpha", &alpha), ("beta", &beta)] {
        let jar = dir.path().join(format!("{alias}.jar"));
        sign_jar_v1(
            "entry.json",
            br#"{"timestamp":1}"#,
            &identity.key_pem(),
            &identity.cert_pem(),
            alias,
            &jar,
        )
        .unwrap();
        let output = std::process::Command::new(&jarsigner)
            .args(["-verify"])
            .arg(&jar)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "alias {alias} did not produce a valid signature: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    assert!(apksigner_rs::pkcs12::load_pkcs12_entry(&bytes, password, "missing").is_err());
}
