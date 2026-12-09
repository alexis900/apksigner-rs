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

#[test]
fn generated_pkcs12_roundtrips_and_signs_a_jar() {
    let (Some(keytool), Some(jarsigner)) =
        (env("APKSIGNER_RS_KEYTOOL"), env("APKSIGNER_RS_JARSIGNER"))
    else {
        eprintln!("skipping: keytool or jarsigner env is not set");
        return;
    };
    let password = "generated-test";
    let first = apksigner_rs::pkcs12::generate_rsa_entry(
        "generated",
        "CN=Generated Test, O=F-Droid, C=ES",
        2048,
    )
    .unwrap();
    let second =
        apksigner_rs::pkcs12::generate_rsa_entry("second", "CN=Second Test, O=F-Droid, C=ES", 2048)
            .unwrap();
    let bytes = apksigner_rs::pkcs12::create_pkcs12(&[first, second], password).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p12 = dir.path().join("generated.p12");
    std::fs::write(&p12, &bytes).unwrap();

    let loaded = apksigner_rs::pkcs12::load_pkcs12_entry(&bytes, password, "generated").unwrap();
    let jar = dir.path().join("generated.jar");
    sign_jar_v1(
        "entry.json",
        br#"{"timestamp":1}"#,
        &loaded.key_pem(),
        &loaded.cert_pem(),
        "generated",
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
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let output = std::process::Command::new(&keytool)
        .args([
            "-list",
            "-keystore",
            p12.to_str().unwrap(),
            "-storepass",
            password,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "keytool rejected the generated PKCS#12: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("generated"), "{stdout}");
    assert!(stdout.contains("second"), "{stdout}");
}

#[test]
fn generated_v4_signature_verifies_with_apksigner() {
    let (Some(apk), Some(p12), Some(apksigner)) = (
        env("APKSIGNER_RS_TEST_APK"),
        env("APKSIGNER_RS_TEST_P12"),
        env("APKSIGNER_RS_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK, PKCS#12 or apksigner env is not set");
        return;
    };
    let password = env("APKSIGNER_RS_TEST_P12_PASS").unwrap_or_default();
    let identity =
        apksigner_rs::pkcs12::load_pkcs12(&std::fs::read(p12).unwrap(), &password).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let idsig = dir.path().join("app.apk.idsig");
    apksigner_rs::v4::sign_apk_v4(
        std::path::Path::new(&apk),
        &idsig,
        &identity.key_pem(),
        &identity.cert_pem(),
    )
    .unwrap();
    let output = std::process::Command::new(apksigner)
        .args(["verify", "--v4-signature-file"])
        .arg(&idsig)
        .arg(&apk)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "apksigner rejected the generated v4 signature: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn verifies_a_v1_only_apk_signature() {
    let (Some(apk), Some(apksigner), Some(p12)) = (
        env("APKSIGNER_RS_TEST_APK"),
        env("APKSIGNER_RS_APKSIGNER"),
        env("APKSIGNER_RS_TEST_P12"),
    ) else {
        eprintln!("skipping: APK, apksigner or PKCS#12 env is not set");
        return;
    };
    let password = env("APKSIGNER_RS_TEST_P12_PASS").unwrap_or_default();
    let alias = env("APKSIGNER_RS_TEST_KEY_ALIAS").unwrap_or_default();
    let dir = tempfile::tempdir().unwrap();
    let output_apk = dir.path().join("v1-only.apk");
    let status = std::process::Command::new(apksigner)
        .args([
            "sign",
            "--v1-signing-enabled",
            "true",
            "--v2-signing-enabled",
            "false",
            "--v3-signing-enabled",
            "false",
            "--v4-signing-enabled",
            "false",
            "--ks",
            &p12,
            "--ks-pass",
            &format!("pass:{password}"),
            "--ks-key-alias",
            &alias,
            "--out",
            output_apk.to_str().unwrap(),
        ])
        .arg(&apk)
        .status()
        .unwrap();
    assert!(status.success());
    let signature = apksigner_rs::verify_apk_signature(&output_apk).unwrap();
    assert_eq!(signature.schemes, vec!["v1".to_owned()]);
    assert_eq!(signature.signer_sha256.len(), 64);
}

#[test]
fn jarsigner_compatible_jar_uses_sha1_and_truncates_the_base_name() {
    let (Some(key), Some(cert), Some(jarsigner)) = (
        env("APKSIGNER_RS_TEST_KEY"),
        env("APKSIGNER_RS_TEST_CERT"),
        env("APKSIGNER_RS_JARSIGNER"),
    ) else {
        eprintln!("skipping: key, cert or jarsigner env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let jar = dir.path().join("signer-index.jar");
    apksigner_rs::jar::sign_jar_v1_jarsigner(
        "signer-index.json",
        br#"{"io.example": {"signer": "00"}}"#,
        &std::fs::read_to_string(key).unwrap(),
        &std::fs::read_to_string(cert).unwrap(),
        "neostore-m0",
        &jar,
    )
    .unwrap();

    let mut archive = zip::ZipArchive::new(std::fs::File::open(&jar).unwrap()).unwrap();
    let names: Vec<String> = (0..archive.len())
        .map(|index| {
            archive
                .by_index(index)
                .unwrap()
                .name()
                .unwrap()
                .into_owned()
        })
        .collect();
    assert!(
        names.contains(&"META-INF/NEOSTORE.SF".to_owned()),
        "{names:?}"
    );
    assert!(
        names.contains(&"META-INF/NEOSTORE.RSA".to_owned()),
        "{names:?}"
    );
    let mut manifest = String::new();
    std::io::Read::read_to_string(
        &mut archive.by_name("META-INF/MANIFEST.MF").unwrap(),
        &mut manifest,
    )
    .unwrap();
    assert!(manifest.contains("SHA-1-Digest: "), "{manifest}");
    assert!(!manifest.contains("SHA-256-Digest: "), "{manifest}");

    let signature = apksigner_rs::v1::verify_apk_v1(&jar).unwrap();
    assert_eq!(signature.schemes, vec!["v1".to_owned()]);

    // SHA-1 is disabled by recent JDKs for strict verification, exactly like
    // the jarsigner-produced signer-index.jar upstream ships.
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
