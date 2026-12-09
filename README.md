# apksigner-rs

Native APK Signature Scheme v2/v3 verification in Rust. It does not execute the
Java `apksigner` tool.

## What it does

- Parses the APK Signing Block.
- Verifies the signer signature with RSA PKCS#1 v1.5 or RSA-PSS (SHA-256/SHA-512).
- Recomputes the chunked APK content digest over ZIP entries, central directory
  and EOCD.
- Returns the signer certificate SHA-256 and the schemes present (`v2`, `v3`).
- Rejects tampered APKs, missing v2/v3 blocks, multiple signers and malformed
  length fields.

## Usage

```rust
use apksigner_rs::sign::sign_apk_v1_v2_v3;
use apksigner_rs::verify_apk_signature;

sign_apk_v1_v2_v3(
    std::path::Path::new("unsigned.apk"),
    std::path::Path::new("signed.apk"),
    &std::fs::read_to_string("key.pem")?,
    &std::fs::read_to_string("cert.pem")?,
    "alias",
    26,
)?;

let result = verify_apk_signature(std::path::Path::new("app.apk"))?;
println!("{} {:?}", result.signer_sha256, result.schemes);
```

## Tests

```sh
APKSIGNER_RS_TEST_APK=/path/to/app.apk cargo test
```

## Status

- v2/v3 verification with RSA, ECDSA (P-256/P-384) and DSA: implemented.
- JAR v1 signing (`entry.jar`) with PKCS#8 PEM + certificate: implemented.
- APK v2/v3 signing with PKCS#8 PEM + certificate: implemented.
- APK v1 (JAR) signing for all entries plus v2/v3 combined: implemented.
- PKCS#12 loading (PBES2/PBKDF2/AES) and PEM conversion: implemented.
- HSM/PKCS#11 signing (SoftHSM tested): RSA and ECDSA P-256, JAR and APK v2/v3.
- Part of the effort to remove non-Rust runtime dependencies from
  [fdroidserver-rs](https://github.com/alexis900/fdroidserver-rs).

## License

MIT.
