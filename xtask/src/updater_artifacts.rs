use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use minisign_verify::{PublicKey, Signature};
use std::{fs, path::Path};

/// Verify the actual payload/key pairing before release artifacts can be uploaded.
/// Tauri wraps both Minisign public keys and signature text in Base64.
pub fn verify(directory: &Path, encoded_key: &str) -> Result<usize> {
    let key_text = decode_text(encoded_key).context("invalid updater public key encoding")?;
    let key = decode_ed25519_public_key(&key_text)?;
    let mut signatures = Vec::new();
    for entry in fs::read_dir(directory).context("read updater artifact directory")? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        // These are the payload types selected by generate-tauri-latest-json.sh.
        let update_payload =
            name.ends_with(".app.tar.gz") || name.ends_with(".AppImage") || name.ends_with(".exe");
        if update_payload {
            require_regular_file(&path)?;
            require_regular_file(&path.with_file_name(format!("{name}.sig")))
                .context("updater payload is missing its signature")?;
        }
        if name.ends_with(".sig") {
            signatures.push(path);
        }
    }
    if signatures.is_empty() {
        bail!("no updater signatures found");
    }
    signatures.sort();
    for signature_path in &signatures {
        require_regular_file(signature_path)?;
        let payload = signature_path.with_extension("");
        require_regular_file(&payload).context("signature has no regular payload")?;
        let encoded = fs::read_to_string(signature_path).context("read updater signature")?;
        let text = decode_text(&encoded).context("invalid updater signature encoding")?;
        let signature = Signature::decode(&text).context("invalid updater signature")?;
        let bytes = fs::read(&payload).context("read updater payload")?;
        // `allow_legacy` stays true so non-prehashed Ed25519 signatures keep
        // verifying. The key algorithm still has to match the signature.
        key.verify(&bytes, &signature, true)
            .context("updater signature does not match the payload and release public key")?;
    }
    Ok(signatures.len())
}

fn decode_text(encoded: &str) -> Result<String> {
    let bytes = STANDARD.decode(encoded.trim()).context("invalid Base64")?;
    String::from_utf8(bytes).context("invalid UTF-8")
}

/// minisign-verify 0.3.2 also parses SLH-DSA keys. Updater signatures stay on
/// Ed25519 (`Ed`, or `ED` for a prehashed key tag). The public key selects the
/// algorithm, so an SLH-DSA key would trust a different signature scheme.
fn decode_ed25519_public_key(text: &str) -> Result<PublicKey> {
    let key_line = text
        .lines()
        .nth(1)
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .context("invalid updater public key")?;
    let raw = STANDARD
        .decode(key_line)
        .context("invalid updater public key")?;
    let algorithm = raw.get(..2).context("invalid updater public key")?;
    if algorithm != b"Ed" && algorithm != b"ED" {
        bail!("updater public key must be Ed25519; other Minisign algorithms are not accepted");
    }
    PublicKey::decode(text).context("invalid updater public key")
}

fn require_regular_file(path: &Path) -> Result<()> {
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        bail!("updater artifacts must be regular files, not symlinks or directories");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Public sample signature and verification key from minisign-verify's docs.
    const PUBLIC_KEY: &str = "untrusted comment: public example\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
    const SIGNATURE: &str = "untrusted comment: public example\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1633700835\tfile:test\tprehashed\nwLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==";
    /// Public legacy (non-prehashed) Ed25519 vector from minisign-verify. Payload is `test`.
    const LEGACY_SIGNATURE: &str = "untrusted comment: signature from minisign secret key\nRWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\ntrusted comment: timestamp:1555779966\tfile:test\nQtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==";
    /// Public SLH-DSA-SHA2-128s sample key from minisign-verify. Not an updater key.
    const SLH_DSA_PUBLIC_KEY: &str = "untrusted comment: minisign public key EFCDAB8967452301\nU0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM\n";
    /// SLH-DSA-SHA2-128s signature length used by minisign-verify 0.3.2.
    const SLH_DSA_SIGNATURE_BYTES: usize = 7856;

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("sample.app.tar.gz"), b"test").unwrap();
        fs::write(
            dir.path().join("sample.app.tar.gz.sig"),
            STANDARD.encode(SIGNATURE),
        )
        .unwrap();
        dir
    }

    #[test]
    fn verifies_public_sample_and_rejects_modified_payload() {
        let dir = fixture();
        let key = STANDARD.encode(PUBLIC_KEY);
        assert_eq!(verify(dir.path(), &key).unwrap(), 1);
        fs::write(dir.path().join("sample.app.tar.gz"), b"tampered").unwrap();
        assert!(verify(dir.path(), &key).is_err());
    }

    #[test]
    fn rejects_wrong_key_and_malformed_signature() {
        let dir = fixture();
        let mut altered = STANDARD.decode(PUBLIC_KEY.lines().nth(1).unwrap()).unwrap();
        altered[10] ^= 1;
        let wrong_key = STANDARD.encode(format!(
            "untrusted comment: public example\n{}\n",
            STANDARD.encode(altered)
        ));
        assert!(verify(dir.path(), &wrong_key).is_err());
        fs::write(dir.path().join("sample.app.tar.gz.sig"), "invalid").unwrap();
        assert!(verify(dir.path(), &STANDARD.encode(PUBLIC_KEY)).is_err());
    }

    #[test]
    fn rejects_missing_signatures_payloads_and_empty_directories() {
        let key = STANDARD.encode(PUBLIC_KEY);
        let dir = tempfile::tempdir().unwrap();
        assert!(verify(dir.path(), &key).is_err());
        fs::write(dir.path().join("sample.AppImage"), b"test").unwrap();
        assert!(verify(dir.path(), &key).is_err());
        let dir = fixture();
        fs::remove_file(dir.path().join("sample.app.tar.gz")).unwrap();
        assert!(verify(dir.path(), &key).is_err());
    }

    #[test]
    fn rejects_invalid_key_encodings() {
        let dir = fixture();
        for key in [
            "invalid".to_owned(),
            STANDARD.encode([0xff]),
            STANDARD.encode("invalid"),
        ] {
            assert!(verify(dir.path(), &key).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_payloads() {
        let dir = fixture();
        fs::rename(
            dir.path().join("sample.app.tar.gz"),
            dir.path().join("original"),
        )
        .unwrap();
        std::os::unix::fs::symlink("original", dir.path().join("sample.app.tar.gz")).unwrap();
        assert!(verify(dir.path(), &STANDARD.encode(PUBLIC_KEY)).is_err());
    }

    #[test]
    fn accepts_legacy_ed25519_and_prehashed_key_tag() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("sample.app.tar.gz"), b"test").unwrap();
        fs::write(
            dir.path().join("sample.app.tar.gz.sig"),
            STANDARD.encode(LEGACY_SIGNATURE),
        )
        .unwrap();
        let key = STANDARD.encode(PUBLIC_KEY);
        assert_eq!(verify(dir.path(), &key).unwrap(), 1);
        fs::write(dir.path().join("sample.app.tar.gz"), b"tampered").unwrap();
        assert!(verify(dir.path(), &key).is_err());

        let dir = fixture();
        let mut raw = STANDARD
            .decode(PUBLIC_KEY.lines().nth(1).unwrap().trim())
            .unwrap();
        assert_eq!(&raw[..2], b"Ed");
        raw[..2].copy_from_slice(b"ED");
        let prehashed_tag = format!(
            "untrusted comment: public example\n{}\n",
            STANDARD.encode(raw)
        );
        assert_eq!(
            verify(dir.path(), &STANDARD.encode(prehashed_tag)).unwrap(),
            1
        );
    }

    #[test]
    fn rejects_other_algorithms_and_key_ids() {
        let key_id = ed25519_key_id(PUBLIC_KEY);
        let slh_signature = slh_dsa_signature(&key_id);
        Signature::decode(&slh_signature).expect("synthetic SLH-DSA signature should decode");

        let dir = fixture();
        let key = STANDARD.encode(PUBLIC_KEY);
        fs::write(
            dir.path().join("sample.app.tar.gz.sig"),
            STANDARD.encode(&slh_signature),
        )
        .unwrap();
        assert_minisign(&verify(dir.path(), &key).unwrap_err(), |error| {
            matches!(error, minisign_verify::Error::UnexpectedAlgorithm)
        });

        let mut other_id = key_id;
        other_id[0] ^= 0xff;
        let mismatched = with_signature_key_id(SIGNATURE, &other_id);
        Signature::decode(&mismatched).expect("a key-id change should still decode");
        fs::write(
            dir.path().join("sample.app.tar.gz.sig"),
            STANDARD.encode(&mismatched),
        )
        .unwrap();
        assert_minisign(&verify(dir.path(), &key).unwrap_err(), |error| {
            matches!(error, minisign_verify::Error::UnexpectedKeyId)
        });

        PublicKey::decode(SLH_DSA_PUBLIC_KEY).expect("the library accepts an SLH-DSA key");
        let err = verify(dir.path(), &STANDARD.encode(SLH_DSA_PUBLIC_KEY)).unwrap_err();
        assert!(
            err.to_string().contains("Ed25519"),
            "SLH-DSA updater keys must be rejected: {err:?}"
        );
    }

    fn ed25519_key_id(public_key: &str) -> [u8; 8] {
        let raw = STANDARD
            .decode(public_key.lines().nth(1).unwrap().trim())
            .unwrap();
        assert_eq!(&raw[..2], b"Ed");
        raw[2..10].try_into().unwrap()
    }

    fn slh_dsa_signature(key_id: &[u8; 8]) -> String {
        let mut raw = vec![0u8; 2 + 8 + SLH_DSA_SIGNATURE_BYTES];
        raw[..2].copy_from_slice(b"SL");
        raw[2..10].copy_from_slice(key_id);
        format!(
            "untrusted comment: synthetic slh-dsa signature\n{}\ntrusted comment: timestamp:1\tfile:test\thashed",
            STANDARD.encode(raw)
        )
    }

    fn with_signature_key_id(signature: &str, key_id: &[u8; 8]) -> String {
        let mut lines: Vec<String> = signature.lines().map(str::to_owned).collect();
        let mut raw = STANDARD.decode(lines[1].trim()).unwrap();
        raw[2..10].copy_from_slice(key_id);
        lines[1] = STANDARD.encode(raw);
        lines.join("\n")
    }

    fn assert_minisign(err: &anyhow::Error, kind: fn(&minisign_verify::Error) -> bool) {
        assert!(
            err.chain().any(|cause| cause
                .downcast_ref::<minisign_verify::Error>()
                .is_some_and(kind)),
            "{err:?}"
        );
    }
}
