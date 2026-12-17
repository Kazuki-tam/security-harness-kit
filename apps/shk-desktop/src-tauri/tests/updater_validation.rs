#[path = "../updater_validation.rs"]
mod updater_validation;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use updater_validation::validate_release_key;

#[test]
fn accepts_the_public_example_from_minisign_verify_documentation() {
    // Public verification material from minisign-verify's documentation.
    let text = "untrusted comment: test public key\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
    let encoded = STANDARD.encode(text);
    assert!(validate_release_key(true, false, Some(&encoded)).is_ok());
    assert!(validate_release_key(true, false, Some(&format!(" {encoded}\n"))).is_ok());
}

#[test]
fn missing_keys_require_an_explicit_non_distribution_override() {
    for key in [None, Some(""), Some(" \n")] {
        assert!(validate_release_key(true, false, key).is_err());
        assert!(validate_release_key(true, true, key).is_ok());
        assert!(validate_release_key(false, false, key).is_ok());
    }
}

#[test]
fn rejects_slh_dsa_public_keys() {
    // Public SLH-DSA sample from minisign-verify. 0.3.2 decodes it; the updater must not.
    let text = "untrusted comment: minisign public key EFCDAB8967452301\nU0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM\n";
    let encoded = STANDARD.encode(text);
    for allow_missing in [false, true] {
        let err = validate_release_key(true, allow_missing, Some(&encoded)).unwrap_err();
        assert!(err.contains("Ed25519"), "{err}");
    }
}

#[test]
fn accepts_the_prehashed_ed25519_key_tag() {
    let sample = "untrusted comment: test public key\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
    let mut raw = STANDARD
        .decode(sample.lines().nth(1).unwrap().trim())
        .unwrap();
    raw[..2].copy_from_slice(b"ED");
    let text = format!(
        "untrusted comment: test public key\n{}\n",
        STANDARD.encode(raw)
    );
    assert!(validate_release_key(true, false, Some(&STANDARD.encode(text))).is_ok());
}

#[test]
fn malformed_keys_fail_even_with_the_missing_key_override() {
    for key in [
        "invalid-base64".to_owned(),
        STANDARD.encode([0xff]),
        STANDARD.encode("not a Minisign key"),
    ] {
        for allow_missing in [false, true] {
            assert!(validate_release_key(true, allow_missing, Some(&key)).is_err());
        }
    }
}
