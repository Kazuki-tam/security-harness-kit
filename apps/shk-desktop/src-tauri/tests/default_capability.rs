//! The desktop window is granted `core:default`. Tauri 2.13 folds sidecar
//! resolution into `core:path:default` and several tray commands into
//! `core:tray:default`. This app bundles no external binary and creates no
//! tray icon, so those commands are denied on the capability. The test reads
//! the generated ACL manifest so a later schema regen that adds another tray
//! default cannot land without an explicit decision.

use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(path: PathBuf) -> Value {
    let raw =
        fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|err| panic!("parse {}: {err}", path.display()))
}

fn string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("expected array, got {value}"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("expected string, got {item}"))
                .to_owned()
        })
        .collect()
}

#[test]
fn default_capability_denies_unused_path_and_tray_commands() {
    let root = manifest_dir();
    let capability = read_json(root.join("capabilities/default.json"));
    let manifests = read_json(root.join("gen/schemas/acl-manifests.json"));

    assert_eq!(capability["identifier"], "default");
    assert_eq!(capability["windows"], serde_json::json!(["main"]));

    let granted = string_list(&capability["permissions"]);
    assert!(
        granted
            .iter()
            .any(|permission| permission == "core:default"),
        "core:default must stay; the app relies on the core window, event, and path commands inside it"
    );
    assert!(
        granted
            .iter()
            .any(|permission| permission == "core:path:deny-resolve-external-bin"),
        "resolve_external_bin resolves a bundled sidecar path and this app has none"
    );

    let path_default = string_list(&manifests["core:path"]["default_permission"]["permissions"]);
    assert!(
        path_default
            .iter()
            .any(|permission| permission == "allow-resolve-external-bin"),
        "core:path:default no longer grants resolve_external_bin; drop the deny only after confirming that"
    );

    let tray_default = string_list(&manifests["core:tray"]["default_permission"]["permissions"]);
    assert!(
        !tray_default.is_empty(),
        "core:tray:default disappeared from the schema; revisit the deny list"
    );
    for permission in &tray_default {
        let command = permission
            .strip_prefix("allow-")
            .unwrap_or_else(|| panic!("tray default permission `{permission}` is not an allow"));
        let deny = format!("core:tray:deny-{command}");
        assert!(
            granted.iter().any(|entry| entry == &deny),
            "missing {deny} for unused tray command `{permission}`"
        );
    }

    // These exist in the 2.13 schema but are not part of core:app:default, so
    // core:default does not grant them. Fail if a future bump pulls them in.
    let app_default = string_list(&manifests["core:app"]["default_permission"]["permissions"]);
    for permission in ["allow-fetch-profile-identifiers", "allow-remove-profile"] {
        assert!(
            !app_default.iter().any(|entry| entry == permission),
            "{permission} joined core:app:default; decide whether to deny it before shipping"
        );
    }
}
