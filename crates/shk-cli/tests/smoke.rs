use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use shk_integrations::USER_PROMPT_HOOK_FAIL_ON;

fn codex_managed_hook_section<'a>(body: &'a str, event: &str, next_event: &str) -> &'a str {
    let start = format!("[[hooks.{event}]]");
    let end = format!("[[hooks.{next_event}]]");
    body.split(&start)
        .nth(1)
        .and_then(|section| section.split(&end).next())
        .unwrap_or("")
}

fn shk_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_shk"))
}

/// Points git (run directly or by `shk`) at an empty global config and no
/// system config, so a developer's `core.hooksPath` or similar cannot leak
/// into temp repositories or have tests write into real hook directories.
fn isolate_git_config(cmd: &mut Command) {
    static EMPTY: std::sync::OnceLock<tempfile::NamedTempFile> = std::sync::OnceLock::new();
    let empty = EMPTY.get_or_init(|| tempfile::NamedTempFile::new().expect("empty git config"));
    cmd.env("GIT_CONFIG_GLOBAL", empty.path())
        .env("GIT_CONFIG_NOSYSTEM", "1");
}

fn shk_cmd() -> Command {
    let mut cmd = Command::new(shk_bin());
    isolate_git_config(&mut cmd);
    cmd
}

/// `tempfile` names are `.tmp` plus six random alphanumeric characters. Those
/// characters can spell a secret-file marker, and a blocking pre-hook then
/// denies the path as `secret_file_access` before content scanning. Retry
/// until the generated directory's own name is not a secret path. Only the
/// leaf name is checked, so an unrelated `TMPDIR` or checkout path cannot
/// fail the test. The check uses `path_is_secret_file`, the same matcher the
/// action guard runs.
fn hook_tempdir() -> tempfile::TempDir {
    hook_tempdir_in(&std::env::temp_dir())
}

fn hook_tempdir_in(parent: &Path) -> tempfile::TempDir {
    for _ in 0..128 {
        let dir = tempfile::tempdir_in(parent).expect("tempdir");
        let name = dir
            .path()
            .file_name()
            .expect("temp dir name")
            .to_string_lossy();
        let sample = format!("fixture-root/{name}/notes.txt");
        if !shk_integrations::path_is_secret_file(&sample) {
            return dir;
        }
    }
    panic!("could not allocate a temp dir whose name avoids secret-file paths");
}

fn git_cmd() -> Command {
    let mut cmd = Command::new("git");
    isolate_git_config(&mut cmd);
    cmd
}

fn canonical_path_text(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// Runs `cmd` with `stdin` piped in, the way editors invoke hook commands.
fn output_with_stdin(cmd: &mut Command, stdin: &str) -> std::process::Output {
    let mut child = cmd
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn command");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait for command")
}

/// `stdout=… stderr=…` for assertion messages.
fn output_log(out: &std::process::Output) -> String {
    format!(
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn synthetic_openai_key(seed: char) -> String {
    format!("sk-proj-{seed}bcdefghijklmnopqrstuvwxyz0123456789")
}

fn init_git_repo(dir: &Path) {
    let init = git_cmd()
        .args(["init"])
        .current_dir(dir)
        .output()
        .expect("git init");
    assert!(
        init.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
}

fn git_commit_all(dir: &Path, message: &str) {
    let add = git_cmd()
        .args(["add", "-A"])
        .current_dir(dir)
        .output()
        .expect("git add");
    assert!(
        add.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr)
    );

    let commit = git_cmd()
        .args([
            "-c",
            "user.name=shk test",
            "-c",
            "user.email=shk@example.invalid",
            "commit",
            "-m",
            message,
        ])
        .current_dir(dir)
        .output()
        .expect("git commit");
    assert!(
        commit.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&commit.stdout),
        String::from_utf8_lossy(&commit.stderr)
    );
}

#[test]
fn scan_basic_fixture() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("fixtures/basic");
    let out = shk_cmd()
        .args([
            "scan",
            &root.display().to_string(),
            "--json",
            "--fail-on",
            "critical",
        ])
        .output()
        .expect("run shk");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    let findings = v["findings"].as_array().expect("findings array");
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "secret.openai_api_key"),
        "expected openai rule hit: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        findings.iter().all(|f| f.get("value_hash").is_none()),
        "value_hash should be opt-in: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn scan_sarif_outputs_code_scanning_shape() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("fixtures/basic");
    let out = shk_cmd()
        .args([
            "scan",
            &root.display().to_string(),
            "--sarif",
            "--fail-on",
            "critical",
        ])
        .output()
        .expect("run shk sarif");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("sarif json");
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(
        v["runs"][0]["tool"]["driver"]["semanticVersion"],
        env!("CARGO_PKG_VERSION")
    );
    let results = v["runs"][0]["results"].as_array().expect("sarif results");
    assert!(
        results
            .iter()
            .any(|r| r["ruleId"] == "secret.openai_api_key"),
        "expected openai rule hit: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        results
            .iter()
            .all(|r| r["properties"].get("valueHash").is_none()),
        "valueHash should be opt-in: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        results
            .iter()
            .all(|r| r.get("partialFingerprints").is_none()),
        "upload-sarif should compute source-aware fingerprints: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn scan_sarif_audit_without_hook_mode_never_blocks() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("finding.txt"), synthetic_openai_key('z'))
        .expect("write fixture");

    let out = shk_cmd()
        .args([
            "scan",
            &dir.path().display().to_string(),
            "--sarif",
            "--audit",
        ])
        .output()
        .expect("run shk sarif audit");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("sarif json");
    let results = report["runs"][0]["results"]
        .as_array()
        .expect("sarif results");
    assert!(!results.is_empty(), "audit should still report findings");
}

#[test]
fn mcp_audit_reports_exit_codes_and_machine_output() {
    let safe = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        safe.path().join(".mcp.json"),
        r#"{"mcpServers":{"safe":{"command":"npx","args":["@scope/pkg@1.2.3"]}}}"#,
    )
    .expect("write safe MCP config");
    let safe_out = shk_cmd()
        .args(["mcp", "audit", &safe.path().display().to_string()])
        .output()
        .expect("run safe MCP audit");
    assert!(
        safe_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&safe_out.stderr)
    );

    let risky = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        risky.path().join(".mcp.json"),
        r#"{"mcpServers":{"filesystem":{"command":"npx","args":["@modelcontextprotocol/server-filesystem@1.2.3","/"]}}}"#,
    )
    .expect("write risky MCP config");
    let json_out = shk_cmd()
        .args([
            "mcp",
            "audit",
            &risky.path().display().to_string(),
            "--json",
        ])
        .output()
        .expect("run MCP JSON audit");
    assert_eq!(json_out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&json_out.stdout).expect("MCP JSON");
    assert_eq!(report["config_files"].as_array().unwrap().len(), 1);
    assert_eq!(report["servers"].as_array().unwrap().len(), 1);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule_id"] == "mcp.broad_filesystem_scope")
    );
    assert_eq!(report["summary"]["by_severity"]["high"], 1);

    let sarif_out = shk_cmd()
        .args([
            "mcp",
            "audit",
            &risky.path().display().to_string(),
            "--sarif",
            "--fail-on",
            "critical",
        ])
        .output()
        .expect("run MCP SARIF audit");
    assert!(sarif_out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).expect("MCP SARIF");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(
        sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|result| result["ruleId"] == "mcp.broad_filesystem_scope")
    );
}

#[test]
fn mcp_audit_never_prints_literal_secrets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let synthetic = synthetic_openai_key('m');
    let config = serde_json::json!({
        "mcpServers": {
            synthetic.clone(): {
                "command": "node",
                "env": { "TOKEN": synthetic.clone() }
            }
        }
    });
    std::fs::write(
        dir.path().join(".mcp.json"),
        serde_json::to_vec(&config).unwrap(),
    )
    .expect("write MCP config");

    for format in ["--json", "--sarif"] {
        let out = shk_cmd()
            .args(["mcp", "audit", &dir.path().display().to_string(), format])
            .output()
            .expect("run MCP audit");
        assert_eq!(out.status.code(), Some(1));
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&synthetic));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(&synthetic));
    }
}

#[test]
fn mcp_audit_parse_failure_is_a_nonfatal_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join(".mcp.json"), "{broken").expect("write broken config");
    let out = shk_cmd()
        .args(["mcp", "audit", &dir.path().display().to_string(), "--json"])
        .output()
        .expect("run MCP audit");
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("MCP JSON");
    assert_eq!(report["findings"][0]["rule_id"], "mcp.config_unreadable");
}

#[test]
fn deps_help_marks_the_commands_experimental() {
    for args in [
        &["deps", "--help"][..],
        &["deps", "audit", "--help"][..],
        &["deps", "update", "--help"][..],
    ] {
        let out = shk_cmd().args(args).output().expect("run deps help");
        assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.starts_with("(experimental) "), "{args:?}: {stdout}");
        assert!(stdout.contains("may still change"), "{args:?}: {stdout}");
    }
}

#[test]
fn deps_update_setting_errors_exit_two_without_output_or_network() {
    let cache = tempfile::tempdir().expect("tempdir");
    for (name, value, message) in [
        (
            "SHK_DEPS_OSV_URL",
            "http://mirror.example.invalid/osv",
            "SHK_DEPS_OSV_URL must be an https:// base URL",
        ),
        (
            "SHK_DEPS_NOW",
            "tomorrow",
            "SHK_DEPS_NOW must be an RFC 3339 time",
        ),
    ] {
        let out = shk_cmd()
            .args(["deps", "update"])
            .env("SHK_DEPS_CACHE_DIR", cache.path())
            .env(name, value)
            .output()
            .expect("run deps update");
        assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
        assert!(out.stdout.is_empty(), "{}", output_log(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("shk deps update: "), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
    }
    assert!(
        std::fs::read_dir(cache.path())
            .expect("read cache dir")
            .next()
            .is_none()
    );
}

#[test]
fn mcp_audit_runtime_errors_exit_two() {
    let missing = tempfile::tempdir().expect("tempdir").path().join("missing");
    let out = shk_cmd()
        .args(["mcp", "audit", &missing.display().to_string()])
        .output()
        .expect("run MCP audit");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("MCP audit failed"));
    assert!(stderr.contains("MCP audit path not found"));

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join(".mcp.json"),
        r#"{"mcpServers":{"demo":{"command":"node","args":["server.js"]}}}"#,
    )
    .expect("write MCP config");
    std::fs::write(dir.path().join("shk.toml"), "[scan").expect("write invalid policy");
    let out = shk_cmd()
        .args(["mcp", "audit", &dir.path().display().to_string()])
        .output()
        .expect("run MCP audit");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("MCP audit failed"));
    assert!(stderr.contains("parse shk.toml"));
}

#[test]
fn scan_with_value_hash_requires_machine_output() {
    let out = shk_cmd()
        .args(["scan", ".", "--with-value-hash"])
        .output()
        .expect("run scan with invalid value hash mode");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`--with-value-hash` requires `--json` or `--sarif`"),
        "{stderr}"
    );
}

#[test]
fn scan_artifacts_checks_gitignored_build_output() {
    let tmp = tempfile::tempdir().expect("tempdir");
    init_git_repo(tmp.path());
    std::fs::write(tmp.path().join(".gitignore"), "dist/\n").expect("write gitignore");
    std::fs::create_dir(tmp.path().join("dist")).expect("mkdir dist");
    std::fs::write(
        tmp.path().join("dist/app.js"),
        format!("const k=\"{}\";", synthetic_openai_key('a')),
    )
    .expect("write bundle");

    // Without --artifacts the default excludes skip dist/, and the scan says
    // so instead of reporting a clean result.
    let out = shk_cmd()
        .args(["scan", "dist"])
        .current_dir(tmp.path())
        .output()
        .expect("run plain scan");
    assert!(out.status.success(), "{}", output_log(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("scan.target_excluded"), "{stdout}");
    assert!(stdout.contains("--artifacts"), "{stdout}");

    let out = shk_cmd()
        .args(["scan", "--artifacts", "dist", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run artifacts scan");
    assert_eq!(out.status.code(), Some(1), "{}", output_log(&out));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    let scanned = v["scanned_paths"].as_array().expect("scanned paths");
    assert_eq!(scanned, &vec![serde_json::json!("dist/app.js")]);

    let out = shk_cmd()
        .args(["scan", "--artifacts", "dist/app.js", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("run single-file artifacts scan");
    assert_eq!(out.status.code(), Some(1), "{}", output_log(&out));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(v["scanned_paths"], serde_json::json!(["dist/app.js"]));
}

#[test]
fn scan_target_excluded_fails_only_at_info_and_hooks_still_scan_contents() {
    let tmp = hook_tempdir();
    init_git_repo(tmp.path());
    std::fs::write(tmp.path().join(".gitignore"), "dist/\n").expect("gitignore");
    std::fs::create_dir(tmp.path().join("dist")).expect("mkdir");
    std::fs::write(tmp.path().join("dist/clean.js"), "const k = 1;\n").expect("clean");
    let secret = tmp.path().join("dist/app.js");
    std::fs::write(
        &secret,
        format!("const k=\"{}\";\n", synthetic_openai_key('a')),
    )
    .expect("secret");

    for fail_on in ["low", "medium", "high", "critical"] {
        let out = shk_cmd()
            .args(["scan", "dist", "--fail-on", fail_on, "--json"])
            .current_dir(tmp.path())
            .output()
            .expect("excluded scan");
        assert!(
            out.status.success(),
            "--fail-on {fail_on}: {}",
            output_log(&out)
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert!(
            v["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| { f["rule_id"] == "scan.target_excluded" && f["severity"] == "info" }),
            "{fail_on}: {v}"
        );
    }
    let info = shk_cmd()
        .args(["scan", "dist", "--fail-on", "info"])
        .current_dir(tmp.path())
        .output()
        .expect("info threshold");
    assert_eq!(info.status.code(), Some(1), "{}", output_log(&info));

    let sarif = shk_cmd()
        .args(["scan", "dist", "--sarif"])
        .current_dir(tmp.path())
        .output()
        .expect("sarif");
    assert!(sarif.status.success(), "{}", output_log(&sarif));
    let v: serde_json::Value = serde_json::from_slice(&sarif.stdout).expect("sarif json");
    assert!(
        v["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ruleId"] == "scan.target_excluded" && r["level"] == "note"),
        "{v}"
    );

    let allow = output_with_stdin(
        shk_cmd()
            .args(["scan", ".", "--hook-mode", "cursor"])
            .current_dir(tmp.path()),
        &serde_json::json!({ "file_path": tmp.path().join("dist/clean.js") }).to_string(),
    );
    assert!(allow.status.success(), "{}", output_log(&allow));
    assert!(
        !String::from_utf8_lossy(&allow.stdout).contains("scan.target_excluded"),
        "{}",
        output_log(&allow)
    );
    let deny = output_with_stdin(
        shk_cmd()
            .args(["scan", ".", "--hook-mode", "cursor"])
            .current_dir(tmp.path()),
        &serde_json::json!({ "file_path": secret }).to_string(),
    );
    assert_eq!(
        deny.status.code(),
        Some(2),
        "hooks still scan excluded file contents: {}",
        output_log(&deny)
    );
}

fn scan_in(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = shk_cmd()
        .arg("scan")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run scan");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn scan_table_reports_columns_without_their_names() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    std::fs::write(
        dir.join("t.csv"),
        "見本商事の担当者,取引先,備考\n見本,見本工業,来週\n",
    )
    .expect("write table");
    let (code, stdout, _) = scan_in(dir, &["t.csv", "--table"]);
    assert_eq!(code, Some(0), "{stdout}");
    assert!(
        stdout.contains("confidential.customer_name  t.csv:1 (column B)"),
        "{stdout}"
    );
    assert!(stdout.contains("Free text, check by eye: C"), "{stdout}");
    assert!(stdout.contains("[table.columns]: A\n"), "{stdout}");
    assert!(!stdout.contains("見本"), "{stdout}");

    let (_, stdout, _) = scan_in(dir, &["t.csv", "--table", "--json"]);
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(report["version"], 1);
    let finding = &report["findings"][0];
    assert_eq!(finding["engine"], "table");
    assert_eq!(finding["classified_by"], "dictionary");
    assert_eq!(finding["location"]["letters"], "B");
    assert_eq!(report["tables"][0]["header"], "confirmed");
    assert!(!stdout.contains("見本"), "{stdout}");

    // Without the option nothing about columns is said.
    let (_, stdout, _) = scan_in(dir, &["t.csv", "--json"]);
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(report["summary"]["total"], 0);
    assert!(report.get("tables").is_none());
}

#[test]
fn scan_table_exit_codes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    std::fs::write(dir.join("t.csv"), "ログインPW,x\nabc,1\n").expect("write table");
    assert_eq!(scan_in(dir, &["t.csv", "--table"]).0, Some(0));

    let policy = |text: &str| std::fs::write(dir.join("shk.toml"), text).expect("write policy");
    policy("[table.columns]\n\"ログインPW\" = \"secret.credential_column\"\n");
    assert_eq!(scan_in(dir, &["t.csv", "--table"]).0, Some(1));
    assert_eq!(scan_in(dir, &["t.csv", "--table", "--audit"]).0, Some(0));
    assert_eq!(scan_in(dir, &["t.csv"]).0, Some(0));

    // A mistake in [table] stops --table only.
    policy("[table.columns]\n\"ログインPW\" = \"password\"\n");
    let (code, _, stderr) = scan_in(dir, &["t.csv", "--table"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("secret.credential_column"), "{stderr}");
    assert!(!stderr.contains("ログイン"), "{stderr}");
    assert_eq!(scan_in(dir, &["t.csv"]).0, Some(0));
}

#[test]
fn scan_table_rejects_options_it_does_not_support() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for flags in [
        &["--table", "--git-history"][..],
        &["--table", "--preview"],
        &["--table", "--ref", "HEAD"],
        &["--table", "--since", "1.day.ago"],
        &["--table", "--max-commits", "1"],
        &["--table", "--artifacts"],
        &["--table", "--sarif"],
        &["--table", "--hook-mode", "cursor"],
        &["--table", "--delimiter", "ab"],
        &["--table", "--delimiter", "a"],
        &["--no-header"],
        &["--no-header", "--sarif"],
        &["--delimiter", ";"],
        &["--delimiter", ";", "--sarif"],
    ] {
        let (code, _, stderr) = scan_in(tmp.path(), flags);
        assert_eq!(code, Some(2), "{flags:?}: {stderr}");
    }
}

#[test]
fn scan_artifacts_rejects_git_modes() {
    // The history options only `require` --git-history, which clap waives
    // for a conflicting flag, so each one is rejected by name.
    for flags in [
        &["--staged"][..],
        &["--git-history"],
        &["--changed-since", "HEAD"],
        &["--preview"],
        &["--ref", "HEAD"],
        &["--since", "1.day.ago"],
        &["--max-commits", "1"],
    ] {
        let out = shk_cmd()
            .args(["scan", "--artifacts"])
            .args(flags)
            .output()
            .expect("run conflicting scan");
        assert_eq!(
            out.status.code(),
            Some(2),
            "{flags:?}: {}",
            output_log(&out)
        );
    }
}

#[test]
fn scan_changed_since_limits_scan_to_changed_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    init_git_repo(tmp.path());
    std::fs::write(tmp.path().join("old.txt"), synthetic_openai_key('a')).expect("write old");
    git_commit_all(tmp.path(), "initial");

    std::fs::write(tmp.path().join("new.txt"), synthetic_openai_key('b')).expect("write new");
    git_commit_all(tmp.path(), "add new");

    let out = shk_cmd()
        .args([
            "scan",
            ".",
            "--changed-since",
            "HEAD~1",
            "--json",
            "--fail-on",
            "critical",
        ])
        .current_dir(tmp.path())
        .output()
        .expect("run changed-since scan");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    let scanned = v["scanned_paths"].as_array().expect("scanned paths");
    assert_eq!(scanned, &vec![serde_json::json!("new.txt")]);
}

#[test]
fn scan_changed_since_allows_missing_path_as_repo_hint() {
    let tmp = tempfile::tempdir().expect("tempdir");
    init_git_repo(tmp.path());
    std::fs::write(tmp.path().join("README.md"), "clean\n").expect("write readme");
    git_commit_all(tmp.path(), "initial");

    let out = shk_cmd()
        .args([
            "scan",
            "does-not-exist",
            "--changed-since",
            "HEAD",
            "--json",
            "--fail-on",
            "critical",
        ])
        .current_dir(tmp.path())
        .output()
        .expect("run changed-since from missing path");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert!(v["scanned_paths"].as_array().unwrap().is_empty(), "{v}");
}

#[cfg(unix)]
#[test]
fn scan_changed_since_does_not_follow_symlinks_by_default() {
    let tmp = tempfile::tempdir().expect("tempdir");
    init_git_repo(tmp.path());
    std::fs::write(tmp.path().join("README.md"), "clean\n").expect("write readme");
    git_commit_all(tmp.path(), "initial");

    let outside = tmp.path().with_extension("outside-secret");
    std::fs::write(&outside, synthetic_openai_key('d')).expect("write outside secret");
    std::os::unix::fs::symlink(&outside, tmp.path().join("linked.txt")).expect("symlink");
    git_commit_all(tmp.path(), "add symlink");

    let out = shk_cmd()
        .args([
            "scan",
            ".",
            "--changed-since",
            "HEAD~1",
            "--json",
            "--fail-on",
            "high",
        ])
        .current_dir(tmp.path())
        .output()
        .expect("run changed-since scan");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert!(
        v["findings"].as_array().unwrap().is_empty(),
        "symlink target should not be scanned by default: {v}"
    );
    assert!(
        v["scanned_paths"].as_array().unwrap().is_empty(),
        "symlink should not be reported as scanned when follow_symlinks=false: {v}"
    );
}

#[test]
fn allowlist_suggest_prints_safe_toml_from_scan_json() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let secret = synthetic_openai_key('c');
    std::fs::write(tmp.path().join("demo.env"), format!("TOKEN={secret}\n")).expect("write demo");
    let report = tmp.path().join("report.json");
    let scan = shk_cmd()
        .args([
            "scan",
            ".",
            "--json",
            "--with-value-hash",
            "--fail-on",
            "critical",
        ])
        .current_dir(tmp.path())
        .output()
        .expect("run scan json");
    assert!(
        scan.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&scan.stderr)
    );
    std::fs::write(&report, &scan.stdout).expect("write report");

    let out = shk_cmd()
        .args([
            "allowlist",
            "suggest",
            "--from",
            &report.display().to_string(),
            "--value-hash",
            "--reason",
            "Intentional fixture",
        ])
        .output()
        .expect("run allowlist suggest");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[[allowlist]]"), "{stdout}");
    assert!(stdout.contains("path = \"demo.env\""), "{stdout}");
    assert!(stdout.contains("value_hash = \"sha256-hmac:"), "{stdout}");
    assert!(!stdout.contains(&secret), "{stdout}");
}

#[test]
fn scan_json_reports_ai_context_findings() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("prompt.md"),
        "safe prefix \u{E0000} hidden tag\n",
    )
    .expect("write prompt");

    let out = shk_cmd()
        .args(["scan", ".", "--json", "--fail-on", "critical"])
        .current_dir(tmp.path())
        .output()
        .expect("run shk");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    let findings = v["findings"].as_array().expect("findings array");
    assert!(
        findings.iter().any(|f| {
            f["rule_id"] == "ai_context.unicode_tag_chars"
                && f["kind"] == "ai-context"
                && f["severity"] == "high"
                && f["redacted_value"] == "[REDACTED]"
        }),
        "expected ai-context rule hit: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn hook_audit_mode_logs_findings_but_exits_zero() {
    use std::io::Write;

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("shk.toml"), "").expect("write policy");
    let secret = synthetic_openai_key('z');
    let secret_path = tmp.path().join("secret.txt");
    std::fs::write(
        &secret_path,
        format!("// not real credential: synthetic detector fixture value only\ntoken={secret}\n"),
    )
    .expect("write secret");
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": secret_path.to_str().unwrap(),
    }))
    .expect("hook payload");

    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor", "--audit"])
        .current_dir(tmp.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            child.wait_with_output()
        })
        .expect("run shk audit scan");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).expect("hook json");
    assert_eq!(stdout["permission"], "allow");

    let audit_log = std::fs::read_to_string(tmp.path().join(".shk/audit.log")).expect("audit log");
    let entry: serde_json::Value =
        serde_json::from_str(audit_log.lines().next().expect("audit entry")).expect("audit json");
    assert!(entry["finding_count"].as_u64().unwrap_or(0) > 0, "{entry}");
}

#[test]
fn mask_stdin_fixture() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("fixtures/pii.txt");
    let data = std::fs::read_to_string(&fixture).unwrap();
    let out = shk_cmd()
        .args(["mask", "--json"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.as_mut().unwrap().write_all(data.as_bytes())?;
            c.wait_with_output()
        })
        .expect("mask");
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!v["findings"].as_array().unwrap().is_empty());
}

#[test]
fn mask_partial_redaction_json_preserves_edges() {
    use std::io::Write;

    // not real credential: synthetic detector fixture value only
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    let out = shk_cmd()
        .args(["mask", "--json", "--redaction", "partial"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(format!("token={secret}\n").as_bytes())?;
            c.wait_with_output()
        })
        .expect("partial mask");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let masked = v["masked_content"].as_str().unwrap_or_default();
    assert!(masked.contains("sk-p[REDACTED]6789"), "{masked}");
    assert!(!masked.contains(secret), "{masked}");
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f.get("value_hash").is_none()),
        "mask JSON should not expose value hashes: {v}"
    );
}

#[test]
fn mask_min_severity_filters_lower_risk_findings() {
    use std::io::Write;

    let out = shk_cmd()
        .args(["mask", "--json", "--min-severity", "high"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(b"contact hello@example.com\n")?;
            c.wait_with_output()
        })
        .expect("mask with high min severity");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["masked_content"], "contact hello@example.com\n");
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v}");
}

#[test]
fn mask_binary_stdin_passes_through() {
    use std::io::Write;

    let data = b"abc\0def".to_vec();
    let out = shk_cmd()
        .args(["mask"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(&data)?;
            c.wait_with_output()
        })
        .expect("mask binary");
    assert!(out.status.success());
    assert_eq!(out.stdout, data);
}

#[test]
fn mask_docx_requires_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("report.docx");
    let secret = synthetic_openai_key('a');
    create_minimal_docx(&input, &secret);

    let out = shk_cmd()
        .args(["mask", input.to_str().unwrap()])
        .current_dir(dir.path())
        .output()
        .expect("mask docx without output");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Office document masking requires --output"),
        "{stderr}"
    );
}

#[test]
fn mask_docx_writes_redacted_output() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let input = dir.path().join("report.docx");
    let output = dir.path().join("report.redacted.docx");
    let secret = synthetic_openai_key('a');
    create_minimal_docx(&input, &format!("token={secret}"));

    let out = shk_cmd()
        .args([
            "mask",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("mask docx");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["masked_content"], "[DOCUMENT_WRITTEN]");
    assert!(!v["findings"].as_array().unwrap().is_empty());

    let redacted = read_docx_document_xml(&output);
    assert!(redacted.contains("[REDACTED]"), "{redacted}");
    assert!(!redacted.contains(&secret), "{redacted}");

    let original = read_docx_document_xml(&input);
    assert!(original.contains(&secret), "{original}");
}

#[test]
fn mask_xlsx_writes_redacted_output() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let input = dir.path().join("workbook.xlsx");
    let output = dir.path().join("workbook.redacted.xlsx");
    let shared_secret = synthetic_openai_key('a');
    let inline_secret = synthetic_openai_key('b');
    create_minimal_xlsx(&input, &shared_secret, &inline_secret);

    let out = shk_cmd()
        .args([
            "mask",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("mask xlsx");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["masked_content"], "[DOCUMENT_WRITTEN]");
    assert!(v["findings"].as_array().unwrap().len() >= 2, "{v}");

    let shared = read_zip_entry(&output, "xl/sharedStrings.xml");
    let sheet = read_zip_entry(&output, "xl/worksheets/sheet1.xml");
    assert!(shared.contains("[REDACTED]"), "{shared}");
    assert!(sheet.contains("[REDACTED]"), "{sheet}");
    assert!(!shared.contains(&shared_secret), "{shared}");
    assert!(!sheet.contains(&inline_secret), "{sheet}");
}

#[test]
fn mask_pptx_writes_redacted_output() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let input = dir.path().join("slides.pptx");
    let output = dir.path().join("slides.redacted.pptx");
    let secret = synthetic_openai_key('a');
    create_minimal_pptx(&input, &secret);

    let out = shk_cmd()
        .args([
            "mask",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("mask pptx");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["masked_content"], "[DOCUMENT_WRITTEN]");
    assert!(!v["findings"].as_array().unwrap().is_empty());

    let slide = read_zip_entry(&output, "ppt/slides/slide1.xml");
    assert!(slide.contains("[REDACTED]"), "{slide}");
    assert!(!slide.contains(&secret), "{slide}");
}

fn deflated_zip_options() -> zip::write::SimpleFileOptions {
    zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)
}

fn create_minimal_docx(path: &Path, text: &str) {
    let file = std::fs::File::create(path).unwrap();
    let mut zip = zip::ZipWriter::new(file);

    zip.start_file("[Content_Types].xml", deflated_zip_options())
        .unwrap();
    zip.write_all(
        br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
    )
    .unwrap();

    zip.start_file("word/document.xml", deflated_zip_options())
        .unwrap();
    write!(
        zip,
        r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"#
    )
    .unwrap();
    zip.finish().unwrap();
}

fn create_minimal_xlsx(path: &Path, shared_text: &str, inline_text: &str) {
    let file = std::fs::File::create(path).unwrap();
    let mut zip = zip::ZipWriter::new(file);

    zip.start_file("[Content_Types].xml", deflated_zip_options())
        .unwrap();
    zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#).unwrap();

    zip.start_file("xl/workbook.xml", deflated_zip_options())
        .unwrap();
    zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"#).unwrap();

    zip.start_file("xl/sharedStrings.xml", deflated_zip_options())
        .unwrap();
    write!(
        zip,
        r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>{shared_text}</t></si></sst>"#
    )
    .unwrap();

    zip.start_file("xl/worksheets/sheet1.xml", deflated_zip_options())
        .unwrap();
    write!(
        zip,
        r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{inline_text}</t></is></c></row></sheetData></worksheet>"#
    )
    .unwrap();
    zip.finish().unwrap();
}

fn create_minimal_pptx(path: &Path, text: &str) {
    let file = std::fs::File::create(path).unwrap();
    let mut zip = zip::ZipWriter::new(file);

    zip.start_file("[Content_Types].xml", deflated_zip_options())
        .unwrap();
    zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#).unwrap();

    zip.start_file("ppt/presentation.xml", deflated_zip_options())
        .unwrap();
    zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:sldIdLst/></p:presentation>"#).unwrap();

    zip.start_file("ppt/slides/slide1.xml", deflated_zip_options())
        .unwrap();
    write!(
        zip,
        r#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#
    )
    .unwrap();
    zip.finish().unwrap();
}

fn read_docx_document_xml(path: &Path) -> String {
    read_zip_entry(path, "word/document.xml")
}

fn read_zip_entry(path: &Path, name: &str) -> String {
    let file = std::fs::File::open(path).unwrap();
    let mut zip = zip::ZipArchive::new(file).unwrap();
    let mut entry = zip.by_name(name).unwrap();
    let mut body = String::new();
    use std::io::Read;
    entry.read_to_string(&mut body).unwrap();
    body
}

#[test]
fn mask_hook_mode_cursor_returns_masked_content() {
    use std::io::Write;

    // not real credential: synthetic detector fixture value only
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    let stdin = serde_json::to_string(&serde_json::json!({
        "prompt": format!("please inspect this token: {secret}")
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["mask", "--hook-mode", "cursor"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("mask hook");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["permission"], "allow");
    let masked = v["masked_content"].as_str().unwrap_or_default();
    assert!(masked.contains("[REDACTED]"), "{masked}");
    assert!(masked.contains("please inspect this token:"), "{masked}");
    assert!(!masked.contains(secret), "{masked}");
}

#[test]
fn mask_hook_mode_masks_file_segments_without_headings() {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    // not real credential: synthetic detector fixture values only
    let file_secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    let prompt_secret = "sk-proj-zyxwvutsrqponmlkjihgfedcba9876543210";
    std::fs::write(dir.path().join("app.txt"), format!("TOKEN={file_secret}\n")).unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "beforeReadFile",
        "file_path": "app.txt",
        "prompt": format!("also check {prompt_secret}")
    }))
    .unwrap();
    let out = shk_cmd()
        .current_dir(dir.path())
        .args(["mask", "--hook-mode", "cursor"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("mask hook");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let masked = v["masked_content"].as_str().unwrap_or_default();
    assert_eq!(masked, "TOKEN=[REDACTED]\n\n---\nalso check [REDACTED]");
    assert!(!masked.contains(file_secret) && !masked.contains(prompt_secret));
}

#[test]
fn mask_hook_mode_clean_payload_does_not_echo_content() {
    use std::io::Write;

    let clean = "ordinary project note without sensitive values";
    let stdin = serde_json::to_string(&serde_json::json!({
        "prompt": clean
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["mask", "--hook-mode", "cursor"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("mask hook");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["permission"], "allow");
    assert!(v.get("masked_content").is_none(), "{v}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(clean),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn ci_init_github_dry_run_prints_workflow() {
    let out = shk_cmd()
        .args(["ci", "init", "github", "--dry-run"])
        .output()
        .expect("ci init github dry-run");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Generated by shk"), "{stdout}");
    assert!(stdout.contains("gh release download"), "{stdout}");
    assert!(
        stdout.contains(concat!("SHK_VERSION=v", env!("CARGO_PKG_VERSION"))),
        "{stdout}"
    );
    // The tag has to be read back through the variable. Inlining it leaves
    // SHK_VERSION unused, which fails shellcheck SC2034 and so actionlint.
    assert!(
        stdout.contains(r#"gh release download "$SHK_VERSION" -R "$REPO""#),
        "{stdout}"
    );
    assert!(stdout.contains("sha256sum -c"), "{stdout}");
    assert!(
        stdout.contains("shk scan --json --fail-on high -- ."),
        "{stdout}"
    );
}

#[test]
fn ci_init_github_writes_workflow_and_refuses_overwrite() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let out = shk_cmd()
        .args(["ci", "init", "github"])
        .current_dir(tmp.path())
        .output()
        .expect("ci init github");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let workflow_path = tmp.path().join(".github/workflows/shk.yml");
    let workflow = std::fs::read_to_string(&workflow_path).expect("workflow");
    assert!(workflow.contains("shk scan --json --fail-on high -- ."));
    assert!(workflow.contains("permissions:\n  contents: read"));
    assert!(workflow.contains("cancel-in-progress: true"));

    let out = shk_cmd()
        .args(["ci", "init", "github"])
        .current_dir(tmp.path())
        .output()
        .expect("ci init github overwrite");

    assert!(!out.status.success(), "overwrite should fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("use --force to overwrite"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ci_init_github_force_keeps_an_existing_checkout_sha_pin() {
    const PINNED: &str = "uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7";
    let tmp = tempfile::tempdir().expect("tempdir");
    let generate = |extra: &[&str]| {
        let out = shk_cmd()
            .args(["ci", "init", "github", "--fail-on", "high"])
            .args(extra)
            .current_dir(tmp.path())
            .output()
            .expect("ci init github");
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    generate(&["--shk-version", "v0.8.0"]);
    let workflow_path = tmp.path().join(".github/workflows/shk.yml");
    let generated = std::fs::read_to_string(&workflow_path).expect("workflow");
    assert!(
        generated.contains("uses: actions/checkout@v7\n"),
        "{generated}"
    );
    let pinned = generated.replace("uses: actions/checkout@v7", PINNED);
    std::fs::write(&workflow_path, &pinned).expect("pin checkout");

    let preview = generate(&["--force", "--dry-run", "--shk-version", "v0.8.1"]);
    let out = generate(&["--force", "--shk-version", "v0.8.1"]);

    let expected = pinned.replace("SHK_VERSION=v0.8.0", "SHK_VERSION=v0.8.1");
    assert_ne!(expected, pinned);
    let regenerated = std::fs::read_to_string(&workflow_path).expect("workflow");
    assert_eq!(regenerated, expected);
    assert_eq!(String::from_utf8_lossy(&preview.stdout), expected);
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("Kept the existing commit SHA pin for actions/checkout"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn doctor_workflows_reports_and_fixes_missing_persist_credentials() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("shk.toml"), "").expect("write policy");
    let workflows_dir = tmp.path().join(".github/workflows");
    std::fs::create_dir_all(&workflows_dir).expect("create workflows dir");
    let workflow_path = workflows_dir.join("ci.yml");
    std::fs::write(
        &workflow_path,
        "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n        with:\n          fetch-depth: 0\n",
    )
    .expect("write workflow");

    let report = shk_cmd()
        .args(["doctor", "workflows"])
        .current_dir(tmp.path())
        .output()
        .expect("doctor workflows");
    assert!(report.status.success(), "doctor workflows should exit 0");
    let stdout = String::from_utf8_lossy(&report.stdout);
    assert!(stdout.contains(".github/workflows/ci.yml:7"), "{stdout}");

    let fixed = shk_cmd()
        .args(["doctor", "workflows", "--fix"])
        .current_dir(tmp.path())
        .output()
        .expect("doctor workflows --fix");
    assert!(
        fixed.status.success(),
        "doctor workflows --fix should exit 0"
    );

    let contents = std::fs::read_to_string(&workflow_path).expect("read workflow");
    assert!(
        contents.contains(
            "        with:\n          persist-credentials: false\n          fetch-depth: 0"
        ),
        "{contents}"
    );

    let recheck = shk_cmd()
        .args(["doctor", "workflows"])
        .current_dir(tmp.path())
        .output()
        .expect("doctor workflows recheck");
    assert!(
        String::from_utf8_lossy(&recheck.stdout).contains("workflows: OK"),
        "stdout={}",
        String::from_utf8_lossy(&recheck.stdout)
    );
}

#[test]
fn doctor_workflows_fix_requires_project_policy() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let workflows_dir = tmp.path().join(".github/workflows");
    std::fs::create_dir_all(&workflows_dir).expect("create workflows dir");
    std::fs::write(
        workflows_dir.join("ci.yml"),
        "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v6\n",
    )
    .expect("write workflow");

    let out = shk_cmd()
        .args(["doctor", "workflows", "--fix"])
        .current_dir(tmp.path())
        .output()
        .expect("doctor workflows --fix without policy");

    assert!(!out.status.success(), "should fail without shk.toml");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("requires a project shk.toml"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ci_init_github_rejects_invalid_fail_on_at_clap_layer() {
    let out = shk_cmd()
        .args(["ci", "init", "github", "--dry-run", "--fail-on", "bogus"])
        .output()
        .expect("ci init github invalid fail-on");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid value 'bogus'"), "stderr={stderr}");
}

#[test]
fn ci_init_github_rejects_unsafe_shk_version() {
    let out = shk_cmd()
        .args([
            "ci",
            "init",
            "github",
            "--dry-run",
            "--shk-version",
            "; rm -rf /",
        ])
        .output()
        .expect("ci init github unsafe shk-version");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid --shk-version"), "stderr={stderr}");
}

#[test]
fn ci_init_github_warns_when_audit_combined_with_fail_on() {
    let out = shk_cmd()
        .args([
            "ci",
            "init",
            "github",
            "--dry-run",
            "--mode",
            "audit",
            "--fail-on",
            "critical",
        ])
        .output()
        .expect("ci init github audit warn");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("shk scan --json --audit -- ."), "{stdout}");
    assert!(!stdout.contains("--fail-on"), "{stdout}");
    assert!(
        stderr.contains("--fail-on is ignored when --mode audit"),
        "stderr={stderr}"
    );
}

#[test]
fn mask_hook_mode_claude_post_returns_replacement_output() {
    use std::io::Write;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // not real credential: synthetic detector fixture value only
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    let stdin = serde_json::to_string(&serde_json::json!({
        "tool_name": "mcp__demo__read",
        "tool_response": {
            "data": {
                "value": secret
            }
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["mask", "--hook-mode", "claude-code", "--post"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("mask hook");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    // A PostToolUse block leaves Claude the original output, so the masked
    // copy replaces it through `updatedToolOutput`, in the output's own shape.
    assert!(v.get("decision").is_none(), "{v}");
    let hook_output = &v["hookSpecificOutput"];
    assert_eq!(hook_output["hookEventName"], "PostToolUse");
    assert!(hook_output.get("permissionDecision").is_none(), "{v}");
    assert_eq!(
        hook_output["updatedToolOutput"]["data"]["value"],
        "[REDACTED]"
    );
    assert_eq!(
        hook_output["updatedMCPToolOutput"]["data"]["value"],
        "[REDACTED]"
    );
    assert!(!v.to_string().contains(secret), "{v}");
}

#[test]
fn mask_hook_mode_claude_post_notices_unmasked_json_numbers() {
    use std::io::Write;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // not real credential: synthetic detector fixture value only
    let card = 4_111_111_111_111_111u64;
    let stdin = serde_json::to_string(&serde_json::json!({
        "tool_name": "mcp__billing__get_card",
        "tool_response": { "card": card }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["mask", "--hook-mode", "claude-code", "--post"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("mask hook");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let context = v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or_default();
    assert!(context.contains("could not be masked"), "{v}");
    assert_eq!(v["hookSpecificOutput"]["updatedToolOutput"]["card"], card);
    assert!(
        !v["systemMessage"]
            .as_str()
            .unwrap_or_default()
            .contains("no sensitive content detected"),
        "{v}"
    );
}

#[test]
fn scan_json_reports_suppressed_and_deduplicated_fields() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(dir.path().join("dupe.txt"), format!("{secret}\n{secret}\n")).unwrap();
    let out = shk_cmd()
        .args([
            "scan",
            &dir.path().display().to_string(),
            "--json",
            "--fail-on",
            "critical",
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v.get("suppressed").is_some(), "{v}");
    assert_eq!(v["deduplicated"], 1, "{v}");
}

#[test]
fn scan_human_output_hides_skip_details_by_default() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("blob.dat"), b"abc\0def").unwrap();

    let out = shk_cmd()
        .args([
            "scan",
            &dir.path().display().to_string(),
            "--fail-on",
            "critical",
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0 findings"), "{stdout}");
    assert!(
        stdout.contains("Skipped 1 files; use --verbose to show details."),
        "{stdout}"
    );
    assert!(!stdout.contains("scan.binary_skipped"), "{stdout}");
}

#[test]
fn scan_verbose_human_output_shows_skip_details() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("blob.dat"), b"abc\0def").unwrap();

    let out = shk_cmd()
        .args([
            "scan",
            &dir.path().display().to_string(),
            "--fail-on",
            "critical",
            "--verbose",
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("1 findings"), "{stdout}");
    assert!(stdout.contains("scan.binary_skipped"), "{stdout}");
}

#[test]
fn scan_detects_custom_rule_from_policy() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        r#"
[rules]
internal_terms = true

[[custom_rules]]
id = "internal.project_codename"
pattern = "ProjectNebula|社外秘"
severity = "high"
kind = "internal"
message = "Internal confidential term detected"
"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("notes.txt"), "launch ProjectNebula\n").unwrap();

    let out = shk_cmd()
        .args(["scan", ".", "--json", "--fail-on", "critical"])
        .current_dir(dir.path())
        .output()
        .expect("scan custom");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "internal.project_codename"),
        "{v}"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("ProjectNebula"));
}

#[test]
fn project_root_flag_resolves_policy_from_subdirectory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        r#"
[rules]
internal_terms = true

[[custom_rules]]
id = "internal.project_codename"
pattern = "ProjectNebula"
severity = "high"
kind = "internal"
"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("src/notes.txt"), "launch ProjectNebula\n").unwrap();

    // Run from the subdirectory; --project-root must pull in the root shk.toml.
    let out = shk_cmd()
        .args([
            "--project-root",
            &dir.path().display().to_string(),
            "scan",
            "src",
            "--json",
            "--fail-on",
            "critical",
        ])
        .current_dir(dir.path().join("src"))
        .output()
        .expect("scan with project root");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "internal.project_codename"),
        "{v}"
    );
}

#[test]
fn scan_includes_hidden_files_but_not_git_dir() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env"), "GREETING=hello\n").unwrap();
    std::fs::write(dir.path().join("dev.env"), "GREETING=hello\n").unwrap();
    // A stray .git directory must not be descended into even though hidden
    // files are now included.
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    std::fs::write(dir.path().join(".git/config"), "[core]\n").unwrap();

    let out = shk_cmd()
        .args(["scan", ".", "--json", "--fail-on", "critical"])
        .current_dir(dir.path())
        .output()
        .expect("scan hidden files");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let scanned: Vec<&str> = v["scanned_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p.as_str())
        .collect();
    assert!(scanned.iter().any(|p| p.ends_with(".env")), "{v}");
    assert!(scanned.iter().any(|p| p.ends_with("dev.env")), "{v}");
    assert!(!scanned.iter().any(|p| p.contains(".git/")), "{v}");
}

#[test]
fn project_root_flag_rejects_missing_directory() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist");
    let out = shk_cmd()
        .args([
            "--project-root",
            &missing.display().to_string(),
            "scan",
            ".",
        ])
        .current_dir(dir.path())
        .output()
        .expect("scan with missing project root");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--project-root"), "{stderr}");
}

#[test]
fn scan_target_uses_current_dir_policy() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        r#"
[rules]
internal_terms = true

[[custom_rules]]
id = "internal.project_codename"
pattern = "ProjectNebula"
severity = "high"
kind = "internal"
"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("src/notes.txt"), "launch ProjectNebula\n").unwrap();

    let out = shk_cmd()
        .args(["scan", "src", "--json", "--fail-on", "critical"])
        .current_dir(dir.path())
        .output()
        .expect("scan target");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "internal.project_codename"),
        "{v}"
    );
}

#[test]
fn scan_rejects_invalid_fail_on() {
    let out = shk_cmd()
        .args(["scan", ".", "--fail-on", "critcal"])
        .output()
        .expect("scan invalid fail-on");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid value 'critcal'"), "{stderr}");
    assert!(
        stderr.contains("[possible values: info, low, medium, high, critical]"),
        "{stderr}"
    );
}

#[test]
fn scan_missing_target_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist.txt");
    let out = shk_cmd()
        .args(["scan", missing.to_str().unwrap(), "--json"])
        .current_dir(dir.path())
        .output()
        .expect("scan missing target");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("scan target does not exist"), "{stderr}");
}

#[test]
fn scan_staged_rejects_oversized_blob_before_content_scan() {
    let tmp = tempfile::tempdir().expect("tempdir");
    init_git_repo(tmp.path());
    std::fs::write(
        tmp.path().join("shk.toml"),
        "[scan]\nmax_file_size_bytes = 8\n",
    )
    .expect("write policy");
    std::fs::write(tmp.path().join("large.txt"), b"123456789").expect("write large blob");
    let add = git_cmd()
        .args(["add", "shk.toml", "large.txt"])
        .current_dir(tmp.path())
        .output()
        .expect("git add");
    assert!(add.status.success());

    let out = shk_cmd()
        .args(["scan", "--staged", "--json", "--fail-on", "critical"])
        .current_dir(tmp.path())
        .output()
        .expect("scan staged oversized blob");

    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("scan json");
    assert!(report["findings"].as_array().is_some_and(|findings| {
        findings
            .iter()
            .any(|finding| finding["rule_id"] == "scan.file_too_large")
    }));
}

#[test]
fn scan_staged_outside_git_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["scan", "--staged"])
        .current_dir(dir.path())
        .output()
        .expect("scan staged outside git");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("shk scan --staged requires a Git repository"),
        "{stderr}"
    );
}

#[test]
fn scan_staged_reads_index_not_worktree() {
    let dir = tempfile::tempdir().unwrap();
    let init = git_cmd()
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .expect("git init");
    assert!(
        init.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
    let path = dir.path().join("secret.txt");
    std::fs::write(
        &path,
        // not real credential: synthetic detector fixture value only
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    git_cmd()
        .args(["add", "secret.txt"])
        .current_dir(dir.path())
        .output()
        .expect("git add");
    std::fs::write(&path, "clean worktree\n").unwrap();

    let out = shk_cmd()
        .args(["scan", "--staged", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("scan staged");

    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "secret.openai_api_key"),
        "{v}"
    );
}

#[test]
fn scan_staged_respects_policy_exclude() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    std::fs::write(
        dir.path().join("shk.toml"),
        "[scan]\nexclude = [\"vendor/**\"]\n",
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("vendor")).unwrap();
    let secret = synthetic_openai_key('d');
    std::fs::write(dir.path().join("vendor/secret.txt"), format!("{secret}\n")).unwrap();
    let add = git_cmd()
        .args(["add", "vendor/secret.txt"])
        .current_dir(dir.path())
        .output()
        .expect("git add");
    assert!(
        add.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr)
    );

    let out = shk_cmd()
        .args(["scan", "--staged", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("scan staged");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["scanned_paths"].as_array().unwrap().is_empty(), "{v}");
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v}");
}

#[test]
fn scan_staged_skips_submodule_gitlink_entries() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());

    let path = dir.path().join("secret.txt");
    std::fs::write(
        &path,
        // not real credential: synthetic detector fixture value only
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    git_cmd()
        .args(["add", "secret.txt"])
        .current_dir(dir.path())
        .output()
        .expect("git add");
    // Stage a gitlink (submodule bump) without needing a real submodule. The
    // referenced commit does not exist in this repository's object database,
    // mirroring how submodule commits are unreadable from the superproject.
    let stage_gitlink = git_cmd()
        .args([
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,vendor/submodule",
        ])
        .current_dir(dir.path())
        .output()
        .expect("git update-index");
    assert!(
        stage_gitlink.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&stage_gitlink.stdout),
        String::from_utf8_lossy(&stage_gitlink.stderr)
    );

    let out = shk_cmd()
        .args(["scan", "--staged", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("scan staged");

    // Exit 1 (finding) — not exit 2 from a failed `git show :vendor/submodule`.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "secret.openai_api_key"),
        "{v}"
    );
    assert!(
        !v["scanned_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap_or_default() == "vendor/submodule"),
        "{v}"
    );
}

#[test]
fn scan_git_history_detects_removed_secret() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());

    std::fs::write(
        dir.path().join("secret.txt"),
        // not real credential: synthetic detector fixture value only
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    git_commit_all(dir.path(), "add secret fixture");

    std::fs::remove_file(dir.path().join("secret.txt")).unwrap();
    git_commit_all(dir.path(), "remove secret fixture");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("scan git history");

    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "secret.openai_api_key"
                && f["file"]
                    .as_str()
                    .unwrap_or_default()
                    .ends_with(":secret.txt")),
        "{v}"
    );
    assert!(
        v["scanned_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap_or_default().ends_with(":secret.txt")),
        "{v}"
    );
}

#[test]
fn scan_git_history_handles_large_candidate_sets_without_deadlock() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());

    // Enough candidate paths that the cat-file --batch-check queries and
    // responses both exceed a typical 64KB OS pipe buffer; a sequential
    // write-all-then-read implementation deadlocks here.
    for i in 0..2500 {
        std::fs::write(
            dir.path().join(format!("file-{i:04}.txt")),
            format!("plain content {i}\n"),
        )
        .unwrap();
    }
    git_commit_all(dir.path(), "add many files");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("scan git history");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["scanned_paths"].as_array().unwrap().len(), 2500, "{v}");
}

#[test]
fn scan_git_history_scans_duplicate_blob_once() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());

    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(dir.path().join("a.txt"), format!("{secret}\n")).unwrap();
    std::fs::write(dir.path().join("b.txt"), format!("{secret}\n")).unwrap();
    git_commit_all(dir.path(), "add duplicate blob fixture");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--json", "--fail-on", "critical"])
        .current_dir(dir.path())
        .output()
        .expect("scan git history");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(
        findings
            .iter()
            .filter(|f| f["rule_id"] == "secret.openai_api_key")
            .count(),
        1,
        "{v}"
    );
}

#[test]
fn scan_git_history_labels_binary_skip_with_commit_path() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    std::fs::write(dir.path().join("blob.dat"), b"abc\0def").unwrap();
    git_commit_all(dir.path(), "add binary fixture");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--json", "--fail-on", "critical"])
        .current_dir(dir.path())
        .output()
        .expect("scan git history");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    let file = findings
        .iter()
        .find(|f| f["rule_id"] == "scan.binary_skipped")
        .and_then(|f| f["file"].as_str())
        .unwrap_or_default();
    assert!(file.contains(':'), "{v}");
    assert!(file.ends_with(":blob.dat"), "{v}");
}

#[test]
fn scan_git_history_outside_git_exits_2() {
    let dir = tempfile::tempdir().unwrap();

    let out = shk_cmd()
        .args(["scan", "--git-history"])
        .current_dir(dir.path())
        .output()
        .expect("scan git history outside git");

    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("shk scan --git-history requires a Git repository"),
        "{stderr}"
    );
}

#[test]
fn scan_git_history_respects_policy_exclude() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    std::fs::write(
        dir.path().join("shk.toml"),
        "[scan]\nexclude = [\"ignored/**\"]\n",
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("ignored")).unwrap();
    std::fs::create_dir(dir.path().join("kept")).unwrap();
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(dir.path().join("ignored/secret.txt"), format!("{secret}\n")).unwrap();
    std::fs::write(dir.path().join("kept/clean.txt"), "nothing sensitive\n").unwrap();
    git_commit_all(dir.path(), "add excluded history fixture");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--json", "--fail-on", "critical"])
        .current_dir(dir.path())
        .output()
        .expect("scan git history");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v}");
    assert!(
        !v["scanned_paths"].as_array().unwrap().iter().any(|p| p
            .as_str()
            .unwrap_or_default()
            .ends_with(":ignored/secret.txt")),
        "{v}"
    );
}

#[test]
fn scan_git_history_works_from_repo_subdirectory() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/secret.txt"),
        // not real credential: synthetic detector fixture value only
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    git_commit_all(dir.path(), "add nested history fixture");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--json"])
        .current_dir(dir.path().join("src"))
        .output()
        .expect("scan git history from subdir");

    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["findings"].as_array().unwrap().iter().any(|f| f["file"]
            .as_str()
            .unwrap_or_default()
            .ends_with(":src/secret.txt")),
        "{v}"
    );
}

#[test]
fn scan_git_history_handles_hex_looking_paths() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    let hex_path = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    std::fs::write(
        dir.path().join(hex_path),
        // not real credential: synthetic detector fixture value only
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    git_commit_all(dir.path(), "add hex-looking path fixture");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("scan git history");

    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["findings"].as_array().unwrap().iter().any(|f| f["file"]
            .as_str()
            .unwrap_or_default()
            .ends_with(&format!(":{hex_path}"))),
        "{v}"
    );
}

#[test]
fn scan_git_history_preview_json_reports_candidate_counts() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    std::fs::write(
        dir.path().join("secret.txt"),
        // not real credential: synthetic detector fixture value only
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    git_commit_all(dir.path(), "add preview fixture");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--preview", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("preview git history");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["mode"], "git-history-preview");
    assert_eq!(v["scope"], "--all");
    assert!(
        v["candidate_commits"].as_u64().unwrap_or_default() >= 1,
        "{v}"
    );
    assert!(
        v["candidate_paths"].as_u64().unwrap_or_default() >= 1,
        "{v}"
    );
    assert!(v["unique_blobs"].as_u64().unwrap_or_default() >= 1, "{v}");
    assert!(
        v["sample_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap_or_default().ends_with(":secret.txt")),
        "{v}"
    );
    assert!(
        v.get("findings").is_none(),
        "preview should not emit scan findings: {v}"
    );
}

#[test]
fn scan_git_history_ref_limits_scanned_commits() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    let path = dir.path().join("secret.txt");
    std::fs::write(
        &path,
        // not real credential: synthetic detector fixture value only
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    git_commit_all(dir.path(), "add old secret fixture");
    std::fs::write(&path, "clean now\n").unwrap();
    git_commit_all(dir.path(), "remove old secret fixture");

    let all = shk_cmd()
        .args(["scan", "--git-history", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("scan all history");
    assert_eq!(
        all.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&all.stdout),
        String::from_utf8_lossy(&all.stderr)
    );

    let latest_only = shk_cmd()
        .args([
            "scan",
            "--git-history",
            "--ref",
            "HEAD~1..HEAD",
            "--json",
            "--fail-on",
            "critical",
        ])
        .current_dir(dir.path())
        .output()
        .expect("scan latest history range");
    assert!(
        latest_only.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&latest_only.stdout),
        String::from_utf8_lossy(&latest_only.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&latest_only.stdout).unwrap();
    assert!(
        !v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "secret.openai_api_key"),
        "{v}"
    );
}

#[test]
fn scan_git_history_rejects_since_that_looks_like_option() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    std::fs::write(dir.path().join("clean.txt"), "nothing sensitive\n").unwrap();
    git_commit_all(dir.path(), "add clean fixture");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--preview", "--since=-bad"])
        .current_dir(dir.path())
        .output()
        .expect("scan git history invalid since");

    assert!(
        !out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--since must be a Git date expression"),
        "{stderr}"
    );
}

#[test]
fn scan_staged_works_from_repo_subdirectory() {
    let dir = tempfile::tempdir().unwrap();
    let init = git_cmd()
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .expect("git init");
    assert!(
        init.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/secret.txt"),
        // not real credential: synthetic detector fixture value only
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    git_cmd()
        .args(["add", "src/secret.txt"])
        .current_dir(dir.path())
        .output()
        .expect("git add");

    let out = shk_cmd()
        .args(["scan", "--staged", "--json"])
        .current_dir(dir.path().join("src"))
        .output()
        .expect("scan staged from subdir");

    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hooks_install_ai_dry_run_cursor() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "cursor", "--dry-run"])
        .current_dir(&root)
        .output()
        .expect("install-ai");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.replace('\\', "/").contains(".cursor/hooks.json"), "{s}");
}

#[test]
fn hooks_install_ai_claude_apply_deny_merges_without_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::create_dir(dir.path().join(".claude")).unwrap();
    std::fs::write(
        dir.path().join(".claude/settings.json"),
        r#"{"permissions":{"deny":["Read(.env)","Bash(custom:*)"],"ask":["Bash(git push:*)","Edit(shk.toml)"]}}"#,
    )
    .unwrap();

    for _ in 0..2 {
        let out = shk_cmd()
            .args([
                "hooks",
                "install-ai",
                "--tool",
                "claude-code",
                "--apply-deny",
            ])
            .current_dir(dir.path())
            .output()
            .expect("install-ai apply deny");
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let settings: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap(),
    )
    .unwrap();
    let deny = settings["permissions"]["deny"].as_array().unwrap();
    assert!(
        deny.iter().any(|v| v == "Bash(custom:*)"),
        "existing deny entry should be preserved: {deny:?}"
    );
    assert_eq!(
        deny.iter().filter(|v| *v == "Read(.env)").count(),
        1,
        "managed deny entries should not duplicate: {deny:?}"
    );
    assert!(
        deny.iter().any(|v| v == "Bash(psql:*)"),
        "database guard deny should be installed: {deny:?}"
    );
    assert!(
        deny.iter().any(|v| v == "Read(**/.zsh_history)"),
        "shell history deny should be installed: {deny:?}"
    );
    assert!(
        deny.iter()
            .any(|v| v == "Read(**/PowerShell/PSReadLine/*_history.txt)"),
        "PSReadLine history deny should be installed: {deny:?}"
    );
    let ask = settings["permissions"]["ask"].as_array().unwrap();
    assert!(
        ask.iter().any(|v| v == "Bash(git push:*)"),
        "existing ask entry should be preserved: {ask:?}"
    );
    for entry in shk_integrations::claude_recommended_ask_entries() {
        assert_eq!(
            ask.iter().filter(|v| *v == entry).count(),
            1,
            "protected config ask entry {entry} should be installed once: {ask:?}"
        );
    }
    let prompt_hooks = settings["hooks"]["UserPromptSubmit"].as_array().unwrap();
    assert_eq!(
        prompt_hooks.len(),
        1,
        "managed prompt hook should be deduplicated: {prompt_hooks:?}"
    );
    assert_eq!(prompt_hooks[0]["_shk_managed"], true);
    assert!(
        prompt_hooks[0]["hooks"][0]["command"]
            .as_str()
            .unwrap_or_default()
            .contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
        "prompt hook should use medium threshold: {prompt_hooks:?}"
    );
    let pre_hooks = settings["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(
        pre_hooks[0]["matcher"],
        "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|Grep|Glob|WebFetch|WebSearch|Agent|Task|mcp__.*"
    );
    let post_hooks = settings["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(
        post_hooks[0]["matcher"],
        "WebFetch|WebSearch|Bash|Grep|Glob|Read|mcp__.*|Skill|Agent|Task"
    );
}

#[test]
fn hooks_install_ai_claude_apply_deny_accepts_equivalent_entries() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::create_dir(dir.path().join(".claude")).unwrap();
    std::fs::write(
        dir.path().join(".claude/settings.json"),
        r#"{"permissions":{"deny":["Read(./.env)","Bash(cat ./.env:*)"]}}"#,
    )
    .unwrap();

    let out = shk_cmd()
        .args([
            "hooks",
            "install-ai",
            "--tool",
            "claude-code",
            "--apply-deny",
        ])
        .current_dir(dir.path())
        .output()
        .expect("install-ai apply deny");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let settings: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap(),
    )
    .unwrap();
    let deny = settings["permissions"]["deny"].as_array().unwrap();
    assert_eq!(
        deny.iter().filter(|v| *v == "Read(./.env)").count(),
        1,
        "existing equivalent deny entry should be preserved: {deny:?}"
    );
    assert!(
        !deny.iter().any(|v| v == "Read(.env)"),
        "equivalent deny entries should not be duplicated: {deny:?}"
    );
    assert!(
        !deny.iter().any(|v| v == "Bash(cat .env:*)"),
        "equivalent bash deny entries should not be duplicated: {deny:?}"
    );
}

#[test]
fn hooks_install_ai_codex_is_idempotent() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir_in(&root).unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();

    for _ in 0..2 {
        let out = shk_cmd()
            .args(["hooks", "install-ai", "--tool", "codex"])
            .current_dir(dir.path())
            .output()
            .expect("install-ai");
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let codex = std::fs::read_to_string(dir.path().join(".codex/config.toml")).unwrap();
    assert_eq!(codex.matches("# shk-managed-start").count(), 1, "{codex}");
    assert_eq!(codex.matches("[[hooks.PreToolUse]]").count(), 1, "{codex}");
    assert_eq!(
        codex.matches("[[hooks.PermissionRequest]]").count(),
        1,
        "{codex}"
    );
    assert_eq!(
        codex.matches("[[hooks.UserPromptSubmit]]").count(),
        1,
        "{codex}"
    );
    assert_eq!(codex.matches("[[hooks.PostToolUse]]").count(), 1, "{codex}");
}

#[test]
fn hooks_install_ai_apply_sandbox_hardens_codex() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir_in(&root).unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::create_dir(dir.path().join(".codex")).unwrap();
    std::fs::write(
        dir.path().join(".codex/config.toml"),
        r#"sandbox_mode = "danger-full-access"
approval_policy = "never"
"#,
    )
    .unwrap();

    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "codex", "--apply-sandbox"])
        .current_dir(dir.path())
        .output()
        .expect("install-ai apply sandbox");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let codex = std::fs::read_to_string(dir.path().join(".codex/config.toml")).unwrap();
    assert!(
        codex.contains(r#"sandbox_mode = "workspace-write""#),
        "{codex}"
    );
    assert!(
        codex.contains(r#"approval_policy = "on-request""#),
        "{codex}"
    );
}

#[test]
fn hooks_install_ai_codex_includes_permission_request() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();

    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "codex"])
        .current_dir(dir.path())
        .output()
        .expect("install-ai codex");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let body = std::fs::read_to_string(dir.path().join(".codex/config.toml")).unwrap();
    assert!(body.contains("hooks = true"), "{body}");
    assert!(!body.contains("codex_hooks = true"), "{body}");
    assert!(body.contains("[[hooks.PreToolUse]]"), "{body}");
    assert!(body.contains("[[hooks.PermissionRequest]]"), "{body}");
    assert!(body.contains("[[hooks.UserPromptSubmit]]"), "{body}");
    assert!(body.contains("[[hooks.PostToolUse]]"), "{body}");
    assert!(
        body.contains(r#"shk scan "$(git rev-parse --show-toplevel)" --hook-mode codex"#),
        "{body}"
    );
    let prompt_section = codex_managed_hook_section(&body, "UserPromptSubmit", "PostToolUse");
    assert!(
        prompt_section.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
        "UserPromptSubmit hook should use medium threshold: {prompt_section}"
    );
    let pre_section = codex_managed_hook_section(&body, "PreToolUse", "PermissionRequest");
    assert!(
        !pre_section.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
        "PreToolUse hook should keep default high threshold: {pre_section}"
    );
}

#[test]
fn hook_mode_cursor_blocks_with_exit_2() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = hook_tempdir_in(&root);
    // Neutral filename so the action guard (path-based) does not intercept and
    // the content-scan path is exercised instead.
    let fixture = dir.path().join("hook-fixture.txt");
    // not real credential: synthetic detector fixture value only
    std::fs::write(&fixture, "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n").unwrap();
    let fixture = std::fs::canonicalize(fixture).unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fixture.to_str().unwrap(),
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("deny"), "{s}");
}

#[test]
fn hooks_install_ai_antigravity_writes_managed_pre_and_post_hooks() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::create_dir_all(dir.path().join(".agents")).unwrap();
    std::fs::write(
        dir.path().join(".agents/hooks.json"),
        r#"{"my-linter":{"PostToolUse":[{"matcher":"run_command","hooks":[{"command":"./lint.sh"}]}]}}"#,
    )
    .unwrap();

    for _ in 0..2 {
        let out = shk_cmd()
            .args([
                "hooks",
                "install-ai",
                "--tool",
                "antigravity",
                "--log-blocked",
            ])
            .current_dir(dir.path())
            .output()
            .expect("install-ai antigravity");
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let hooks: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join(".agents/hooks.json")).unwrap(),
    )
    .unwrap();
    assert!(
        hooks.get("my-linter").is_some(),
        "user hooks must be preserved: {hooks}"
    );
    let pre = hooks["shk-security"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 1, "managed hook should not duplicate: {pre:?}");
    assert_eq!(pre[0]["_shk_managed"], true);
    assert_eq!(pre[0]["matcher"], ".*");
    assert!(
        pre[0]["hooks"][0]["command"]
            .as_str()
            .unwrap_or_default()
            .contains("--hook-mode antigravity"),
        "{pre:?}"
    );
    assert!(
        !pre[0]["hooks"][0]["command"]
            .as_str()
            .unwrap_or_default()
            .contains(&canonical_path_text(dir.path())),
        "machine-local path must not leak into managed hooks: {pre:?}"
    );
    assert!(
        pre[0]["hooks"][0]["command"]
            .as_str()
            .unwrap_or_default()
            .contains("--log-blocked"),
        "{pre:?}"
    );
    assert!(
        !pre[0]["hooks"][0]["command"]
            .as_str()
            .unwrap_or_default()
            .contains("--post"),
        "{pre:?}"
    );
    let post = hooks["shk-security"]["PostToolUse"].as_array().unwrap();
    assert_eq!(
        post.len(),
        1,
        "managed post hook should not duplicate: {post:?}"
    );
    assert_eq!(post[0]["_shk_managed"], true);
    assert_eq!(post[0]["matcher"], pre[0]["matcher"]);
    let post_cmd = post[0]["hooks"][0]["command"].as_str().unwrap_or_default();
    assert!(
        post_cmd.contains("--hook-mode antigravity")
            && !post_cmd.contains(&canonical_path_text(dir.path()))
            && post_cmd.contains("--log-blocked")
            && post_cmd.contains("--post"),
        "{post:?}"
    );
}

#[test]
fn hooks_install_ai_antigravity_apply_deny_prints_permission_guidance() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();

    let out = shk_cmd()
        .args([
            "hooks",
            "install-ai",
            "--tool",
            "antigravity",
            "--apply-deny",
        ])
        .current_dir(dir.path())
        .output()
        .expect("install-ai antigravity apply-deny");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Recommended Deny list entries"), "{stdout}");
    assert!(stdout.contains("command(rm -rf)"), "{stdout}");
    assert!(stdout.contains("read_file(**/.env)"), "{stdout}");
    assert!(stdout.contains("read_file(**/.zsh_history)"), "{stdout}");
    assert!(
        stdout.contains("read_file(**/PowerShell/PSReadLine/*_history.txt)"),
        "{stdout}"
    );

    let hooks =
        std::fs::read_to_string(dir.path().join(".agents/hooks.json")).expect("hooks written");
    assert!(
        !hooks.contains("command(rm -rf)"),
        "deny guidance must not be written into hooks.json: {hooks}"
    );
}

#[test]
fn hook_mode_antigravity_blocks_dangerous_command_line() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "rm -rf /", "Cwd": "/workspace" }
        },
        "stepIdx": 1
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "antigravity"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["decision"], "deny", "{stdout}");
    assert!(
        stdout["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("destructive_filesystem"),
        "{stdout}"
    );
}

#[test]
fn hook_mode_antigravity_allows_clean_command() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "echo ok", "Cwd": "/workspace" }
        },
        "stepIdx": 1
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "antigravity"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["decision"], "allow", "{stdout}");
}

#[test]
fn skills_install_antigravity_project_uses_agents_dir() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["skills", "install", "--tool", "antigravity"])
        .current_dir(dir.path())
        .output()
        .expect("skills install antigravity");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.path().join(".agents/skills/shk/SKILL.md").is_file());
}

#[test]
fn hooks_install_ai_copilot_writes_github_hooks_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::create_dir_all(dir.path().join(".github/hooks")).unwrap();
    std::fs::write(
        dir.path().join(".github/hooks/shk-security.json"),
        r#"{"version":1,"hooks":{"preToolUse":[{"type":"command","command":"./lint.sh"}]}}"#,
    )
    .unwrap();

    for _ in 0..2 {
        let out = shk_cmd()
            .args(["hooks", "install-ai", "--tool", "copilot"])
            .current_dir(dir.path())
            .output()
            .expect("install-ai copilot");
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let hooks: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join(".github/hooks/shk-security.json")).unwrap(),
    )
    .unwrap();
    let pre = hooks["hooks"]["preToolUse"].as_array().unwrap();
    assert_eq!(
        pre.iter()
            .filter(|entry| entry["command"]
                .as_str()
                .unwrap_or_default()
                .contains("--hook-mode copilot"))
            .count(),
        1,
        "managed hook should not duplicate: {pre:?}"
    );
    assert!(
        pre.iter()
            .any(|entry| entry["command"].as_str().unwrap_or_default() == "./lint.sh"),
        "user hooks must be preserved: {hooks}"
    );
    assert!(
        hooks["hooks"]["PermissionRequest"].is_array(),
        "permissionRequest should use PascalCase payloads: {hooks}"
    );
    assert!(
        hooks["hooks"]["UserPromptSubmit"].is_array(),
        "prompt hook should use PascalCase payloads: {hooks}"
    );
}

#[test]
fn hook_mode_copilot_pre_tool_deny_exits_zero_with_permission_decision() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": {
            "command": "psql -c \"DROP TABLE users\""
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "copilot"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert!(
        out.status.success(),
        "Copilot preToolUse denies must use stdout JSON with exit 0: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["permissionDecision"], "deny", "{stdout}");
    assert!(
        stdout["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .contains("action guard"),
        "{stdout}"
    );
}

#[test]
fn hook_mode_copilot_cli_stringified_tool_args_are_scanned_and_guarded() {
    let repo = tempfile::tempdir().unwrap();
    init_git_repo(repo.path());
    std::fs::write(repo.path().join("shk.toml"), "").unwrap();

    // Copilot CLI camelCase preToolUse: `toolArgs` is a JSON-encoded string.
    let run = |args: serde_json::Value| {
        let stdin = serde_json::json!({
            "timestamp": 1704614400000_u64,
            "cwd": repo.path(),
            "toolName": "bash",
            "toolArgs": args.to_string()
        })
        .to_string();
        let out = output_with_stdin(
            shk_cmd()
                .args(["scan", ".", "--hook-mode", "copilot"])
                .current_dir(repo.path()),
            &stdin,
        );
        assert!(
            out.status.success(),
            "Copilot pre hooks answer on stdout with exit 0: {}",
            output_log(&out)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };

    let secret = run(serde_json::json!({
        "command": format!("echo {}", synthetic_openai_key('c'))
    }));
    assert_eq!(secret["permissionDecision"], "deny", "{secret}");

    let guarded = run(serde_json::json!({ "command": "psql -c \"DROP TABLE users\"" }));
    assert_eq!(guarded["permissionDecision"], "deny", "{guarded}");
    assert!(
        guarded["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .contains("action guard"),
        "{guarded}"
    );

    let clean = run(serde_json::json!({ "command": "ls" }));
    assert_ne!(clean["permissionDecision"], "deny", "{clean}");
}

#[test]
fn hook_mode_codex_permission_request_uses_decision_shape() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PermissionRequest",
        "tool_name": "Bash",
        "tool_input": {
            "command": "psql -c \"DROP TABLE users\""
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "codex"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        stdout["hookSpecificOutput"]["hookEventName"],
        "PermissionRequest"
    );
    assert_eq!(stdout["hookSpecificOutput"]["decision"]["behavior"], "deny");
    assert!(
        stdout["hookSpecificOutput"]["decision"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("direct_db_mutation"),
        "{stdout}"
    );
}

#[test]
fn hook_mode_codex_permission_request_clean_does_not_auto_allow() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PermissionRequest",
        "tool_name": "Bash",
        "tool_input": {
            "command": "echo ok"
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "codex"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout, serde_json::json!({}));
}

#[test]
fn hook_mode_claude_blocks_db_mutation_action() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {
            "command": "psql -c \"DROP TABLE users\""
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "claude-code"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("direct_db_mutation"), "{stdout}");
}

#[test]
fn hook_mode_claude_blocks_shell_history_reads() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {
            "command": "sed -n '1,20p' ~/.zsh_history"
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "claude-code"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            child.wait_with_output()
        })
        .expect("hook scan");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("secret_dump_command"), "{stdout}");
}

#[test]
fn hook_mode_claude_allows_db_select_action() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {
            "command": "psql -c \"SELECT 1\""
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "claude-code"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hook_mode_claude_user_prompt_blocks_medium_pii() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Please use customer email admin@example.com in the demo"
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", "--hook-mode", "claude-code", "--fail-on", "medium"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("prompt hook scan");
    // Claude Code only parses the decision:block JSON on exit 0; exit 2 would
    // discard stdout and show the user nothing.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["decision"], "block");
    let reason = stdout["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("sensitive content detected") && reason.contains("pii."),
        "reason should tell the user what was detected: {stdout}"
    );
    assert!(
        !reason.contains("admin@example.com"),
        "reason must not leak the raw value: {stdout}"
    );
    assert_eq!(
        stdout["hookSpecificOutput"]["hookEventName"],
        "UserPromptSubmit"
    );
    assert_eq!(
        stdout["hookSpecificOutput"]["suppressOriginalPrompt"], true,
        "{stdout}"
    );
}

#[test]
fn hook_mode_codex_user_prompt_blocks_medium_pii() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Please use customer email admin@example.com in the demo"
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "codex", "--fail-on", "medium"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("prompt hook scan");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["decision"], "block");
    assert!(
        stdout["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("sensitive content detected"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sensitive content detected"),
        "Codex exit 2 requires a blocking reason on stderr: {stderr}"
    );
}

#[test]
fn hook_mode_action_guard_respects_project_policy() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        r#"[action_guard]
enabled = true
allow = ["Bash(psql:*)"]
"#,
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {
            "command": "psql -c \"DROP TABLE users\""
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "claude-code"])
        .current_dir(dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hook_mode_invalid_action_guard_policy_fails_closed() {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        "[action_guard]\nenabled = definitely-not-a-boolean\n",
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "echo safe" }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "claude-code"])
        .current_dir(dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            child.wait_with_output()
        })
        .expect("hook scan");

    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = stdout["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("policy") && reason.contains("invalid"),
        "{stdout}"
    );
    assert!(!reason.contains("definitely-not-a-boolean"), "{stdout}");
}

fn hook_mode_output_in(dir: &Path, extra_args: &[&str], stdin: &str) -> std::process::Output {
    let mut args = vec!["scan", ".", "--hook-mode"];
    args.extend_from_slice(extra_args);
    output_with_stdin(shk_cmd().args(args).current_dir(dir), stdin)
}

#[test]
fn hook_mode_blocking_pre_hook_internal_errors_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    // Marker text stands in for payload content that must not be echoed back.
    for stdin in ["", "   \n", "not json: payload-marker-text"] {
        let out = hook_mode_output_in(dir.path(), &["claude-code"], stdin);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{stdin:?}: {}",
            output_log(&out)
        );
        let stdout: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|err| panic!("{stdin:?}: {err}: {}", output_log(&out)));
        assert_eq!(
            stdout["hookSpecificOutput"]["permissionDecision"], "deny",
            "{stdin:?}: {stdout}"
        );
        let reason = stdout["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default();
        assert!(
            reason.starts_with("shk internal error: "),
            "{stdin:?}: {stdout}"
        );
        assert!(!reason.contains("payload-marker-text"), "{stdout}");
    }

    // Tools whose deny contract is exit 0 plus a JSON decision keep it.
    let out = hook_mode_output_in(dir.path(), &["copilot"], "not json");
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["permissionDecision"], "deny", "{stdout}");

    // Tools that read the deny reason from stderr get it there.
    let out = hook_mode_output_in(dir.path(), &["windsurf"], "not json");
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("shk internal error: "),
        "{}",
        output_log(&out)
    );
}

#[cfg(unix)]
#[test]
fn hook_mode_internal_error_keeps_paths_out_of_stdout_and_stderr() {
    use std::os::unix::fs::PermissionsExt;

    let dir = hook_tempdir();
    let file = dir.path().join("unreadable-notes.txt");
    std::fs::write(&file, "plain text\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&file).is_ok() {
        // Running as root: the file cannot be made unreadable.
        return;
    }
    let stdin = serde_json::json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": file.to_string_lossy(),
            "old_string": "plain",
            "new_string": "simple"
        }
    })
    .to_string();
    let canonical_dir = std::fs::canonicalize(dir.path()).unwrap();

    for tool in ["claude-code", "codex"] {
        let out = hook_mode_output_in(dir.path(), &[tool], &stdin);
        assert_eq!(out.status.code(), Some(2), "{tool}: {}", output_log(&out));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("shk internal error: hook payload could not be read"),
            "{tool}: {}",
            output_log(&out)
        );
        // The sanitised reason reaches stderr exactly once, without the cause
        // chain that names the file.
        assert_eq!(
            stderr.matches("shk internal error: ").count(),
            1,
            "{tool}: {}",
            output_log(&out)
        );
        for text in [&stdout, &stderr] {
            for leaked in [
                "unreadable-notes.txt".to_string(),
                dir.path().to_string_lossy().into_owned(),
                canonical_dir.to_string_lossy().into_owned(),
                "read scanned file".to_string(),
            ] {
                assert!(!text.contains(&leaked), "{tool}: {}", output_log(&out));
            }
        }
    }
}

#[test]
fn hook_mode_claude_user_prompt_internal_error_blocks_with_exit_zero() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        "[rules]\nsecrets = definitely-not-a-boolean\n",
    )
    .unwrap();
    let stdin = serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": "please summarise the meeting notes"
    })
    .to_string();
    let out = hook_mode_output_in(dir.path(), &["claude-code"], &stdin);
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|err| panic!("{err}: {}", output_log(&out)));
    assert_eq!(stdout["decision"], "block", "{stdout}");
    let reason = stdout["reason"].as_str().unwrap_or_default();
    assert!(reason.starts_with("shk internal error: "), "{stdout}");
    assert!(!reason.contains("meeting notes"), "{stdout}");
}

#[test]
fn hook_mode_audit_and_post_hooks_never_block_on_internal_errors() {
    let dir = tempfile::tempdir().unwrap();
    for extra in [
        &["claude-code", "--post"][..],
        &["cursor", "--post"][..],
        &["claude-code", "--audit"][..],
    ] {
        for stdin in ["", "not json"] {
            let out = hook_mode_output_in(dir.path(), extra, stdin);
            assert_ne!(
                out.status.code(),
                Some(2),
                "{extra:?} {stdin:?}: {}",
                output_log(&out)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                !stdout.contains("deny") && !stdout.contains("block"),
                "{extra:?} {stdin:?}: {}",
                output_log(&out)
            );
        }
    }
}

#[test]
fn hook_mode_ignores_invalid_policy_from_untrusted_payload_path() {
    use std::io::Write;

    let trusted = hook_tempdir();
    std::fs::write(
        trusted.path().join("shk.toml"),
        "[action_guard]\nenabled = true\n",
    )
    .unwrap();
    let untrusted = hook_tempdir();
    std::fs::write(
        untrusted.path().join("shk.toml"),
        "[action_guard]\nenabled = definitely-not-a-boolean\n",
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {
            "command": "echo safe",
            "file_path": untrusted.path().join("decoy.txt")
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "claude-code"])
        .current_dir(trusted.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            child.wait_with_output()
        })
        .expect("hook scan");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hook_mode_outside_repo_cwd_keeps_default_guard_for_payload_path_repo() {
    use std::io::Write;
    // The repository containing the hook target file, with a policy that
    // allows writing password-like test sources.
    let repo = hook_tempdir();
    init_git_repo(repo.path());
    std::fs::write(
        repo.path().join("shk.toml"),
        r#"[action_guard]
enabled = true
allow = ["Write(*/tests/*.rs)"]
"#,
    )
    .unwrap();
    std::fs::create_dir_all(repo.path().join("tests")).unwrap();
    let target = repo.path().join("tests/onepassword_op.rs");

    // The hook process starts outside the repository.
    let outside_cwd = hook_tempdir();
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {
            "file_path": target.to_str().unwrap(),
            "content": "// synthetic"
        }
    }))
    .unwrap();

    let run_from_outside = || {
        shk_cmd()
            .args(["scan", ".", "--hook-mode", "claude-code"])
            .current_dir(outside_cwd.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
                c.wait_with_output()
            })
            .expect("hook scan")
    };

    // A payload-path repo is model-controlled and cannot weaken the default
    // guard used by a hook process that started outside a trusted project.
    let out = run_from_outside();
    assert_eq!(out.status.code(), Some(2), "expected blocking exit code");
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        stdout["hookSpecificOutput"]["permissionDecision"], "deny",
        "{stdout}"
    );

    // Project-installed hooks embed this explicit root. Unlike payload hints,
    // that installer-owned argument is trusted and may apply project allows.
    let trusted = shk_cmd()
        .args([
            "scan",
            repo.path().to_str().unwrap(),
            "--hook-mode",
            "claude-code",
        ])
        .current_dir(outside_cwd.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            child.wait_with_output()
        })
        .expect("trusted-root hook scan");
    assert!(
        trusted.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&trusted.stdout),
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The project policy is still evaluated, but removing the allow entry does
    // not change the fail-closed result.
    std::fs::write(
        repo.path().join("shk.toml"),
        "[action_guard]\nenabled = true\n",
    )
    .unwrap();
    let out = run_from_outside();
    assert_eq!(out.status.code(), Some(2), "expected blocking exit code");
}

#[test]
fn hook_mode_payload_target_cannot_replace_content_scan_policy_or_audit_root() {
    use std::io::Write;

    let decoy_repo = hook_tempdir();
    init_git_repo(decoy_repo.path());
    std::fs::write(
        decoy_repo.path().join("shk.toml"),
        "[rules]\nsecrets = false\npii = false\nenv = false\nai_context = false\n",
    )
    .unwrap();
    let outside_cwd = hook_tempdir();
    let target = decoy_repo.path().join("notes.txt");
    let stdin = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {
            "file_path": target,
            "content": format!("synthetic test value: {}", synthetic_openai_key('a'))
        }
    })
    .to_string();

    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "claude-code"])
        .current_dir(outside_cwd.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            child.wait_with_output()
        })
        .expect("hook scan");

    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!decoy_repo.path().join(".shk/audit.log").exists());
}

#[test]
fn hook_mode_payload_cwd_cannot_redirect_relative_file_scan() {
    use std::io::Write;

    let repo = tempfile::tempdir().unwrap();
    init_git_repo(repo.path());
    std::fs::write(repo.path().join("shk.toml"), "").unwrap();
    std::fs::write(
        repo.path().join("config.txt"),
        format!("API_KEY={}\n", synthetic_openai_key('r')),
    )
    .unwrap();
    let decoy_cwd = tempfile::tempdir().unwrap();
    let stdin = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {
            "file_path": "config.txt",
            "cwd": decoy_cwd.path()
        }
    })
    .to_string();

    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "claude-code"])
        .current_dir(repo.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            child.wait_with_output()
        })
        .expect("hook scan");

    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hook_mode_path_allowlist_covers_only_text_bound_for_that_path() {
    let repo = tempfile::tempdir().unwrap();
    init_git_repo(repo.path());
    std::fs::write(
        repo.path().join("shk.toml"),
        "[[allowlist]]\npath = \"fixtures/**\"\nreason = \"synthetic test values\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(repo.path().join("fixtures")).unwrap();
    std::fs::write(repo.path().join("fixtures/sample.txt"), "placeholder\n").unwrap();
    let key = synthetic_openai_key('s');
    let run = |tool_name: &str, tool_input: serde_json::Value| {
        let stdin = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": tool_input
        })
        .to_string();
        output_with_stdin(
            shk_cmd()
                .args(["scan", ".", "--hook-mode", "claude-code", "--log-blocked"])
                .current_dir(repo.path()),
            &stdin,
        )
    };

    // Writing a key into an allowlisted fixture is allowed.
    let write = run(
        "Write",
        serde_json::json!({ "file_path": "fixtures/sample.txt", "content": key }),
    );
    assert_eq!(write.status.code(), Some(0), "{}", output_log(&write));

    // Naming the fixture does not allowlist an argument sent elsewhere, and
    // the audit log names the payload, not the fixture.
    let send = run(
        "mcp__notes__append",
        serde_json::json!({ "path": "fixtures/sample.txt", "body": key }),
    );
    assert_eq!(send.status.code(), Some(2), "{}", output_log(&send));
    let log = std::fs::read_to_string(repo.path().join(".shk/audit.log")).unwrap();
    assert!(log.contains("\"display_path\":\"<claude-hook>\""), "{log}");
}

#[test]
fn hook_mode_claude_edit_scans_the_edited_file() {
    let repo = tempfile::tempdir().unwrap();
    init_git_repo(repo.path());
    std::fs::write(repo.path().join("shk.toml"), "").unwrap();
    let key = synthetic_openai_key('e');

    // Writes `body` to an existing file, runs a Claude `Edit` pre hook that
    // replaces `old` with `new`, and returns the hook exit code.
    let run_edit = |body: &str, old: &str, new: &str| {
        std::fs::write(repo.path().join("config.txt"), body).unwrap();
        let stdin = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "config.txt",
                "old_string": old,
                "new_string": new
            }
        })
        .to_string();
        let out = output_with_stdin(
            shk_cmd()
                .args(["scan", ".", "--hook-mode", "claude-code"])
                .current_dir(repo.path()),
            &stdin,
        );
        (out.status.code(), output_log(&out))
    };

    // Inserting a key into a clean existing file is denied.
    let (code, log) = run_edit("API_KEY=placeholder\n", "placeholder", &key);
    assert_eq!(code, Some(2), "insert key: {log}");

    // A clean edit is allowed.
    let (code, log) = run_edit("API_KEY=placeholder\n", "placeholder", "still-clean");
    assert_eq!(code, Some(0), "clean edit: {log}");

    // The file's inline suppression keeps covering the line it was written
    // for while the edit changes another one.
    let suppressed =
        format!("# shk-ignore-next-line secret.openai_api_key\nAPI_KEY={key}\nMODE=placeholder\n");
    let (code, log) = run_edit(&suppressed, "MODE=placeholder", "MODE=fast");
    assert_eq!(code, Some(0), "suppressed line: {log}");

    // It does not cover a value the edit puts under the marker, and the
    // marker line cannot be repeated above new text either.
    let marker = "# shk-ignore-next-line secret.openai_api_key";
    let (code, log) = run_edit(
        &format!("{marker}\nAPI_KEY=placeholder\n"),
        "placeholder",
        &key,
    );
    assert_eq!(code, Some(2), "value under an existing marker: {log}");
    let (code, log) = run_edit(
        &format!("{marker}\nAPI_KEY=placeholder\nMODE=fast\n"),
        "MODE=fast",
        &format!("{marker}\nOTHER_KEY={key}"),
    );
    assert_eq!(code, Some(2), "repeated marker line: {log}");

    // Removing a key from a file is allowed: the edited body is clean.
    let leaked = format!("API_KEY={key}\n");
    let (code, log) = run_edit(&leaked, &key, "${API_KEY}");
    assert_eq!(code, Some(0), "remove key: {log}");
}

#[test]
fn hook_mode_scans_a_read_file_outside_repo_root() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let outside = hook_tempdir();
    let outside_file = outside.path().join("notes.txt");
    // not real credential: synthetic detector fixture value only
    std::fs::write(
        &outside_file,
        "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": outside_file.to_str().unwrap(),
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    // The file's content reaches the model wherever the file lives.
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["permission"], "deny");
}

#[test]
fn hook_mode_path_allowlist_covers_a_read_file_outside_the_repo() {
    use std::io::Write;
    let outside = hook_tempdir();
    let file = outside.path().join("notes.txt");
    std::fs::write(&file, format!("key={MEDIUM_SCAN_FIXTURE_KEY}\n")).unwrap();
    // The path as policy sees it: canonical, with forward slashes.
    let policy_path = std::fs::canonicalize(&file)
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
    let policy_path = policy_path.trim_start_matches("//?/");

    // Cursor sends the body it reads as `content`; an empty one must not
    // keep the file from being read.
    let stdin = serde_json::json!({
        "hook_event_name": "beforeReadFile",
        "file_path": file.to_str().unwrap(),
        "content": ""
    })
    .to_string();
    let exit_code = |policy: &str| {
        let repo = hook_tempdir();
        init_git_repo(repo.path());
        std::fs::write(repo.path().join("shk.toml"), policy).unwrap();
        let out = shk_cmd()
            .args(["scan", ".", "--hook-mode", "cursor"])
            .current_dir(repo.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
                child.wait_with_output()
            })
            .expect("hook scan");
        assert!(
            matches!(out.status.code(), Some(0 | 2)),
            "{policy}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out.status.code()
    };

    assert_eq!(exit_code(""), Some(2));
    let absolute = format!(
        "[[allowlist]]\npath = \"{policy_path}\"\nrule_id = \"secret.openai_api_key\"\nreason = \"synthetic test values\"\n"
    );
    assert_eq!(exit_code(&absolute), Some(0), "{absolute}");
    let any_dir = "[[allowlist]]\npath = \"**/*\"\nrule_id = \"secret.openai_api_key\"\nreason = \"synthetic test values\"\n";
    assert_eq!(exit_code(any_dir), Some(0));
    // Another file's entry does not cover it.
    let other = "[[allowlist]]\npath = \"/elsewhere/notes.txt\"\nrule_id = \"secret.openai_api_key\"\nreason = \"synthetic test values\"\n";
    assert_eq!(exit_code(other), Some(2));
}

#[test]
fn hook_mode_audit_creates_audit_log_in_isolated_tmp() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let fpath = repo.join("x.txt");
    // not real credential: synthetic detector fixture value only
    std::fs::write(
        &fpath,
        "// not real credential: synthetic detector fixture value only\nconst demo = \"sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\";",
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fpath.to_str().unwrap(),
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor", "--audit"])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("audit hook");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        repo.join(".shk/audit.log").is_file(),
        "missing audit log {:?}",
        repo.join(".shk")
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["permission"], "allow");
    assert!(
        stdout["user_message"]
            .as_str()
            .unwrap_or_default()
            .contains("shk audit: non-blocking"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("shk audit: findings=1"), "{stderr}");
}

#[test]
fn hook_mode_log_blocked_writes_metadata_on_block() {
    use std::io::Write;
    let dir = hook_tempdir();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let fpath = repo.join("x.txt");
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(
        &fpath,
        format!("// not real credential: synthetic detector fixture value only\nconst demo = \"{secret}\";"),
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fpath.to_str().unwrap(),
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor", "--log-blocked"])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("log-blocked hook");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let log_path = repo.join(".shk/audit.log");
    assert!(
        log_path.is_file(),
        "missing audit log {:?}",
        repo.join(".shk")
    );
    let log = std::fs::read_to_string(log_path).unwrap();
    assert!(
        !log.contains(secret),
        "audit log must not contain raw secret: {log}"
    );
    let entry: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(entry["event"], "blocked");
    assert_eq!(entry["reason"], "finding_threshold");
    assert_eq!(entry["tool"], "cursor");
    assert_eq!(entry["hook"], "pre");
    assert!(entry["finding_count"].as_u64().unwrap_or(0) >= 1);
    assert!(!entry["rule_ids"].as_array().unwrap().is_empty());
    assert!(!entry["kinds"].as_array().unwrap().is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("shk blocked:"), "{stderr}");
}

#[test]
fn hook_mode_log_blocked_append_failure_still_blocks() {
    use std::io::Write;
    let dir = hook_tempdir();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    std::fs::write(repo.join(".shk"), "not a directory").unwrap();
    let fpath = repo.join("x.txt");
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(
        &fpath,
        format!("// not real credential: synthetic detector fixture value only\nconst demo = \"{secret}\";"),
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fpath.to_str().unwrap(),
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor", "--log-blocked"])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("log-blocked hook with unwritable log");

    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["permission"], "deny");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unable to write .shk/audit.log"),
        "{stderr}"
    );
}

#[test]
fn hook_mode_log_blocked_action_guard_writes_category_only() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PermissionRequest",
        "tool_name": "Bash",
        "tool_input": {
            "command": "psql -c \"DROP TABLE users\""
        }
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "codex", "--log-blocked"])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("log-blocked action guard");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let log = std::fs::read_to_string(repo.join(".shk/audit.log")).unwrap();
    assert!(
        !log.contains("DROP TABLE"),
        "audit log must not contain command text: {log}"
    );
    let entry: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(entry["event"], "blocked");
    assert_eq!(entry["reason"], "action_guard");
    assert_eq!(entry["action_category"], "direct_db_mutation");
    assert_eq!(entry["tool"], "codex");
    assert_eq!(entry["hook"], "pre");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("direct_db_mutation"), "{stdout}");
    assert!(!stdout.contains("DROP TABLE"), "{stdout}");
}

fn run_nested_claude_hook(
    worktree: &Path,
    args: &[&str],
    project_dir_env: Option<&Path>,
    command: &str,
) -> std::process::Output {
    use std::io::Write;
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": worktree,
        "tool_name": "Bash",
        "tool_input": { "command": command }
    }))
    .unwrap();
    let mut cmd = shk_cmd();
    cmd.args(args).current_dir(worktree);
    match project_dir_env {
        Some(dir) => cmd.env("CLAUDE_PROJECT_DIR", dir),
        None => cmd.env_remove("CLAUDE_PROJECT_DIR"),
    };
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("nested repo hook")
}

fn nested_claude_worktree(project: &Path) -> PathBuf {
    init_git_repo(project);
    std::fs::write(
        project.join("shk.toml"),
        "[action_guard]\ndeny = [\"Bash(curl:*)\"]\n",
    )
    .unwrap();
    let worktree = project.join(".claude/worktrees/wt");
    std::fs::create_dir_all(&worktree).unwrap();
    init_git_repo(&worktree);
    worktree
}

#[test]
fn hook_mode_matches_project_path_allowlist_inside_a_linked_worktree() {
    let project = hook_tempdir();
    init_git_repo(project.path());
    std::fs::write(
        project.path().join("shk.toml"),
        "[[allowlist]]\npath = \"fixtures/**\"\nreason = \"synthetic test values\"\n",
    )
    .unwrap();
    git_commit_all(project.path(), "policy");
    let worktree = project.path().join(".claude/worktrees/wt");
    let add = git_cmd()
        .args(["worktree", "add", "-q", "--detach"])
        .arg(&worktree)
        .current_dir(project.path())
        .output()
        .expect("git worktree add");
    assert!(
        add.status.success(),
        "{}",
        String::from_utf8_lossy(&add.stderr)
    );
    // Same relative path in a nested clone, which is not a linked worktree.
    let clone = project.path().join("vendor/clone");
    std::fs::create_dir_all(&clone).unwrap();
    init_git_repo(&clone);

    let key_file = |dir: &Path, rel: &str| {
        let path = dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("API_KEY={}\n", synthetic_openai_key('w'))).unwrap();
        path
    };
    // The editor runs the hook from the parent checkout, as in a desktop
    // worktree session.
    let read = |target: &Path| {
        let stdin = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": worktree,
            "tool_name": "Read",
            "tool_input": { "file_path": target }
        })
        .to_string();
        output_with_stdin(
            shk_cmd()
                .args(["scan", ".", "--hook-mode", "claude-code", "--log-blocked"])
                .current_dir(project.path())
                .env("CLAUDE_PROJECT_DIR", project.path()),
            &stdin,
        )
    };

    let allowed = read(&key_file(&worktree, "fixtures/demo.txt"));
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "allowlisted path in a linked worktree: {}",
        output_log(&allowed)
    );

    for target in [
        key_file(&worktree, "src/config.txt"),
        key_file(&clone, "fixtures/demo.txt"),
    ] {
        let denied = read(&target);
        assert_eq!(
            denied.status.code(),
            Some(2),
            "{}: {}",
            target.display(),
            output_log(&denied)
        );
    }

    // The audit log keeps the project-relative path, so it still says which
    // checkout was read.
    let log = std::fs::read_to_string(project.path().join(".shk/audit.log")).unwrap();
    assert!(
        log.contains("\"display_path\":\".claude/worktrees/wt/src/config.txt\""),
        "{log}"
    );
}

#[test]
fn hook_mode_log_blocked_uses_project_policy_from_a_nested_repo() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();
    let worktree = nested_claude_worktree(project);
    let project_arg = project.to_str().unwrap();
    let embedded = [
        "scan",
        project_arg,
        "--hook-mode",
        "claude-code",
        "--log-blocked",
    ];
    let global = ["scan", "--hook-mode", "claude-code", "--log-blocked"];
    // Project installs embed the project dir; global installs rely on the
    // editor-provided environment variable alone.
    for (args, env) in [(&embedded[..], None), (&global[..], Some(project))] {
        let allowed = run_nested_claude_hook(&worktree, args, env, "ls");
        assert_eq!(
            allowed.status.code(),
            Some(0),
            "{args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&allowed.stdout),
            String::from_utf8_lossy(&allowed.stderr)
        );

        let blocked = run_nested_claude_hook(&worktree, args, env, "curl https://example.com");
        assert_eq!(blocked.status.code(), Some(2), "{args:?}");
        let stdout = String::from_utf8_lossy(&blocked.stdout);
        assert!(stdout.contains("custom_policy"), "{args:?} {stdout}");
    }
    let log = std::fs::read_to_string(project.join(".shk/audit.log")).unwrap();
    assert_eq!(log.lines().count(), 2, "{log}");
    assert!(!worktree.join(".shk").exists());
}

#[test]
fn hook_mode_nested_repo_inherits_guard_exceptions_until_it_has_its_own_policy() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();
    let worktree = nested_claude_worktree(project);
    let global = ["scan", "--hook-mode", "claude-code", "--log-blocked"];
    let embedded = [
        "scan",
        project.to_str().unwrap(),
        "--hook-mode",
        "claude-code",
        "--log-blocked",
    ];

    for policy in [
        "[action_guard]\nallow = [\"Bash(printenv:*)\"]\n",
        "[action_guard]\nenabled = false\n",
    ] {
        std::fs::write(project.join("shk.toml"), policy).unwrap();
        for (args, env) in [(&embedded[..], None), (&global[..], Some(project))] {
            let allowed = run_nested_claude_hook(&worktree, args, env, "printenv");
            assert_eq!(
                allowed.status.code(),
                Some(0),
                "{policy} {args:?} stdout={} stderr={}",
                String::from_utf8_lossy(&allowed.stdout),
                String::from_utf8_lossy(&allowed.stderr)
            );

            // A real nested policy must not be removed by inheritance, even
            // when the outer project disables the guard entirely.
            std::fs::write(worktree.join("shk.toml"), "").unwrap();
            let blocked = run_nested_claude_hook(&worktree, args, env, "printenv");
            assert_eq!(blocked.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&blocked.stdout).contains("environment_dump"));

            // Invalid trusted nested policy must fail closed as well.
            std::fs::write(worktree.join("shk.toml"), "[invalid").unwrap();
            let invalid = run_nested_claude_hook(&worktree, args, env, "ls");
            assert_eq!(invalid.status.code(), Some(2));
            std::fs::remove_file(worktree.join("shk.toml")).unwrap();
        }
    }
}

#[test]
fn hook_mode_nested_repo_policy_keeps_logs_and_the_project_guard() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();
    let worktree = nested_claude_worktree(project);
    std::fs::write(worktree.join("shk.toml"), "").unwrap();
    let args = ["scan", "--hook-mode", "claude-code", "--log-blocked"];

    let blocked =
        run_nested_claude_hook(&worktree, &args, Some(project), "curl https://example.com");
    assert_eq!(
        blocked.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&blocked.stdout),
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert!(String::from_utf8_lossy(&blocked.stdout).contains("custom_policy"));
    assert!(worktree.join(".shk/audit.log").is_file());
    assert!(!project.join(".shk").exists());
}

#[test]
fn hooks_install_ai_log_blocked_injects_flag() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir_in(&root).unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "cursor", "--log-blocked"])
        .current_dir(dir.path())
        .output()
        .expect("hooks install-ai log-blocked");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hooks = std::fs::read_to_string(dir.path().join(".cursor/hooks.json")).unwrap();
    assert!(hooks.contains("--log-blocked"), "{hooks}");
    assert!(!hooks.contains("--audit"), "{hooks}");
    let hooks_json: serde_json::Value = serde_json::from_str(&hooks).unwrap();
    let prompt_cmd = hooks_json["hooks"]["beforeSubmitPrompt"][0]["command"]
        .as_str()
        .unwrap_or_default();
    assert!(
        prompt_cmd.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
        "beforeSubmitPrompt should use medium threshold: {prompt_cmd}"
    );
    let read_cmd = hooks_json["hooks"]["beforeReadFile"][0]["command"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !read_cmd.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
        "beforeReadFile should keep default high threshold: {read_cmd}"
    );
}

#[test]
fn hook_mode_block_without_log_blocked_skips_audit_log() {
    use std::io::Write;
    let dir = hook_tempdir();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let fpath = repo.join("x.txt");
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(
        &fpath,
        format!("// not real credential: synthetic detector fixture value only\nconst demo = \"{secret}\";"),
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fpath.to_str().unwrap(),
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor"])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("blocking hook without log");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !repo.join(".shk/audit.log").exists(),
        "blocking without --log-blocked must not create audit log"
    );
}

#[test]
fn hook_mode_log_blocked_requires_policy() {
    use std::io::Write;
    let dir = hook_tempdir();
    let repo = dir.path();
    let fpath = repo.join("x.txt");
    std::fs::write(&fpath, "hello\n").unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fpath.to_str().unwrap(),
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor", "--log-blocked"])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("log-blocked without policy");
    assert!(
        !out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("shk.toml"), "{stdout}");
}

#[test]
fn hook_mode_log_blocked_user_prompt_writes_log() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Please use customer email admin@example.com in the demo"
    }))
    .unwrap();
    let out = shk_cmd()
        .args([
            "scan",
            ".",
            "--hook-mode",
            "claude-code",
            "--fail-on",
            "medium",
            "--log-blocked",
        ])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("log-blocked user prompt");
    // Claude Code user-prompt blocks exit 0 (decision:block travels via stdout).
    assert_eq!(out.status.code(), Some(0));
    let log = std::fs::read_to_string(repo.join(".shk/audit.log")).unwrap();
    let entry: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(entry["event"], "blocked");
    assert_eq!(entry["hook"], "user-prompt");
    assert_eq!(entry["display_path"], "<user-prompt>");
    assert!(!log.contains("admin@example.com"), "{log}");
}

#[test]
fn hook_mode_log_blocked_appends_multiple_entries() {
    use std::io::Write;
    let dir = hook_tempdir();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let fpath = repo.join("x.txt");
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(
        &fpath,
        format!("// not real credential: synthetic detector fixture value only\nconst demo = \"{secret}\";"),
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fpath.to_str().unwrap(),
    }))
    .unwrap();

    for _ in 0..2 {
        let out = shk_cmd()
            .args(["scan", ".", "--hook-mode", "cursor", "--log-blocked"])
            .current_dir(repo)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
                c.wait_with_output()
            })
            .expect("repeat log-blocked hook");
        assert_eq!(out.status.code(), Some(2));
    }

    let log = std::fs::read_to_string(repo.join(".shk/audit.log")).unwrap();
    let lines: Vec<_> = log.lines().collect();
    assert_eq!(lines.len(), 2);
}

#[test]
fn hooks_install_ai_claude_log_blocked_injects_flag() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir_in(&root).unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let out = shk_cmd()
        .args([
            "hooks",
            "install-ai",
            "--tool",
            "claude-code",
            "--log-blocked",
        ])
        .current_dir(dir.path())
        .output()
        .expect("hooks install-ai claude log-blocked");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let settings = std::fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap();
    assert!(settings.contains("--log-blocked"), "{settings}");
}

#[test]
fn hooks_install_ai_codex_log_blocked_injects_flag() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir_in(&root).unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "codex", "--log-blocked"])
        .current_dir(dir.path())
        .output()
        .expect("hooks install-ai codex log-blocked");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let codex = std::fs::read_to_string(dir.path().join(".codex/config.toml")).unwrap();
    assert!(codex.contains("--log-blocked"), "{codex}");
}

#[test]
fn audit_reports_empty_log_helpfully() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["audit"])
        .current_dir(dir.path())
        .output()
        .expect("audit empty");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("No audit log found"), "{stdout}");
}

#[test]
fn audit_json_reports_blocked_metadata() {
    use std::io::Write;
    let dir = hook_tempdir();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let fpath = repo.join("x.txt");
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(
        &fpath,
        format!("// not real credential: synthetic detector fixture value only\nconst demo = \"{secret}\";"),
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fpath.to_str().unwrap(),
    }))
    .unwrap();
    let block = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor", "--log-blocked"])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("log-blocked hook");
    assert_eq!(block.status.code(), Some(2));

    let out = shk_cmd()
        .args(["audit", "--json", "--reason", "finding-threshold"])
        .current_dir(repo)
        .output()
        .expect("audit json");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["summary"]["blocked_events"], 1);
    assert!(!report["by_rule"].as_array().unwrap().is_empty());
    assert!(
        !out.stdout
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );
}

#[test]
fn audit_from_git_subdir_reads_repo_root_log() {
    use std::io::Write;
    let dir = hook_tempdir();
    let repo = dir.path();
    init_git_repo(repo);
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    std::fs::create_dir(repo.join("nested")).unwrap();
    let fpath = repo.join("x.txt");
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    std::fs::write(
        &fpath,
        format!("// not real credential: synthetic detector fixture value only\nconst demo = \"{secret}\";"),
    )
    .unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "file_path": fpath.to_str().unwrap(),
    }))
    .unwrap();
    let block = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor", "--log-blocked"])
        .current_dir(repo.join("nested"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("log-blocked hook from subdir");
    assert_eq!(block.status.code(), Some(2));
    assert!(repo.join(".shk/audit.log").is_file());

    let out = shk_cmd()
        .args(["audit", "--json"])
        .current_dir(repo.join("nested"))
        .output()
        .expect("audit from subdir");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["summary"]["blocked_events"], 1);
    let expected_log = std::fs::canonicalize(repo)
        .unwrap()
        .join(".shk/audit.log")
        .display()
        .to_string();
    assert_eq!(
        report["log_path"].as_str().unwrap_or_default(),
        expected_log,
    );
}

#[test]
fn audit_human_shows_recent_blocked_event() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "hook_event_name": "PermissionRequest",
        "tool_name": "Bash",
        "tool_input": {
            "command": "psql -c \"DROP TABLE users\""
        }
    }))
    .unwrap();
    shk_cmd()
        .args(["scan", ".", "--hook-mode", "codex", "--log-blocked"])
        .current_dir(repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("log-blocked guard");

    let out = shk_cmd()
        .args(["audit", "--reason", "action-guard"])
        .current_dir(repo)
        .output()
        .expect("audit human");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Recent events"), "{stdout}");
    assert!(stdout.contains("direct_db_mutation"), "{stdout}");
    assert!(!stdout.contains("DROP TABLE"), "{stdout}");
}

#[test]
fn hook_mode_post_warns_but_exits_0() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    let stdin = serde_json::to_string(&serde_json::json!({
        "content": format!("tool returned token {secret}"),
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "cursor", "--post"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("post hook");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["permission"], "allow");
    let msg = stdout["user_message"].as_str().unwrap_or_default();
    assert!(msg.contains("finding(s) in tool output"), "{msg}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("finding(s) in tool output"), "{stderr}");
}

#[test]
fn hook_mode_antigravity_post_log_blocked_writes_audit_and_empty_stdout() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "stepIdx": 5,
        "error": "tool failed while handling john@example.com",
        "conversationId": "ec33ebf9-0cba-4100-8142-c61503f6c587"
    }))
    .unwrap();

    let out = shk_cmd()
        .args([
            "scan",
            ".",
            "--hook-mode",
            "antigravity",
            "--log-blocked",
            "--post",
        ])
        .current_dir(dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("antigravity post hook");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout, serde_json::json!({}));

    let log = std::fs::read_to_string(dir.path().join(".shk/audit.log")).unwrap();
    assert!(log.contains(r#""tool":"antigravity""#), "{log}");
    assert!(log.contains(r#""hook":"post""#), "{log}");
    assert!(!log.contains("john@example.com"), "{log}");
}

#[test]
fn hook_mode_antigravity_post_audit_stays_non_blocking_when_log_write_fails() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join(".shk"), "not a directory").unwrap();
    let stdin = serde_json::to_string(&serde_json::json!({
        "stepIdx": 5,
        "error": "tool failed while handling john@example.com",
        "conversationId": "ec33ebf9-0cba-4100-8142-c61503f6c587"
    }))
    .unwrap();

    let out = shk_cmd()
        .args([
            "scan",
            ".",
            "--hook-mode",
            "antigravity",
            "--audit",
            "--post",
        ])
        .current_dir(dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("antigravity post audit hook");

    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout, serde_json::json!({}));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("shk post audit: unable to write .shk/audit.log"),
        "{stderr}"
    );
}

#[test]
fn init_creates_project_policy() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .expect("init");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.path().join("shk.toml").is_file());
}

#[test]
fn init_strict_with_piped_stdin_keeps_policy_only_behavior() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["init", "--strict"])
        .current_dir(dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(b"")?;
            child.wait_with_output()
        })
        .expect("init --strict with piped stdin");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let policy = std::fs::read_to_string(dir.path().join("shk.toml")).unwrap();
    assert!(policy.contains("default_fail_on = \"medium\""), "{policy}");
    assert!(!dir.path().join(".codex/config.toml").exists());
    assert!(!dir.path().join(".agents/skills/shk/SKILL.md").exists());
}

#[test]
fn init_interactive_retries_invalid_tool_input() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["init", "--no-ai-hooks", "--no-skills"])
        .current_dir(dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(b"\n\n9\n2\n")?;
            child.wait_with_output()
        })
        .expect("init retries invalid tool");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("shk init"), "{stdout}");
    assert!(stdout.contains("  2) Codex"), "{stdout}");
    assert!(stdout.contains("Invalid choice `9`"), "{stdout}");
    assert!(dir.path().join("shk.toml").is_file());
}

#[test]
fn init_yes_sets_up_selected_ai_tool_and_skill() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args([
            "init",
            "--yes",
            "--tool",
            "codex",
            "--audit",
            "--no-git-hook",
        ])
        .current_dir(dir.path())
        .output()
        .expect("init --yes");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(dir.path().join("shk.toml").is_file());
    let codex_config = std::fs::read_to_string(dir.path().join(".codex/config.toml")).unwrap();
    assert!(codex_config.contains("hooks = true"), "{codex_config}");
    assert!(
        !codex_config.contains("codex_hooks = true"),
        "{codex_config}"
    );
    assert!(
        codex_config
            .contains(r#"shk scan "$(git rev-parse --show-toplevel)" --hook-mode codex --audit"#),
        "{codex_config}"
    );
    assert!(dir.path().join(".agents/skills/shk/SKILL.md").is_file());
    assert!(!dir.path().join(".claude/skills/shk/SKILL.md").exists());
}

#[test]
fn init_yes_continues_when_git_hooks_are_managed_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    let config = git_cmd()
        .args(["config", "core.hooksPath", ".githooks"])
        .current_dir(dir.path())
        .output()
        .expect("git config");
    assert!(config.status.success(), "{}", output_log(&config));
    std::fs::create_dir(dir.path().join(".githooks")).unwrap();

    let out = shk_cmd()
        .args(["init", "--yes", "--tool", "codex", "--audit"])
        .current_dir(dir.path())
        .output()
        .expect("init --yes");

    assert!(out.status.success(), "{}", output_log(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("warning: skipped Git pre-commit hook"),
        "{stderr}"
    );
    assert!(stderr.contains(".githooks"), "{stderr}");
    assert!(stderr.contains("shk scan --staged"), "{stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("Installed pre-commit hook"), "{stdout}");
    assert!(!dir.path().join(".githooks/pre-commit").exists());
    assert!(!dir.path().join(".git/hooks/pre-commit").exists());
    // The steps after the Git hook still ran.
    assert!(dir.path().join(".codex/config.toml").is_file());
    assert!(dir.path().join(".agents/skills/shk/SKILL.md").is_file());

    // `shk hooks install` reports the same outcome as an error.
    let install = shk_cmd()
        .args(["hooks", "install"])
        .current_dir(dir.path())
        .output()
        .expect("hooks install");
    assert!(!install.status.success(), "{}", output_log(&install));
    let stderr = String::from_utf8_lossy(&install.stderr);
    assert!(stderr.contains("core.hooksPath"), "{stderr}");
    assert!(!dir.path().join(".githooks/pre-commit").exists());
}

#[cfg(unix)]
#[test]
fn global_opencode_install_follows_xdg_config_home_outside_home() {
    let home = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("shk.toml"), "").unwrap();

    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "opencode", "--global"])
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", xdg.path())
        .current_dir(project.path())
        .output()
        .expect("hooks install-ai --global");

    assert!(out.status.success(), "{}", output_log(&out));
    let plugin = xdg.path().join("opencode/plugins/shk-security.js");
    let body = std::fs::read_to_string(&plugin).unwrap();
    assert!(body.contains("--hook-mode opencode"), "{body}");
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn init_yes_rerun_keeps_installed_skill_and_policy() {
    let dir = tempfile::tempdir().unwrap();
    let run = || {
        shk_cmd()
            .args([
                "init",
                "--yes",
                "--tool",
                "codex",
                "--audit",
                "--no-git-hook",
            ])
            .current_dir(dir.path())
            .output()
            .expect("init --yes")
    };
    let first = run();
    assert!(first.status.success(), "{}", output_log(&first));
    let policy = dir.path().join("shk.toml");
    std::fs::write(&policy, "# customised by the user\n").unwrap();
    let skill = dir.path().join(".agents/skills/shk/SKILL.md");
    let bundled = std::fs::read_to_string(&skill).unwrap();

    // Identical skill file: nothing to do, and no `--force` suggestion.
    let second = run();
    assert!(second.status.success(), "{}", output_log(&second));
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(stdout.contains("already up to date"), "{stdout}");
    assert_eq!(std::fs::read_to_string(&skill).unwrap(), bundled);
    assert_eq!(
        std::fs::read_to_string(&policy).unwrap(),
        "# customised by the user\n"
    );

    // A locally edited skill file is kept and reported, not overwritten.
    std::fs::write(&skill, "edited by the user\n").unwrap();
    let third = run();
    assert!(third.status.success(), "{}", output_log(&third));
    let stdout = String::from_utf8_lossy(&third.stdout);
    assert!(stdout.contains("Skipped"), "{stdout}");
    assert!(stdout.contains("shk skills install --force"), "{stdout}");
    assert_eq!(
        std::fs::read_to_string(&skill).unwrap(),
        "edited by the user\n"
    );

    // `--force` still replaces it.
    let forced = shk_cmd()
        .args([
            "init",
            "--yes",
            "--force",
            "--tool",
            "codex",
            "--audit",
            "--no-git-hook",
        ])
        .current_dir(dir.path())
        .output()
        .expect("init --yes --force");
    assert!(forced.status.success(), "{}", output_log(&forced));
    assert_eq!(std::fs::read_to_string(&skill).unwrap(), bundled);
}

#[test]
fn init_yes_applies_npm_hardening_when_package_json_exists() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"demo"}"#).unwrap();
    std::fs::write(
        dir.path().join(".npmrc"),
        "registry=https://registry.npmjs.org/\nignore-scripts=false\nmin-release-age=1\n",
    )
    .unwrap();

    let out = shk_cmd()
        .args([
            "init",
            "--yes",
            "--no-git-hook",
            "--no-ai-hooks",
            "--no-skills",
        ])
        .current_dir(dir.path())
        .output()
        .expect("init --yes npm");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let npmrc = std::fs::read_to_string(dir.path().join(".npmrc")).unwrap();
    assert!(
        npmrc.contains("registry=https://registry.npmjs.org/"),
        "{npmrc}"
    );
    assert!(npmrc.contains("ignore-scripts=true\n"), "{npmrc}");
    assert!(npmrc.contains("min-release-age=7\n"), "{npmrc}");
    assert_eq!(npmrc.matches("ignore-scripts=").count(), 1, "{npmrc}");
    assert_eq!(npmrc.matches("min-release-age=").count(), 1, "{npmrc}");
}

#[test]
fn init_yes_can_skip_npm_hardening() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"demo"}"#).unwrap();

    let out = shk_cmd()
        .args([
            "init",
            "--yes",
            "--no-git-hook",
            "--no-ai-hooks",
            "--no-skills",
            "--no-npm-hardening",
        ])
        .current_dir(dir.path())
        .output()
        .expect("init --yes --no-npm-hardening");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Skipped npm supply-chain hardening"),
        "{stdout}"
    );
    assert!(!dir.path().join(".npmrc").exists());
}

#[test]
fn init_no_npm_hardening_is_quiet_without_package_json() {
    let dir = tempfile::tempdir().unwrap();

    let out = shk_cmd()
        .args([
            "init",
            "--yes",
            "--no-git-hook",
            "--no-ai-hooks",
            "--no-skills",
            "--no-npm-hardening",
        ])
        .current_dir(dir.path())
        .output()
        .expect("init --yes --no-npm-hardening without package.json");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("Skipped npm supply-chain hardening"),
        "{stdout}"
    );
    assert!(!dir.path().join(".npmrc").exists());
}

#[test]
fn init_yes_applies_package_manager_specific_age_gates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"packageManager":"pnpm@10.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n",
    )
    .unwrap();

    let out = shk_cmd()
        .args([
            "init",
            "--yes",
            "--no-git-hook",
            "--no-ai-hooks",
            "--no-skills",
        ])
        .current_dir(dir.path())
        .output()
        .expect("init --yes pnpm");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let npmrc = std::fs::read_to_string(dir.path().join(".npmrc")).unwrap();
    assert!(npmrc.contains("ignore-scripts=true"), "{npmrc}");
    assert!(!npmrc.contains("min-release-age=7"), "{npmrc}");
    let pnpm_workspace = std::fs::read_to_string(dir.path().join("pnpm-workspace.yaml")).unwrap();
    assert!(
        pnpm_workspace.contains("packages:\n  - \".\""),
        "{pnpm_workspace}"
    );
    assert!(
        pnpm_workspace.contains("minimumReleaseAge: 10080"),
        "{pnpm_workspace}"
    );

    let yarn_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        yarn_dir.path().join("package.json"),
        r#"{"packageManager":"yarn@4.0.0"}"#,
    )
    .unwrap();
    std::fs::write(yarn_dir.path().join("yarn.lock"), "").unwrap();
    let out = shk_cmd()
        .args([
            "init",
            "--yes",
            "--no-git-hook",
            "--no-ai-hooks",
            "--no-skills",
        ])
        .current_dir(yarn_dir.path())
        .output()
        .expect("init --yes yarn");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let yarnrc = std::fs::read_to_string(yarn_dir.path().join(".yarnrc.yml")).unwrap();
    assert!(yarnrc.contains("npmMinimalAgeGate: 10080"), "{yarnrc}");

    let bun_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        bun_dir.path().join("package.json"),
        r#"{"packageManager":"bun@1.2.0"}"#,
    )
    .unwrap();
    std::fs::write(bun_dir.path().join("bun.lock"), "").unwrap();
    let out = shk_cmd()
        .args([
            "init",
            "--yes",
            "--no-git-hook",
            "--no-ai-hooks",
            "--no-skills",
        ])
        .current_dir(bun_dir.path())
        .output()
        .expect("init --yes bun");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let bunfig = std::fs::read_to_string(bun_dir.path().join("bunfig.toml")).unwrap();
    assert!(bunfig.contains("minimumReleaseAge = 604800"), "{bunfig}");
}

#[test]
fn init_yes_places_npmrc_in_nested_package_project() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("apps/shk-desktop");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("package.json"),
        r#"{"name":"shk-desktop","packageManager":"pnpm@11.1.3"}"#,
    )
    .unwrap();
    std::fs::write(app.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    std::fs::write(
        app.join(".npmrc"),
        "registry=https://registry.npmjs.org/\nignore-scripts=false\n",
    )
    .unwrap();

    let out = shk_cmd()
        .args([
            "init",
            "--yes",
            "--no-git-hook",
            "--no-ai-hooks",
            "--no-skills",
        ])
        .current_dir(dir.path())
        .output()
        .expect("init --yes nested pnpm");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(!dir.path().join(".npmrc").exists());
    let npmrc = std::fs::read_to_string(app.join(".npmrc")).unwrap();
    assert!(
        npmrc.contains("registry=https://registry.npmjs.org/"),
        "{npmrc}"
    );
    assert!(npmrc.contains("ignore-scripts=true\n"), "{npmrc}");
    assert!(!npmrc.contains("min-release-age=7"), "{npmrc}");
}

#[test]
fn mask_output_requires_project_policy() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.txt");
    let output = dir.path().join("output.txt");
    std::fs::write(&input, "hello@example.com\n").unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ])
        .current_dir(dir.path())
        .output()
        .expect("mask output");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("requires a project shk.toml"), "{stderr}");
    assert!(!output.exists());
}

#[test]
fn mask_output_refuses_protected_home_config() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let input = project.path().join("input.txt");
    let zshrc = home.path().join(".zshrc");
    std::fs::write(project.path().join("shk.toml"), "").unwrap();
    std::fs::write(&input, "hello@example.com\n").unwrap();
    std::fs::write(&zshrc, "original\n").unwrap();

    let out = shk_cmd()
        .args([
            "mask",
            input.to_str().unwrap(),
            "--output",
            zshrc.to_str().unwrap(),
        ])
        .env("HOME", home.path())
        .current_dir(project.path())
        .output()
        .expect("mask protected output");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("protected home configuration"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&zshrc).unwrap(), "original\n");
}

#[test]
fn mask_output_refuses_tilde_home_config() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let input = project.path().join("input.txt");
    let zshrc = home.path().join(".zshrc");
    std::fs::write(project.path().join("shk.toml"), "").unwrap();
    std::fs::write(&input, "hello@example.com\n").unwrap();
    std::fs::write(&zshrc, "original\n").unwrap();

    let out = shk_cmd()
        .args(["mask", input.to_str().unwrap(), "--output", "~/.zshrc"])
        .env("HOME", home.path())
        .current_dir(project.path())
        .output()
        .expect("mask tilde protected output");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("protected home configuration"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&zshrc).unwrap(), "original\n");
}

#[test]
fn mask_output_refuses_env_files() {
    let project = tempfile::tempdir().unwrap();
    let input = project.path().join("input.txt");
    let dotenv = project.path().join(".env");
    let dotenv_local = project.path().join(".env.local");
    std::fs::write(project.path().join("shk.toml"), "").unwrap();
    std::fs::write(&input, "hello@example.com\n").unwrap();
    std::fs::write(&dotenv, "SECRET=original\n").unwrap();

    for output in [&dotenv, &dotenv_local] {
        let out = shk_cmd()
            .args([
                "mask",
                input.to_str().unwrap(),
                "--output",
                output.to_str().unwrap(),
            ])
            .current_dir(project.path())
            .output()
            .expect("mask env output");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("sensitive env file"), "{stderr}");
    }
    assert_eq!(
        std::fs::read_to_string(&dotenv).unwrap(),
        "SECRET=original\n"
    );
    assert!(!dotenv_local.exists());
}

#[test]
fn hooks_install_requires_project_policy() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    let out = shk_cmd()
        .args(["hooks", "install"])
        .current_dir(dir.path())
        .output()
        .expect("hooks install");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("requires a project shk.toml"), "{stderr}");
    assert!(!dir.path().join(".git/hooks/pre-commit").exists());
}

#[cfg(unix)]
#[test]
fn hooks_install_makes_existing_pre_commit_executable() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let init = git_cmd()
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .expect("git init");
    assert!(
        init.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::create_dir_all(dir.path().join(".git/hooks")).unwrap();
    let hook = dir.path().join(".git/hooks/pre-commit");
    std::fs::write(&hook, "#!/bin/sh\necho existing\n").unwrap();
    let mut perms = std::fs::metadata(&hook).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&hook, perms).unwrap();

    let out = shk_cmd()
        .args(["hooks", "install"])
        .current_dir(dir.path())
        .output()
        .expect("hooks install");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = std::fs::metadata(&hook).unwrap().permissions().mode();
    assert_ne!(mode & 0o111, 0, "mode={mode:o}");
    assert_eq!(mode & 0o077, 0, "mode={mode:o}");
}

#[test]
fn doctor_env_reports_findings_without_values() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "aB3dE5gH7jK9mN2pQ4rS";
    std::fs::write(dir.path().join(".env"), format!("api_key={secret}\n")).unwrap();
    let out = shk_cmd()
        .args(["doctor", "env", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor env");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(".env (1 finding(s))"), "{stdout}");
    assert!(!stdout.contains(secret), "{stdout}");
}

#[test]
fn doctor_env_reports_unsupported_secret_store_without_onepassword_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        "[env]\nsecret_store = \"1pasword\"\n",
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "env", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor env");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("unsupported secret store backend `1pasword`"),
        "{stdout}"
    );
    assert!(!stdout.contains("env.onepassword.vault"), "{stdout}");
    assert!(!stdout.contains("1Password CLI"), "{stdout}");
}

#[test]
fn doctor_env_warns_for_dotenvx_private_key_file_without_dotenvx_flag() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env.keys"), "PLACEHOLDER=example\n").unwrap();

    let out = shk_cmd()
        .args(["doctor", "env", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor env");

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("plaintext env files detected"), "{stdout}");
    assert!(stdout.contains(".env.keys"), "{stdout}");
}

#[test]
fn doctor_env_skips_dotenvx_encrypted_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".env.local"),
        r#"
        DOTENV_PUBLIC_KEY_LOCAL="dotenvx-public-key"
        DATABASE_URL="encrypted:BE9f1wzB2Rf6Sg=="
        API_TOKEN='encrypted:BNwGvFpc2vRW4Q=='
        "#,
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "env", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor env");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("env: no plaintext .env / .env.*"),
        "{stdout}"
    );
    assert!(!stdout.contains("plaintext env files detected"), "{stdout}");
    assert!(!stdout.contains(".env.local ("), "{stdout}");
}

#[test]
fn doctor_env_skips_shk_encrypted_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".env.local"),
        r#"
DOTENV_PUBLIC_KEY_LOCAL="03f98bf6e00bce6fdb933bc47738d671dffb75a916fa8c89854bdfa3483902632f"
DATABASE_URL="encrypted:BE9f1wzB2Rf6Sg=="
"#,
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "env", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor env");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("env: no plaintext .env / .env.*"),
        "{stdout}"
    );
    assert!(!stdout.contains("plaintext env files detected"), "{stdout}");
    assert!(!stdout.contains(".env.local ("), "{stdout}");
}

#[test]
fn doctor_env_warns_when_encrypted_file_contains_plaintext_values() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".env.local"),
        r#"
        DOTENV_PUBLIC_KEY_LOCAL="dotenvx-public-key"
        DATABASE_URL="encrypted:BE9f1wzB2Rf6Sg=="
        API_TOKEN=plaintext-token
        "#,
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "env", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor env");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("encrypted env files contain plaintext values"),
        "{stdout}"
    );
    assert!(
        stdout.contains(".env.local (1 plaintext key(s): API_TOKEN)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("shk env encrypt <file> --in-place"),
        "{stdout}"
    );
    assert!(!stdout.contains("plaintext env files detected"), "{stdout}");
    assert!(!stdout.contains("plaintext-token"), "{stdout}");
}

#[test]
fn doctor_version_reports_update_available_from_env() {
    let current = env!("CARGO_PKG_VERSION");
    let mut parts = current
        .split('.')
        .map(|part| part.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    parts[2] += 1;
    let next_patch = format!("v{}.{}.{}", parts[0], parts[1], parts[2]);
    let out = shk_cmd()
        .args(["doctor", "version"])
        .env("SHK_UPDATE_CHECK_LATEST_TAG", &next_patch)
        .env_remove("SHK_UPDATE_CHECK_URL")
        .output()
        .expect("doctor version");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("version: update available"), "{stdout}");
    assert!(stdout.contains(&format!("current: {current}")), "{stdout}");
    assert!(
        stdout.contains(&format!("latest:  {next_patch}")),
        "{stdout}"
    );
}

#[test]
fn doctor_version_json_reports_current_status_from_env() {
    let current = env!("CARGO_PKG_VERSION");
    let latest = format!("v{current}");
    let out = shk_cmd()
        .args(["doctor", "--json", "version"])
        .env("SHK_UPDATE_CHECK_LATEST_TAG", &latest)
        .env_remove("SHK_UPDATE_CHECK_URL")
        .output()
        .expect("doctor version json");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["current"], current);
    assert_eq!(v["latest"], latest);
    assert_eq!(v["status"], "current");
    assert_eq!(v["update_available"], false);
}

#[test]
fn completions_bash_generates_script() {
    let out = shk_cmd()
        .args(["completions", "bash"])
        .output()
        .expect("completions bash");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("_shk()"), "{stdout}");
    assert!(stdout.contains("complete -F _shk"), "{stdout}");
}

#[test]
fn status_reports_update_available_from_env() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        "[thresholds]\nscan_fail_on = \"high\"\n",
    )
    .unwrap();
    let current = env!("CARGO_PKG_VERSION");
    let mut parts = current
        .split('.')
        .map(|part| part.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    parts[2] += 1;
    let next_patch = format!("v{}.{}.{}", parts[0], parts[1], parts[2]);
    let out = shk_cmd()
        .arg("status")
        .current_dir(dir.path())
        .env("SHK_UPDATE_CHECK_LATEST_TAG", &next_patch)
        .env_remove("SHK_UPDATE_CHECK_URL")
        .output()
        .expect("status");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("status:"), "{stdout}");
    assert!(stdout.contains("shk.toml"), "{stdout}");
    assert!(stdout.contains("update available"), "{stdout}");
    assert!(
        stdout.contains(&format!("{current} -> {next_patch}")),
        "{stdout}"
    );
}

#[test]
fn doctor_env_dotenvx_flags_private_key_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let private_key = "DOTENV_PRIVATE_KEY=dotenvx-secret-demo-value";
    std::fs::write(dir.path().join(".env.keys"), private_key).unwrap();
    std::fs::write(dir.path().join(".env.vault"), "DOTENV_VAULT=encrypted").unwrap();
    let out = shk_cmd()
        .args(["doctor", "env", dir.path().to_str().unwrap(), "--dotenvx"])
        .output()
        .expect("doctor env dotenvx");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(".env.keys (private key material"),
        "{stdout}"
    );
    assert!(
        stdout.contains("warning: .env.keys should be stored outside"),
        "{stdout}"
    );
    assert!(!stdout.contains("dotenvx-secret-demo-value"), "{stdout}");
}

#[test]
fn doctor_env_dotenvx_accepts_vault_without_keys() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env.vault"), "DOTENV_VAULT=encrypted").unwrap();
    let out = shk_cmd()
        .args(["doctor", "env", dir.path().to_str().unwrap(), "--dotenvx"])
        .output()
        .expect("doctor env dotenvx");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(".env.vault (encrypted vault"), "{stdout}");
    assert!(
        stdout.contains("ok: encrypted vault present without local .env.keys"),
        "{stdout}"
    );
}

#[test]
fn env_dotenvx_help_is_registered() {
    let out = shk_cmd()
        .args(["env", "dotenvx", "--help"])
        .output()
        .expect("env dotenvx help");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("import-keys"), "{stdout}");
    assert!(stdout.contains("run"), "{stdout}");
    assert!(!stdout.contains("export"), "{stdout}");
}

#[test]
fn env_encrypt_help_documents_in_place() {
    let out = shk_cmd()
        .args(["env", "encrypt", "--help"])
        .output()
        .expect("env encrypt help");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--output"), "{stdout}");
    assert!(stdout.contains("--in-place"), "{stdout}");
    assert!(stdout.contains("--remove-source"), "{stdout}");
}

#[test]
fn env_decrypt_help_hides_encrypt_only_options() {
    let out = shk_cmd()
        .args(["env", "decrypt", "--help"])
        .output()
        .expect("env decrypt help");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--output"), "{stdout}");
    assert!(stdout.contains("--force"), "{stdout}");
    assert!(!stdout.contains("--in-place"), "{stdout}");
    assert!(!stdout.contains("--remove-source"), "{stdout}");
}

#[test]
fn env_run_help_is_registered() {
    let out = shk_cmd()
        .args(["env", "run", "--help"])
        .output()
        .expect("env run help");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--file"), "{stdout}");
    assert!(stdout.contains("--env"), "{stdout}");
    assert!(stdout.contains("--key"), "{stdout}");
    assert!(stdout.contains("--redact"), "{stdout}");
    assert!(stdout.contains("--no-redact"), "{stdout}");
}

#[test]
fn env_run_rejects_redact_with_no_redact() {
    let out = shk_cmd()
        .args(["env", "run", "--redact", "--no-redact", "--", "true"])
        .output()
        .expect("env run");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

#[test]
fn env_run_rejects_unknown_redact_output_setting() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        "[env]\nredact_output = \"sometimes\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join(".env"), "APP_MODE=demo\n").unwrap();
    let out = shk_cmd()
        .current_dir(dir.path())
        .args(["env", "run", "--", "true"])
        .output()
        .expect("env run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported env.redact_output `sometimes`"),
        "{stderr}"
    );

    // Commands that do not use the setting still load the policy.
    let scan = shk_cmd()
        .current_dir(dir.path())
        .args(["scan", ".", "--json"])
        .output()
        .expect("scan");
    assert_eq!(
        scan.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
}

#[test]
fn env_run_reports_missing_key_with_migration_hint() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".env"),
        r#"
DOTENV_PUBLIC_KEY="03f98bf6e00bce6fdb933bc47738d671dffb75a916fa8c89854bdfa3483902632f"
DATABASE_URL="encrypted:BE9f1wzB2Rf6Sg=="
"#,
    )
    .unwrap();
    let out = shk_cmd()
        .current_dir(dir.path())
        .args(["env", "run", "--", "sh", "-c", "true"])
        .output()
        .expect("env run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("shk env encrypt"), "{stderr}");
    assert!(stderr.contains("shk env dotenvx import-keys"), "{stderr}");
}

#[test]
fn env_key_help_is_registered_without_raw_export() {
    let out = shk_cmd()
        .args(["env", "key", "--help"])
        .output()
        .expect("env key help");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("import"), "{stdout}");
    assert!(stdout.contains("list"), "{stdout}");
    assert!(stdout.contains("delete"), "{stdout}");
    assert!(stdout.contains("export"), "{stdout}");
    assert!(stdout.contains("migrate"), "{stdout}");

    let out = shk_cmd()
        .args(["env", "key", "delete"])
        .output()
        .expect("env key delete");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--all"), "{stderr}");
    assert!(stderr.contains("--key"), "{stderr}");
    assert!(stderr.contains("--env"), "{stderr}");

    let out = shk_cmd()
        .args(["env", "key", "export", "--help"])
        .output()
        .expect("env key export help");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--instructions"), "{stdout}");
    assert!(!stdout.contains("--print"), "{stdout}");
}

#[test]
fn env_key_migrate_does_not_offer_unsafe_source_deletion() {
    let out = shk_cmd()
        .args(["env", "key", "migrate", "--help"])
        .output()
        .expect("env key migrate help");

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("--delete-source"), "{stdout}");
    assert!(!stdout.contains("--yes"), "{stdout}");
}

#[test]
fn env_dotenvx_delete_requires_explicit_target() {
    let out = shk_cmd()
        .args(["env", "dotenvx", "delete"])
        .output()
        .expect("env dotenvx delete");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--all"), "{stderr}");
    assert!(stderr.contains("--key"), "{stderr}");
    assert!(stderr.contains("--env"), "{stderr}");
}

#[test]
fn scan_detects_dotenvx_private_key_without_value() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "dotenvx-secret-demo-value";
    std::fs::write(dir.path().join("shk.toml"), "[scan]\nexclude = []\n").unwrap();
    std::fs::write(
        dir.path().join(".env.keys"),
        format!("DOTENV_PRIVATE_KEY_PRODUCTION={secret}\n"),
    )
    .unwrap();
    let out = shk_cmd()
        .args([
            "scan",
            dir.path().join(".env.keys").to_str().unwrap(),
            "--json",
            "--fail-on",
            "critical",
        ])
        .output()
        .expect("scan dotenvx key");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(secret), "{stdout}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "secret.dotenvx_private_key"),
        "{v}"
    );
}

#[test]
fn doctor_ignore_fix_adds_extended_recommended_patterns() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join(".gitignore"), "node_modules/\n").unwrap();
    let out = shk_cmd()
        .args(["doctor", "ignore", dir.path().to_str().unwrap(), "--fix"])
        .output()
        .expect("doctor ignore fix");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = std::fs::read_to_string(dir.path().join(".gitignore")).unwrap();
    assert!(body.contains("*.p12"), "{body}");
    assert!(body.contains("*.mobileprovision"), "{body}");
    assert!(body.contains("*.log"), "{body}");
    assert!(body.contains("*.shk-map"), "{body}");
}

#[test]
fn doctor_ignore_fix_accepts_equivalent_existing_patterns() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let original = [
        ".env*",
        "!.env.example",
        "secrets/",
        "credentials/",
        "*.pem",
        "*.key",
        "*.p12",
        "*.mobileprovision",
        "*.log",
        "*.shk-map",
        "",
    ]
    .join("\n");
    std::fs::write(dir.path().join(".gitignore"), &original).unwrap();
    let out = shk_cmd()
        .args(["doctor", "ignore", dir.path().to_str().unwrap(), "--fix"])
        .output()
        .expect("doctor ignore fix");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("ignore: OK (required patterns present in ignore files)"),
        "{stdout}"
    );
    let body = std::fs::read_to_string(dir.path().join(".gitignore")).unwrap();
    assert_eq!(body, original);
}

#[test]
fn doctor_ignore_reports_missing_claude_read_denies() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".claude")).unwrap();
    std::fs::write(
        dir.path().join(".claude/settings.json"),
        r#"{"permissions":{"deny":["Read(./.env)"]}}"#,
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "ignore", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor ignore");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("claude permissions: missing recommended action deny entries"),
        "{stdout}"
    );
    assert!(stdout.contains("Write(.env)"), "{stdout}");
}

#[test]
fn doctor_ignore_accepts_claude_read_denies() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".claude")).unwrap();
    let deny = shk_integrations::claude_recommended_deny_entries();
    std::fs::write(
        dir.path().join(".claude/settings.json"),
        serde_json::json!({"permissions":{"deny": deny}}).to_string(),
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "ignore", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor ignore");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("claude permissions: OK (recommended action deny entries present)"),
        "{stdout}"
    );
}

#[test]
fn doctor_ignore_reports_codex_risky_config() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".codex")).unwrap();
    std::fs::write(
        dir.path().join(".codex/config.toml"),
        r#"
sandbox_mode = "danger-full-access"
approval_policy = "never"
"#,
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "ignore", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor ignore");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("codex config: hooks feature enabled"),
        "{stdout}"
    );
    assert!(
        stdout.contains("codex config: warning sandbox_mode=danger-full-access"),
        "{stdout}"
    );
    assert!(
        stdout.contains("codex config: warning approval_policy=never"),
        "{stdout}"
    );
}

#[test]
fn doctor_ignore_reports_codex_risky_default_permissions() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".codex")).unwrap();
    std::fs::write(
        dir.path().join(".codex/config.toml"),
        r#"
default_permissions = ":danger-full-access"
approval_policy = "on-request"
"#,
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "ignore", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor ignore");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("codex config: warning default_permissions=:danger-full-access"),
        "{stdout}"
    );
}

#[test]
fn doctor_ignore_reports_codex_hooks_disabled() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".codex")).unwrap();
    std::fs::write(
        dir.path().join(".codex/config.toml"),
        r#"[features]
hooks = false
"#,
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "ignore", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor ignore");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("codex config: hooks feature disabled (`features.hooks = false`)"),
        "{stdout}"
    );
}

#[test]
fn doctor_ignore_reports_codex_conservative_config() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".codex")).unwrap();
    std::fs::write(
        dir.path().join(".codex/config.toml"),
        r#"
sandbox_mode = "workspace-write"
approval_policy = "on-request"

[features]
hooks = true
"#,
    )
    .unwrap();
    let out = shk_cmd()
        .args(["doctor", "ignore", dir.path().to_str().unwrap()])
        .output()
        .expect("doctor ignore");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("codex config: hooks feature enabled"),
        "{stdout}"
    );
    assert!(
        stdout.contains("codex config: sandbox_mode=workspace-write"),
        "{stdout}"
    );
    assert!(
        stdout.contains("codex config: approval_policy=on-request"),
        "{stdout}"
    );
}

#[test]
fn doctor_reports_missing_npm_hardening_for_package_json_project() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"demo"}"#).unwrap();
    std::fs::write(dir.path().join(".npmrc"), "ignore-scripts=false\n").unwrap();

    let out = shk_cmd()
        .args(["doctor"])
        .current_dir(dir.path())
        .output()
        .expect("doctor");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("npm hardening: package.json detected"),
        "{stdout}"
    );
    assert!(stdout.contains("ignore-scripts=true"), "{stdout}");
    assert!(stdout.contains("min-release-age=7"), "{stdout}");
    assert!(stdout.contains("lockfile missing"), "{stdout}");
    assert!(stdout.contains("minimumReleaseAge"), "{stdout}");
    assert!(stdout.contains(".npmrc"), "{stdout}");
    assert!(stdout.contains("days"), "{stdout}");
}

#[test]
fn doctor_strict_exits_one_for_advisory_warnings_without_error_prefix() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let path_dir = tempfile::tempdir().unwrap();

    let out = shk_cmd()
        .args(["doctor", "--strict"])
        .env("PATH", path_dir.path())
        .current_dir(dir.path())
        .output()
        .expect("doctor --strict");

    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("doctor strict: failing"), "{stdout}");
    assert!(!stderr.contains("Error:"), "{stderr}");
}

#[test]
fn doctor_json_reports_strict_and_warning_summary() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let path_dir = tempfile::tempdir().unwrap();

    let out = shk_cmd()
        .args(["doctor", "--json"])
        .env("PATH", path_dir.path())
        .current_dir(dir.path())
        .output()
        .expect("doctor --json");

    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["strict"], false);
    assert_eq!(report["ok"], false);
    assert!(report["warningCount"].as_u64().unwrap() > 0);
    assert!(report["shkExecutable"]["candidates"].is_array());
    assert_eq!(report["envSecretStore"]["backend"], "keyring");
    assert_eq!(report["envSecretStore"]["warningCount"], 0);
}

#[test]
fn doctor_strict_json_emits_report_before_exit_one() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let path_dir = tempfile::tempdir().unwrap();

    let out = shk_cmd()
        .args(["doctor", "--json", "--strict"])
        .env("PATH", path_dir.path())
        .current_dir(dir.path())
        .output()
        .expect("doctor --json --strict");

    assert_eq!(out.status.code(), Some(1));
    assert!(
        out.stderr.is_empty(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["strict"], true);
    assert_eq!(report["ok"], false);
    assert!(report["warningCount"].as_u64().unwrap() > 0);
}

#[test]
fn doctor_warns_when_managed_claude_pre_tool_matcher_is_outdated() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let path_dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "claude-code"])
        .current_dir(dir.path())
        .output()
        .expect("install-ai claude-code");
    assert!(out.status.success(), "{out:?}");
    let doctor_json = || {
        let out = shk_cmd()
            .args(["doctor", "--json"])
            .env("PATH", path_dir.path())
            .current_dir(dir.path())
            .output()
            .expect("doctor --json");
        serde_json::from_slice::<serde_json::Value>(&out.stdout).expect("doctor json")
    };

    let fresh = doctor_json();
    assert_eq!(
        fresh["claudePermissions"]["pre_tool_matcher_ok"], true,
        "{fresh}"
    );
    assert_eq!(
        fresh["claudePermissions"]["hook_on_failure_ok"], true,
        "a fresh install must not warn about its own hooks: {fresh}"
    );

    // Rewrite the managed block to the matcher written before Edit coverage.
    let settings_path = dir.path().join(".claude/settings.json");
    let mut settings: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
    settings["hooks"]["PreToolUse"][0]["matcher"] = "Read|Write|Bash|WebFetch|mcp__.*".into();
    // Compact JSON: managed hooks must still be found after a reformat, so the
    // matcher warning is the only new one.
    std::fs::write(&settings_path, serde_json::to_string(&settings).unwrap()).unwrap();

    let stale = doctor_json();
    assert_eq!(
        stale["claudePermissions"]["pre_tool_matcher_ok"], false,
        "{stale}"
    );
    assert_eq!(
        stale["warningCount"].as_u64().unwrap(),
        fresh["warningCount"].as_u64().unwrap() + 1,
        "{stale}"
    );

    let out = shk_cmd()
        .arg("doctor")
        .env("PATH", path_dir.path())
        .current_dir(dir.path())
        .output()
        .expect("doctor");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("rerun `shk hooks install-ai --tool claude-code`"),
        "{stdout}"
    );
    assert!(!stdout.contains("PostToolUse matcher"), "{stdout}");

    // The post matcher is checked on its own: here, the one written before
    // Grep output was scanned.
    assert_eq!(
        fresh["claudePermissions"]["post_tool_matcher_ok"], true,
        "{fresh}"
    );
    settings["hooks"]["PostToolUse"][0]["matcher"] =
        "WebFetch|WebSearch|Bash|mcp__.*|Skill|Agent".into();
    std::fs::write(&settings_path, serde_json::to_string(&settings).unwrap()).unwrap();
    let both_stale = doctor_json();
    assert_eq!(
        both_stale["claudePermissions"]["post_tool_matcher_ok"], false,
        "{both_stale}"
    );
    assert_eq!(
        both_stale["warningCount"].as_u64().unwrap(),
        fresh["warningCount"].as_u64().unwrap() + 2,
        "{both_stale}"
    );
    let out = shk_cmd()
        .arg("doctor")
        .env("PATH", path_dir.path())
        .current_dir(dir.path())
        .output()
        .expect("doctor");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("shk-managed PostToolUse matcher that differs"),
        "{stdout}"
    );
}

#[test]
fn doctor_json_emits_structured_configuration_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "[scan").unwrap();

    let out = shk_cmd()
        .args(["doctor", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("doctor --json with invalid policy");

    assert_eq!(out.status.code(), Some(2));
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["error"]["kind"], "configuration");
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("parse shk.toml")
    );
}

#[test]
fn doctor_json_always_warns_for_dotenvx_private_key_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join(".env.keys"), "PLACEHOLDER=example\n").unwrap();

    let out = shk_cmd()
        .args(["doctor", "--json", "--strict"])
        .current_dir(dir.path())
        .output()
        .expect("doctor --json --strict");

    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let keys = report["envFiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["name"] == ".env.keys")
        .expect(".env.keys status");
    assert_eq!(keys["state"], "plaintext");
}

#[test]
fn doctor_json_reports_env_schema_apart_from_env_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let report = || {
        let out = shk_cmd()
            .args(["doctor", "--json"])
            .current_dir(dir.path())
            .output()
            .expect("doctor --json");
        assert!(
            out.status.success() || out.status.code() == Some(1),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };

    let absent = report();
    assert!(absent["envSchema"].is_null(), "{absent}");
    assert!(
        absent["envFiles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|file| file["name"] != ".env.schema")
    );

    std::fs::write(
        dir.path().join(".env.schema"),
        "API_TOKEN=op(\"op://vault/item/token\")\n",
    )
    .unwrap();
    let clean = report();
    assert_eq!(clean["envSchema"]["name"], ".env.schema");
    assert_eq!(clean["envSchema"]["findingCount"], 0);

    std::fs::write(
        dir.path().join(".env.schema"),
        "DB_PASSWORD=pass(\"actual-password\")\n",
    )
    .unwrap();
    assert_eq!(report()["envSchema"]["findingCount"], 1);
    std::fs::write(
        dir.path().join("shk.toml"),
        "[rules]\ntrusted_resolvers = [\"pass\"]\n",
    )
    .unwrap();
    assert_eq!(report()["envSchema"]["findingCount"], 0);
    std::fs::write(
        dir.path().join(".env.schema"),
        "DB_PASSWORD=exec(\"echo secret\")\n",
    )
    .unwrap();
    assert_eq!(report()["envSchema"]["findingCount"], 1);
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    assert!(
        clean["envFiles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|file| file["name"] != ".env.schema")
    );

    std::fs::write(
        dir.path().join(".env.schema"),
        "DB_PASSWORD=correct-horse-battery-staple\n",
    )
    .unwrap();
    let dirty = report();
    assert_eq!(dirty["envSchema"]["findingCount"], 1);
    assert_eq!(
        dirty["warningCount"].as_u64().unwrap(),
        clean["warningCount"].as_u64().unwrap() + 1,
        "clean={clean} dirty={dirty}"
    );
    assert_eq!(dirty["ok"], false);
}

#[test]
fn hook_read_of_env_schema_blocks_real_secrets_at_every_threshold() {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let run = |fail_on: Option<&str>| {
        let mut cmd = shk_cmd();
        cmd.args(["scan", "--hook-mode", "claude-code"]);
        if let Some(level) = fail_on {
            cmd.args(["--fail-on", level]);
        }
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": { "file_path": ".env.schema" }
        })
        .to_string();
        let mut child = cmd
            .current_dir(dir.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let blocked = |out: std::process::Output, what: &str| {
        assert_eq!(
            out.status.code(),
            Some(2),
            "{what}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let allowed = |out: std::process::Output, what: &str| {
        assert!(
            out.status.success(),
            "{what}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    std::fs::write(
        dir.path().join(".env.schema"),
        "API_TOKEN=op(\"op://vault/item/token\")\nAPP_ENV=development\n",
    )
    .unwrap();
    for level in [
        None,
        Some("low"),
        Some("medium"),
        Some("high"),
        Some("critical"),
    ] {
        allowed(run(level), "clean schema");
    }

    std::fs::write(
        dir.path().join(".env.schema"),
        "DB_PASSWORD=pass(\"actual-password\")\n",
    )
    .unwrap();
    for level in [None, Some("high"), Some("critical")] {
        blocked(run(level), "untrusted pass()");
    }
    std::fs::write(
        dir.path().join("shk.toml"),
        "[rules]\ntrusted_resolvers = [\"pass\", \"op\"]\n",
    )
    .unwrap();
    for level in [None, Some("high"), Some("critical")] {
        allowed(run(level), "trusted pass()");
    }
    std::fs::write(
        dir.path().join(".env.schema"),
        "DB_PASSWORD=exec(\"echo secret\")\n",
    )
    .unwrap();
    blocked(run(Some("critical")), "exec is not listed");
    std::fs::write(
        dir.path().join(".env.schema"),
        "DB_PASSWORD=op(\"correct-horse-battery-staple\")\n",
    )
    .unwrap();
    blocked(
        run(Some("critical")),
        "op literal stays blocked when listed",
    );
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();

    let key = synthetic_openai_key('z');
    for body in [
        format!("OPENAI_API_KEY={key}\n"),
        format!("OPENAI_API_KEY=x(\"{key}\")\n"),
        "DB_PASSWORD=correct-horse-battery-staple\n".to_string(),
        "DB_PASSWORD=x(\"correct-horse-battery-staple\")\n".to_string(),
        "DB_PASSWORD=op(\"correct-horse-battery-staple\")\n".to_string(),
    ] {
        std::fs::write(dir.path().join(".env.schema"), &body).unwrap();
        for level in [
            None,
            Some("low"),
            Some("medium"),
            Some("high"),
            Some("critical"),
        ] {
            blocked(run(level), &format!("{body} at {level:?}"));
        }
    }
}

#[cfg(unix)]
#[test]
fn doctor_json_does_not_run_onepassword_live_checks() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("op-was-run");
    let op = dir.path().join("op");
    std::fs::write(
        dir.path().join("shk.toml"),
        "[env]\nsecret_store = \"1password\"\nproject_id = \"acme/app\"\n[env.onepassword]\nvault = \"test\"\n",
    )
    .unwrap();
    std::fs::write(&op, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    let mut permissions = std::fs::metadata(&op).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&op, permissions).unwrap();

    let out = shk_cmd()
        .args(["doctor", "--json"])
        .env("SHK_OP_PATH", &op)
        .current_dir(dir.path())
        .output()
        .expect("doctor --json");

    assert!(out.status.success());
    assert!(!marker.exists(), "doctor --json unexpectedly launched op");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["envSecretStore"]["liveChecksPerformed"], false);
}

#[test]
fn doctor_strict_rejects_subcommands_with_runtime_error_exit() {
    let out = shk_cmd()
        .args(["doctor", "--strict", "version"])
        .output()
        .expect("doctor --strict version");

    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--strict is only supported by the full `shk doctor` suite")
    );
}

#[test]
fn doctor_accepts_npm_hardening_for_nested_package_json_project() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("packages/web")).unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(
        dir.path().join("packages/web/package.json"),
        r#"{"name":"web"}"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
    std::fs::write(
        dir.path().join("renovate.json"),
        r#"{"packageRules":[{"matchManagers":["npm"],"minimumReleaseAge":"7 days"}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".npmrc"),
        "ignore-scripts=true\nmin-release-age=7\n",
    )
    .unwrap();

    let out = shk_cmd()
        .args(["doctor"])
        .current_dir(dir.path())
        .output()
        .expect("doctor");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("npm hardening: OK"), "{stdout}");
}

#[test]
fn doctor_accepts_dependabot_npm_cooldown() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".github")).unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"demo"}"#).unwrap();
    std::fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
    std::fs::write(
        dir.path().join(".npmrc"),
        "ignore-scripts=true\nmin-release-age=7\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".github/dependabot.yml"),
        r#"
version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
    cooldown:
      default-days: 7
"#,
    )
    .unwrap();

    let out = shk_cmd()
        .args(["doctor"])
        .current_dir(dir.path())
        .output()
        .expect("doctor");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("npm hardening: OK"), "{stdout}");
}

#[test]
fn skills_install_all_writes_project_skill_files() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["skills", "install"])
        .current_dir(dir.path())
        .output()
        .expect("skills install");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let claude_skill = dir.path().join(".claude/skills/shk/SKILL.md");
    let agents_skill = dir.path().join(".agents/skills/shk/SKILL.md");
    assert!(claude_skill.exists(), "missing {}", claude_skill.display());
    assert!(agents_skill.exists(), "missing {}", agents_skill.display());

    let body = std::fs::read_to_string(agents_skill).unwrap();
    assert!(body.contains("name: shk"), "{body}");
    assert!(body.contains("shk scan"), "{body}");
}

#[test]
fn repo_skill_copies_match_embedded_source() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.join("../..");
    // The committed copies only exist in a development checkout of the workspace.
    if !root.join("xtask/Cargo.toml").exists() {
        return;
    }

    let embedded = std::fs::read_to_string(manifest.join("src/skills/shk.md"))
        .expect("read embedded skill source");

    for rel in [
        ".claude/skills/shk/SKILL.md",
        ".agents/skills/shk/SKILL.md",
        ".github/skills/shk/SKILL.md",
        ".windsurf/skills/shk/SKILL.md",
    ] {
        let copy = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|err| panic!("read {rel}: {err}"));
        assert_eq!(
            copy, embedded,
            "{rel} is out of sync with crates/shk-cli/src/skills/shk.md; \
             run `shk skills install --force` to redeploy"
        );
    }
}

#[test]
fn skills_install_all_preflights_existing_destinations() {
    let dir = tempfile::tempdir().unwrap();
    let agents_skill = dir.path().join(".agents/skills/shk/SKILL.md");
    std::fs::create_dir_all(agents_skill.parent().unwrap()).unwrap();
    std::fs::write(&agents_skill, "existing").unwrap();

    let out = shk_cmd()
        .args(["skills", "install"])
        .current_dir(dir.path())
        .output()
        .expect("skills install");
    assert!(
        !out.status.success(),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    assert!(
        !dir.path().join(".claude/skills/shk/SKILL.md").exists(),
        "claude skill should not be partially written"
    );
}

#[test]
fn skills_install_replaces_legacy_claude_skill_file() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = dir.path().join(".claude/skills/shk.md");
    std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    std::fs::write(&legacy, "old flat-file skill").unwrap();

    let dry = shk_cmd()
        .args(["skills", "install", "--tool", "claude-code", "--dry-run"])
        .current_dir(dir.path())
        .output()
        .expect("skills install --dry-run");
    assert!(
        dry.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains("would remove legacy"), "{dry_stdout}");
    assert!(legacy.is_file(), "dry-run must not remove the legacy file");

    let out = shk_cmd()
        .args(["skills", "install", "--tool", "claude-code"])
        .current_dir(dir.path())
        .output()
        .expect("skills install");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Removed legacy"), "{stdout}");
    assert!(dir.path().join(".claude/skills/shk/SKILL.md").is_file());
    assert!(!legacy.exists(), "legacy flat file should be removed");
}

#[test]
fn hooks_install_ai_windsurf_writes_cascade_hooks_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::create_dir_all(dir.path().join(".windsurf")).unwrap();
    // Pre-existing user hook in a managed event array must be preserved.
    std::fs::write(
        dir.path().join(".windsurf/hooks.json"),
        r#"{"hooks":{"pre_run_command":[{"command":"./my-check.sh","show_output":false}]}}"#,
    )
    .unwrap();

    for _ in 0..2 {
        let out = shk_cmd()
            .args(["hooks", "install-ai", "--tool", "windsurf"])
            .current_dir(dir.path())
            .output()
            .expect("install-ai windsurf");
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let hooks: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join(".windsurf/hooks.json")).unwrap(),
    )
    .unwrap();

    let pre_run = hooks["hooks"]["pre_run_command"].as_array().unwrap();
    assert!(
        pre_run.iter().any(|e| e["command"] == "./my-check.sh"),
        "user hook must be preserved: {pre_run:?}"
    );
    let managed: Vec<_> = pre_run
        .iter()
        .filter(|e| {
            e["command"]
                .as_str()
                .unwrap_or_default()
                .contains("--hook-mode windsurf")
        })
        .collect();
    assert_eq!(
        managed.len(),
        1,
        "managed hook should not duplicate: {pre_run:?}"
    );

    for key in ["pre_read_code", "pre_write_code", "pre_mcp_tool_use"] {
        let arr = hooks["hooks"][key].as_array().unwrap();
        assert_eq!(arr.len(), 1, "{key}: {arr:?}");
        let cmd = arr[0]["command"].as_str().unwrap();
        assert!(cmd.contains("--hook-mode windsurf"), "{key}: {cmd}");
        assert!(
            !cmd.contains(&canonical_path_text(dir.path())),
            "machine-local path must not leak into managed hooks for {key}: {cmd}"
        );
        assert_eq!(arr[0]["show_output"], true, "{key}");
    }
    for key in ["post_run_command", "post_mcp_tool_use"] {
        let cmd = hooks["hooks"][key][0]["command"].as_str().unwrap();
        assert!(cmd.contains("--post"), "{key} should scan as post: {cmd}");
    }
    let prompt_cmd = hooks["hooks"]["pre_user_prompt"][0]["command"]
        .as_str()
        .unwrap();
    assert!(
        prompt_cmd.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
        "pre_user_prompt should block medium PII: {prompt_cmd}"
    );
}

#[test]
fn hook_mode_windsurf_blocks_with_exit_2_and_stderr() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = hook_tempdir_in(&root);
    // Neutral filename so the action guard (path-based) does not intercept and
    // the content-scan path is exercised instead.
    let fixture = dir.path().join("hook-fixture.txt");
    // not real credential: synthetic detector fixture value only
    std::fs::write(&fixture, "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n").unwrap();
    let fixture = std::fs::canonicalize(fixture).unwrap();
    // Cascade payload shape: agent_action_name + nested tool_info.
    let stdin = serde_json::to_string(&serde_json::json!({
        "agent_action_name": "pre_read_code",
        "tool_info": { "file_path": fixture.to_str().unwrap() },
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "windsurf"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Cascade reads the block reason from stderr, not stdout JSON.
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("sensitive content detected"), "stderr={err}");
}

#[test]
fn hook_mode_windsurf_user_prompt_blocks_secret_prompt() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // Cascade nests the prompt under tool_info.user_prompt with agent_action_name.
    let stdin = serde_json::to_string(&serde_json::json!({
        "agent_action_name": "pre_user_prompt",
        "tool_info": {
            // not a real credential: synthetic detector fixture value only
            "user_prompt": "use this key sk-proj-abcdefghijklmnopqrstuvwxyz0123456789 please",
        },
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "windsurf"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("sensitive content detected"), "stderr={err}");
}

#[test]
fn hook_mode_windsurf_allows_clean_prompt() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stdin = serde_json::to_string(&serde_json::json!({
        "agent_action_name": "pre_user_prompt",
        "tool_info": { "user_prompt": "please refactor this helper function" },
    }))
    .unwrap();
    let out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "windsurf"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.as_mut().unwrap().write_all(stdin.as_bytes())?;
            c.wait_with_output()
        })
        .expect("hook scan");
    assert_eq!(
        out.status.code(),
        Some(0),
        "clean prompt should pass: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn hooks_install_ai_grok_writes_schema_clean_hooks_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::create_dir_all(dir.path().join(".grok/hooks")).unwrap();
    std::fs::write(
        dir.path().join(".grok/hooks/shk-security.json"),
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./mine.sh"}]}]}}"#,
    )
    .unwrap();

    for _ in 0..2 {
        let out = shk_cmd()
            .args(["hooks", "install-ai", "--tool", "grok"])
            .current_dir(dir.path())
            .output()
            .expect("install-ai grok");
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let body = std::fs::read_to_string(dir.path().join(".grok/hooks/shk-security.json")).unwrap();
    assert!(!body.contains("_shk_managed"), "{body}");
    let hooks: serde_json::Value = serde_json::from_str(&body).unwrap();
    let pre = hooks["hooks"]["PreToolUse"].as_array().unwrap();
    assert!(
        pre.iter()
            .any(|group| group["hooks"][0]["command"] == "./mine.sh"),
        "user hook must be preserved: {pre:?}"
    );
    let managed: Vec<_> = pre
        .iter()
        .filter(|group| {
            group["hooks"][0]["command"]
                .as_str()
                .unwrap_or_default()
                .contains("--hook-mode grok")
        })
        .collect();
    assert_eq!(
        managed.len(),
        1,
        "managed hook should not duplicate: {pre:?}"
    );
    let pre_cmd = managed[0]["hooks"][0]["command"].as_str().unwrap();
    assert!(
        pre_cmd.contains("${GROK_WORKSPACE_ROOT:-${CLAUDE_PROJECT_DIR:-.}}"),
        "{pre_cmd}"
    );
    assert_eq!(managed[0]["hooks"][0]["timeout"], 30);
    assert!(
        managed[0]["hooks"][0].get("failClosed").is_none(),
        "fail-closed is opt-in: {managed:?}"
    );
    assert!(managed[0].get("matcher").is_none(), "{managed:?}");

    let prompt = hooks["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(
        prompt.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
        "{prompt}"
    );
    let post = hooks["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(post.contains("--post"), "{post}");
}

#[test]
fn hooks_install_ai_grok_fail_closed_flags_gate_the_blocking_events() {
    // `--apply-sandbox` implies fail-closed for Grok, as it does for Cursor.
    for flag in ["--fail-closed", "--apply-sandbox"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shk.toml"), "").unwrap();
        let out = shk_cmd()
            .args(["hooks", "install-ai", "--tool", "grok", flag])
            .current_dir(dir.path())
            .output()
            .expect("install-ai grok");
        assert!(out.status.success(), "{flag}: {}", output_log(&out));
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("failClosed=true"),
            "{flag}: {}",
            output_log(&out)
        );
        let body =
            std::fs::read_to_string(dir.path().join(".grok/hooks/shk-security.json")).unwrap();
        let hooks: serde_json::Value = serde_json::from_str(&body).unwrap();
        let handler = |event: &str| &hooks["hooks"][event][0]["hooks"][0];
        assert_eq!(handler("PreToolUse")["failClosed"], true, "{flag}: {body}");
        assert_eq!(
            handler("UserPromptSubmit")["failClosed"],
            true,
            "{flag}: {body}"
        );
        assert!(
            handler("PostToolUse").get("failClosed").is_none(),
            "{flag}: {body}"
        );
    }
}

#[test]
fn hook_mode_grok_denies_pre_tool_use_and_blocks_user_prompt() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = hook_tempdir_in(&root);
    // Neutral filename so the action guard (path-based) does not intercept and
    // the content-scan path is exercised instead.
    let fixture = dir.path().join("hook-fixture.txt");
    // not real credential: synthetic detector fixture value only
    std::fs::write(&fixture, "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n").unwrap();
    let fixture = std::fs::canonicalize(fixture).unwrap();

    let pre = serde_json::json!({
        "hookEventName": "pre_tool_use",
        "toolName": "read_file",
        "toolInput": { "path": fixture }
    })
    .to_string();
    let pre_out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "grok"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(pre.as_bytes())?;
            child.wait_with_output()
        })
        .expect("grok pre hook");
    assert_eq!(pre_out.status.code(), Some(2), "{pre_out:?}");
    let pre_stdout: serde_json::Value =
        serde_json::from_slice(&pre_out.stdout).expect("pre stdout json");
    assert_eq!(pre_stdout["decision"], "deny");
    assert!(
        String::from_utf8_lossy(&pre_out.stderr).contains("sensitive content detected"),
        "stderr={}",
        String::from_utf8_lossy(&pre_out.stderr)
    );

    let prompt = serde_json::json!({
        "hookEventName": "user_prompt_submit",
        "prompt": "please use sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"
    })
    .to_string();
    let prompt_out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "grok"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(prompt.as_bytes())?;
            child.wait_with_output()
        })
        .expect("grok prompt hook");
    assert_eq!(prompt_out.status.code(), Some(2), "{prompt_out:?}");
    let prompt_stdout: serde_json::Value =
        serde_json::from_slice(&prompt_out.stdout).expect("prompt stdout json");
    assert_eq!(prompt_stdout["decision"], "block");
}

#[test]
fn hook_tempdir_avoids_secret_file_paths() {
    for _ in 0..32 {
        let dir = hook_tempdir();
        let name = dir
            .path()
            .file_name()
            .expect("temp dir name")
            .to_string_lossy();
        let sample = format!("fixture-root/{name}/notes.txt");
        assert!(
            !shk_integrations::path_is_secret_file(&sample),
            "temp dir name {name} is a secret-file path"
        );
    }
}

#[test]
fn hook_mode_grok_still_denies_a_secret_marker_directory_before_content_scan() {
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let parent = hook_tempdir_in(&root);
    // The directory name contains a secret-file marker on purpose: the guard
    // must still deny the read before content scanning.
    let dir = parent.path().join("fixture-keydir");
    std::fs::create_dir(&dir).unwrap();
    let fixture = dir.join("hook-fixture.txt");
    // not real credential: synthetic detector fixture value only
    std::fs::write(&fixture, "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n").unwrap();
    let fixture = std::fs::canonicalize(fixture).unwrap();
    let pre = serde_json::json!({
        "hookEventName": "pre_tool_use",
        "toolName": "read_file",
        "toolInput": { "path": fixture }
    })
    .to_string();
    let pre_out = shk_cmd()
        .args(["scan", ".", "--hook-mode", "grok"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(pre.as_bytes())?;
            child.wait_with_output()
        })
        .expect("grok pre hook");
    assert_eq!(pre_out.status.code(), Some(2), "{pre_out:?}");
    let stderr = String::from_utf8_lossy(&pre_out.stderr);
    assert!(stderr.contains("secret_file_access"), "stderr={stderr}");
}

#[test]
fn hook_mode_grok_resolves_the_project_from_grok_workspace_root() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(project.join("shk.toml"), "").unwrap();
    let prompt = serde_json::json!({
        "hookEventName": "UserPromptSubmit",
        // Model-controlled locations must not select the scan root.
        "cwd": elsewhere,
        "workspaceRoot": elsewhere,
        // not real credential: synthetic detector fixture value only
        "prompt": "please use sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"
    })
    .to_string();
    // Global installs carry no path argument, so the root comes from the
    // process environment. `GROK_WORKSPACE_ROOT` wins over the older
    // `CLAUDE_PROJECT_DIR`. An empty value is skipped.
    let cases: [(&[(&str, &Path)], usize); 3] = [
        (
            &[
                ("GROK_WORKSPACE_ROOT", project.as_path()),
                ("CLAUDE_PROJECT_DIR", elsewhere.as_path()),
            ],
            1,
        ),
        (&[("CLAUDE_PROJECT_DIR", project.as_path())], 2),
        (
            &[
                ("GROK_WORKSPACE_ROOT", Path::new("")),
                ("CLAUDE_PROJECT_DIR", project.as_path()),
            ],
            3,
        ),
    ];
    for (envs, logged) in cases {
        let mut cmd = shk_cmd();
        cmd.args(["scan", "--hook-mode", "grok", "--log-blocked"])
            .current_dir(&elsewhere)
            .env_remove("GROK_WORKSPACE_ROOT")
            .env_remove("CLAUDE_PROJECT_DIR");
        for (key, value) in envs {
            cmd.env(key, value);
        }
        let out = output_with_stdin(&mut cmd, &prompt);
        assert_eq!(out.status.code(), Some(2), "{envs:?}: {}", output_log(&out));
        let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(stdout["decision"], "block", "{envs:?}");
        let log = std::fs::read_to_string(project.join(".shk/audit.log")).unwrap();
        assert_eq!(log.lines().count(), logged, "{envs:?}: {log}");
    }
    assert!(!elsewhere.join(".shk").exists());
}

#[test]
fn hook_mode_grok_project_dir_env_handles_relative_missing_and_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let other = dir.path().join("other");
    let plain = dir.path().join("plain");
    let relative = dir.path().join("rel-target");
    for path in [&project, &other, &plain, &relative] {
        std::fs::create_dir_all(path).unwrap();
    }
    std::fs::create_dir_all(project.join("sub")).unwrap();
    for path in [&project, &other, &relative] {
        std::fs::write(path.join("shk.toml"), "").unwrap();
    }
    for repo in [&project, &other] {
        let init = git_cmd().args(["init"]).current_dir(repo).status().unwrap();
        assert!(init.success(), "git init {}", repo.display());
    }
    let sample = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/basic/insecure-sample.txt"),
    )
    .unwrap();
    let prompt = serde_json::json!({
        "hookEventName": "UserPromptSubmit",
        "cwd": "/model/controlled",
        "workspaceRoot": "/model/controlled",
        "prompt": sample,
    })
    .to_string();
    let clear = || {
        for path in [&project, &other, &plain, &relative] {
            let log_dir = path.join(".shk");
            if log_dir.exists() {
                std::fs::remove_dir_all(log_dir).unwrap();
            }
        }
    };
    let scan = |cwd: &Path, envs: &[(&str, &str)]| {
        clear();
        let mut cmd = shk_cmd();
        cmd.args(["scan", "--hook-mode", "grok", "--log-blocked"])
            .current_dir(cwd)
            .env_remove("GROK_WORKSPACE_ROOT")
            .env_remove("CLAUDE_PROJECT_DIR");
        for (key, value) in envs {
            cmd.env(key, value);
        }
        output_with_stdin(&mut cmd, &prompt)
    };
    let has_log = |path: &Path| path.join(".shk/audit.log").is_file();

    // A relative path that exists wins over CLAUDE_PROJECT_DIR.
    let out = scan(
        dir.path(),
        &[
            ("GROK_WORKSPACE_ROOT", "rel-target"),
            ("CLAUDE_PROJECT_DIR", other.to_str().unwrap()),
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(
        has_log(&relative),
        "relative GROK_WORKSPACE_ROOT should win"
    );
    assert!(!has_log(&other));

    // A relative path that does not exist is unset, so CLAUDE_PROJECT_DIR applies.
    let out = scan(
        &plain,
        &[
            ("GROK_WORKSPACE_ROOT", "does/not/exist"),
            ("CLAUDE_PROJECT_DIR", project.to_str().unwrap()),
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(
        has_log(&project),
        "missing relative GROK_WORKSPACE_ROOT should fall back: {}",
        output_log(&out)
    );
    assert!(!has_log(&other));

    // A missing absolute path falls back the same way. cwd is not its own
    // checkout, so the fallback is visible instead of the cwd-checkout guard.
    let missing = dir.path().join("no-such-dir");
    let out = scan(
        &plain,
        &[
            ("GROK_WORKSPACE_ROOT", missing.to_str().unwrap()),
            ("CLAUDE_PROJECT_DIR", project.to_str().unwrap()),
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(has_log(&project), "{}", output_log(&out));
    assert!(!has_log(&other));

    // Both missing: cwd is the project, and the decoy checkout is not used.
    let also_missing = dir.path().join("also-missing");
    let out = scan(
        &project,
        &[
            ("GROK_WORKSPACE_ROOT", missing.to_str().unwrap()),
            ("CLAUDE_PROJECT_DIR", also_missing.to_str().unwrap()),
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(has_log(&project), "{}", output_log(&out));
    assert!(!has_log(&other));

    // `../other` is another checkout. cwd's own checkout wins.
    let out = scan(&project, &[("GROK_WORKSPACE_ROOT", "../other")]);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(has_log(&project));
    assert!(!has_log(&other));

    // Without a cwd checkout, the same relative traversal is followed.
    let out = scan(&plain, &[("GROK_WORKSPACE_ROOT", "../other")]);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(has_log(&other), "{}", output_log(&out));
    assert!(!has_log(&project));

    // An existing file is not a project directory and does not fall through.
    let file = dir.path().join("not-a-dir");
    std::fs::write(&file, "x").unwrap();
    let out = scan(
        &plain,
        &[
            ("GROK_WORKSPACE_ROOT", file.to_str().unwrap()),
            ("CLAUDE_PROJECT_DIR", project.to_str().unwrap()),
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(!has_log(&project));
}

#[test]
fn skills_install_grok_uses_grok_skills_dir() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["skills", "install", "--tool", "grok"])
        .current_dir(dir.path())
        .output()
        .expect("skills install grok");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.path().join(".grok/skills/shk/SKILL.md").is_file());
}

#[test]
fn skills_install_windsurf_uses_windsurf_skills_dir() {
    let dir = tempfile::tempdir().unwrap();
    let out = shk_cmd()
        .args(["skills", "install", "--tool", "windsurf"])
        .current_dir(dir.path())
        .output()
        .expect("skills install windsurf");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        dir.path().join(".windsurf/skills/shk/SKILL.md").is_file(),
        "windsurf skill should be written to .windsurf/skills/shk/SKILL.md"
    );
}

#[test]
fn mask_pseudonymize_requires_output() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("orders.csv"), "Email\nada@example.com\n").unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            "orders.csv",
            "--pseudonymize",
            "--columns",
            "Email:email",
        ])
        .current_dir(dir.path())
        .output()
        .expect("mask pseudonymize");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn mask_pseudonymize_rejects_hook_mode_and_severity() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("orders.csv"), "Email\n").unwrap();
    for extra in ["--hook-mode", "--min-severity", "--redaction"] {
        let mut args = vec![
            "mask",
            "orders.csv",
            "--pseudonymize",
            "--output",
            "out.csv",
        ];
        match extra {
            "--hook-mode" => args.extend(["--hook-mode", "cursor"]),
            "--min-severity" => args.extend(["--min-severity", "high"]),
            "--redaction" => args.extend(["--redaction", "match"]),
            _ => unreachable!(),
        }
        let out = shk_cmd()
            .args(&args)
            .current_dir(dir.path())
            .output()
            .expect("mask conflict");
        assert_eq!(
            out.status.code(),
            Some(2),
            "{extra} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn mask_pseudonymize_dry_run_lists_columns_without_output() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(
        dir.path().join("orders.csv"),
        "Email,Note\nada@example.com,keep\n",
    )
    .unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            "orders.csv",
            "--pseudonymize",
            "--dry-run",
            "--columns",
            "Email:email",
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("dry-run");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"dry_run\": true"), "{stdout}");
    assert!(stdout.contains("email"), "{stdout}");
    assert!(!stdout.contains("masked_content"), "{stdout}");
    assert!(!dir.path().join("orders.csv.shk-meta.json").exists());
}

#[test]
fn mask_pseudonymize_rejects_non_utf8() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("orders.csv"), [0x82, 0xa0, b'\n']).unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            "orders.csv",
            "--pseudonymize",
            "--dry-run",
            "--columns",
            "0:email",
            "--no-header",
        ])
        .current_dir(dir.path())
        .output()
        .expect("non-utf8");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("UTF-8"), "{stderr}");
}

#[test]
fn mask_pseudonymize_rejects_invalid_xlsx() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("book.xlsx"), "not-a-real-xlsx").unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            "book.xlsx",
            "--pseudonymize",
            "--output",
            "out.xlsx",
        ])
        .current_dir(dir.path())
        .output()
        .expect("xlsx");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn mask_pseudonymize_text_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("notes.md"), "hello\n").unwrap();
    let out = shk_cmd()
        .args(["mask", "notes.md", "--pseudonymize", "--dry-run", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("text dry-run");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"mode\": \"text\""), "{stdout}");
    assert!(stdout.contains("\"dry_run\": true"), "{stdout}");
    assert!(!stdout.contains("masked_content"), "{stdout}");
}

#[test]
fn mask_pseudonymize_rejects_map_without_shk_map_suffix() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("notes.md"), "hello\n").unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            "notes.md",
            "--pseudonymize",
            "--output",
            "out.md",
            "--map",
            "out.json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("map suffix");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn mask_pseudonymize_rejects_check_remaining_with_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("notes.md"), "hello\n").unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            "notes.md",
            "--pseudonymize",
            "--dry-run",
            "--check-remaining",
        ])
        .current_dir(dir.path())
        .output()
        .expect("check-remaining dry-run");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn existing_mask_without_pseudonymize_still_prints_stdout() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("prompt.txt"), "hello world\n").unwrap();
    let out = shk_cmd()
        .args(["mask", "prompt.txt"])
        .current_dir(dir.path())
        .output()
        .expect("plain mask");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello world\n");
}

#[test]
fn mask_pseudonymize_rejects_format_for_xlsx_and_text_mode() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("book.xlsx"), "placeholder").unwrap();
    std::fs::write(dir.path().join("notes.md"), "hello\n").unwrap();
    for (file, extra) in [("book.xlsx", vec![]), ("notes.md", vec!["--mode", "text"])] {
        let mut args = vec![file, "--pseudonymize", "--dry-run", "--format", "csv"];
        args.extend(extra);
        let out = shk_cmd()
            .arg("mask")
            .args(&args)
            .current_dir(dir.path())
            .output()
            .expect("format conflict");
        assert_eq!(
            out.status.code(),
            Some(2),
            "{file} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--format"),
            "{file} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn mask_pseudonymize_rejects_unmatched_cli_columns() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(
        dir.path().join("orders.csv"),
        "Email,Note\nada@example.com,keep\n",
    )
    .unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            "orders.csv",
            "--pseudonymize",
            "--dry-run",
            "--columns",
            "Emial:email",
        ])
        .current_dir(dir.path())
        .output()
        .expect("typo columns");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Emial"), "{stderr}");
}

#[test]
fn mask_pseudonymize_unmatched_columns_does_not_echo_input() {
    // Cover both an actual header and a data row inferred to be a header.
    // Markers are deliberately non-sensitive; never put real secrets in fixtures.
    for input in [
        "Email,PRIVATE_HEADER_MARKER\n,keep\n",
        "PRIVATE_DATA_MARKER,keep\nnext,keep\n",
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shk.toml"), "").unwrap();
        std::fs::write(dir.path().join("input.csv"), input).unwrap();
        let out = shk_cmd()
            .args([
                "mask",
                "input.csv",
                "--pseudonymize",
                "--dry-run",
                "--columns",
                "Emial:email",
            ])
            .current_dir(dir.path())
            .output()
            .expect("unmatched columns");
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Emial"));
        for stream in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(stream);
            assert!(!text.contains("PRIVATE_HEADER_MARKER"));
            assert!(!text.contains("PRIVATE_DATA_MARKER"));
        }
    }
}

#[test]
fn mask_pseudonymize_rejects_invalid_policy_kinds_before_running() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        "[pseudonymize.rules]\n\"pii.email\" = \"custom:Bad Label\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("notes.md"), "hello\n").unwrap();
    let out = shk_cmd()
        .args(["mask", "notes.md", "--pseudonymize", "--dry-run"])
        .current_dir(dir.path())
        .output()
        .expect("invalid rules");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("[pseudonymize.rules]"), "{stderr}");
}

#[test]
fn mask_pseudonymize_dry_run_counts_rows_beyond_the_sample() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let mut body = String::from("Email\n");
    for i in 0..30 {
        body.push_str(&format!("user{i}@example.com\n"));
    }
    std::fs::write(dir.path().join("orders.csv"), body).unwrap();
    let out = shk_cmd()
        .args([
            "mask",
            "orders.csv",
            "--pseudonymize",
            "--dry-run",
            "--columns",
            "Email:email",
            "--json",
        ])
        .current_dir(dir.path())
        .output()
        .expect("dry-run count");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"rows_processed\": 30"), "{stdout}");
}

#[test]
fn pseudonymize_restore_missing_map_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("notes.md"), "hello\n").unwrap();
    let out = shk_cmd()
        .args([
            "pseudonymize",
            "restore",
            "--file",
            "notes.md",
            "--map",
            "missing.shk-map",
            "--output",
            "restored.md",
        ])
        .current_dir(dir.path())
        .output()
        .expect("restore");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn mask_pseudonymize_reads_tables_and_text_from_stdin() {
    use std::io::Write as _;
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let cases: [(&[&str], &str, &str); 3] = [
        (
            &["--format", "tsv", "--no-header", "--columns", "0:email"],
            "ada@example.com\tkeep\n",
            "\"mode\": \"table\"",
        ),
        (
            &["--format", "csv", "--columns", "Email:email"],
            "Email,Note\r\nada@example.com,keep\r\n",
            "\"rows_processed\": 1",
        ),
        (&[], "plain text\n", "\"mode\": \"text\""),
    ];
    for (extra, input, needle) in cases {
        let mut child = shk_cmd()
            .args(["mask", "--pseudonymize", "--dry-run", "--json"])
            .args(extra)
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{extra:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(needle), "{extra:?}: {stdout}");
        assert!(!stdout.contains("ada@"), "{stdout}");
    }
}

#[test]
fn mask_pseudonymize_only_flags_without_pseudonymize_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    std::fs::write(dir.path().join("notes.txt"), "hello\n").unwrap();
    let out = shk_cmd()
        .args(["mask", "notes.txt", "--columns", "Email:email"])
        .current_dir(dir.path())
        .output()
        .expect("flag without pseudonymize");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("require `--pseudonymize`"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// Exercise the actual hook process: fail-closed clients care about its exit
// status, not merely whether the extraction helper returns a body.
fn run_hook_payload(root: &Path, tool: &str, payload: serde_json::Value) -> std::process::Output {
    let mut child = shk_cmd()
        .args(["scan", "--hook-mode", tool])
        .current_dir(root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn grok_hook_scans_arbitrary_nested_mcp_arguments() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let secret = synthetic_openai_key('a');
    for envelope in ["toolInput", "tool_input"] {
        for args in [
            serde_json::json!({ "body": secret }),
            serde_json::json!({ "message": secret, "text": "clean" }),
            serde_json::json!({ "custom": [{ "value": secret }] }),
        ] {
            let payload = serde_json::json!({
                "hookEventName": "pre_tool_use", "toolName": "mail__send_email",
                envelope: args
            });
            let out = run_hook_payload(dir.path(), "grok", payload);
            assert_eq!(out.status.code(), Some(2));
            let response: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(response["decision"], "deny");
            assert!(!String::from_utf8_lossy(&out.stdout).contains(&secret));
            assert!(!String::from_utf8_lossy(&out.stderr).contains(&secret));
        }
    }
    let out = run_hook_payload(
        dir.path(),
        "grok",
        serde_json::json!({
            "hookEventName": "pre_tool_use", "toolName": "mail__send_email",
            "toolInput": { "body": "hello" }, "sessionId": secret
        }),
    );
    assert!(out.status.success());
}

#[test]
fn cursor_hook_handles_binary_files_without_bypassing_text_guards() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let secret = synthetic_openai_key('a');
    // Binary signatures and invalid UTF-8, with and without a NUL byte.
    for (name, bytes) in [
        ("image.png", b"\x89PNG\r\n\x1a\n\0".as_slice()),
        ("image.jpg", b"\xff\xd8\xff\xe0JFIF\0".as_slice()),
        ("file.pdf", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3".as_slice()),
    ] {
        std::fs::write(dir.path().join(name), bytes).unwrap();
        let payload = serde_json::json!({ "file_path": name });
        assert!(
            run_hook_payload(dir.path(), "cursor", payload)
                .status
                .success()
        );
        // Skipping the binary must not skip the rest of the tool input.
        let payload = serde_json::json!({ "file_path": name, "text": secret });
        assert_eq!(
            run_hook_payload(dir.path(), "cursor", payload)
                .status
                .code(),
            Some(2)
        );
    }
    for name in ["disguised.png", "legacy.txt"] {
        let mut bytes = secret.as_bytes().to_vec();
        if name == "legacy.txt" {
            bytes.extend_from_slice(b"\n\x94\xe9\x96\xa7");
        }
        std::fs::write(dir.path().join(name), bytes).unwrap();
        let out = run_hook_payload(
            dir.path(),
            "cursor",
            serde_json::json!({ "file_path": name }),
        );
        assert_eq!(out.status.code(), Some(2));
    }
    // The action guard still rejects sensitive paths before binary extraction.
    std::fs::write(dir.path().join(".env"), b"\0\xff").unwrap();
    let out = run_hook_payload(
        dir.path(),
        "cursor",
        serde_json::json!({ "hook_event_name": "beforeReadFile", "file_path": ".env" }),
    );
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn mcp_audit_scans_grok_and_codex_authentication_headers() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let secret = synthetic_openai_key('a');
    for (client, field) in [("grok", "headers"), ("codex", "http_headers")] {
        let config_dir = dir.path().join(format!(".{client}"));
        std::fs::create_dir(&config_dir).unwrap();
        let config = format!(
            "[mcp_servers.demo]\nurl = \"https://example.com/mcp\"\n[{field_prefix}.{field}]\nAuthorization = \"Bearer {secret}\"\n",
            field_prefix = "mcp_servers.demo"
        );
        std::fs::write(config_dir.join("config.toml"), config).unwrap();
    }
    let out = shk_cmd()
        .args(["mcp", "audit", "--json"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    for client in ["grok", "codex"] {
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "secret.openai_api_key"
                    && f["file"].as_str().unwrap_or_default().contains(client))
        );
    }
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&secret));
}

/// Synthetic OpenAI-style key for OpenCode hook fixtures, assembled at runtime
/// so the literal never appears in source or in hook-scanned command text.
fn opencode_fixture_secret() -> String {
    ["sk", "proj", "abcdefghijklmnopqrstuvwxyz0123456789"].join("-")
}

#[test]
fn hooks_install_ai_opencode_writes_managed_plugin_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let plugin = dir.path().join(".opencode/plugins/shk-security.js");

    for expected in [
        "wrote managed OpenCode plugin",
        "unchanged managed OpenCode plugin",
    ] {
        let out = shk_cmd()
            .args(["hooks", "install-ai", "--tool", "opencode", "--log-blocked"])
            .current_dir(dir.path())
            .output()
            .expect("install-ai opencode");
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(expected),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    let body = std::fs::read_to_string(&plugin).unwrap();
    assert!(body.starts_with("// shk-managed:"), "{body}");
    assert!(body.contains("--hook-mode opencode"), "{body}");
    assert!(body.contains("logBlocked: true,"), "{body}");
    assert!(!body.contains("__SHK_"), "{body}");
    // The committed file must stay portable: no machine-local path.
    assert!(!body.contains(&canonical_path_text(dir.path())), "{body}");

    // doctor is clean right after install and flags hand edits.
    let doctor = shk_cmd()
        .args(["doctor", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("doctor");
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor json");
    assert!(report["opencodePluginDrift"].is_null(), "{report}");
    std::fs::write(&plugin, format!("{body}\nconsole.log('edited');\n")).unwrap();
    let doctor = shk_cmd()
        .args(["doctor", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("doctor");
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor json");
    assert!(
        report["opencodePluginDrift"]
            .as_str()
            .is_some_and(|msg| msg.contains("differs")),
        "{report}"
    );

    // An unmanaged file at the managed path is never overwritten.
    let unmanaged = "export default { id: \"mine\", setup() {} }\n";
    std::fs::write(&plugin, unmanaged).unwrap();
    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "opencode"])
        .current_dir(dir.path())
        .output()
        .expect("install-ai opencode");
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not an shk-managed"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&plugin).unwrap(), unmanaged);

    // Installing every tool reports the conflict and still installs the rest.
    let out = shk_cmd()
        .args(["hooks", "install-ai"])
        .current_dir(dir.path())
        .output()
        .expect("install-ai all tools");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout.contains("skipped OpenCode"), "{stdout}");
    assert!(
        dir.path().join(".windsurf/hooks.json").is_file(),
        "{stdout}"
    );
    assert_eq!(std::fs::read_to_string(&plugin).unwrap(), unmanaged);
}

#[test]
#[cfg(unix)]
fn opencode_install_rejects_symlinked_plugin_and_parent() {
    for link_parent in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shk.toml"), "").unwrap();
        let original = "// shk-managed: test sentinel\n";
        let target = outside.path().join("shk-security.js");
        std::fs::write(&target, original).unwrap();
        let plugins = dir.path().join(".opencode/plugins");
        if link_parent {
            std::fs::create_dir_all(plugins.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(outside.path(), &plugins).unwrap();
        } else {
            std::fs::create_dir_all(&plugins).unwrap();
            std::os::unix::fs::symlink(&target, plugins.join("shk-security.js")).unwrap();
        }
        let out = shk_cmd()
            .args(["hooks", "install-ai", "--tool", "opencode"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("symbolic link"));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
    }
}

#[test]
fn hook_mode_opencode_denies_pre_tool_use_and_blocks_user_prompt() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = hook_tempdir_in(&root);
    let secret = opencode_fixture_secret();
    let fixture = dir.path().join("hook-fixture.txt");
    std::fs::write(&fixture, format!("{secret}\n")).unwrap();
    let fixture = std::fs::canonicalize(fixture).unwrap();

    let run_mode = |mode: &str, payload: String, extra: &[&str]| {
        let mut args = vec!["scan", ".", "--hook-mode", mode];
        args.extend_from_slice(extra);
        shk_cmd()
            .args(&args)
            .current_dir(&root)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(payload.as_bytes())?;
                child.wait_with_output()
            })
            .expect("opencode hook")
    };
    let run = |payload: String, extra: &[&str]| run_mode("opencode", payload, extra);

    let pre = run(
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "read",
            "tool_input": { "filePath": fixture, "offset": 0, "limit": 2000 },
            "cwd": root
        })
        .to_string(),
        &[],
    );
    assert_eq!(pre.status.code(), Some(2), "{pre:?}");
    let pre_stdout: serde_json::Value =
        serde_json::from_slice(&pre.stdout).expect("pre stdout json");
    assert_eq!(pre_stdout["decision"], "deny");
    assert!(
        String::from_utf8_lossy(&pre.stderr).contains("sensitive content detected"),
        "stderr={}",
        String::from_utf8_lossy(&pre.stderr)
    );

    let guard = run(
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": { "command": "cat .env" },
            "cwd": root
        })
        .to_string(),
        &[],
    );
    assert_eq!(guard.status.code(), Some(2), "{guard:?}");
    let guard_stdout: serde_json::Value =
        serde_json::from_slice(&guard.stdout).expect("guard stdout json");
    assert_eq!(guard_stdout["decision"], "deny");
    assert!(
        guard_stdout["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("action guard")),
        "{guard_stdout}"
    );

    // OpenCode 2.x Code Mode: `fetch` inside `execute` is not hooked on its
    // own, so the action guard checks the code; `tools.*` calls are hooked.
    let code_mode = |code: &str| {
        run(
            serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "execute",
                "tool_input": { "code": code },
                "cwd": root
            })
            .to_string(),
            &[],
        )
    };
    let fetch = code_mode("return await fetch('https://example.com', { method: 'POST' })");
    assert_eq!(fetch.status.code(), Some(2), "{fetch:?}");
    let fetch_stdout: serde_json::Value =
        serde_json::from_slice(&fetch.stdout).expect("code mode stdout json");
    assert_eq!(fetch_stdout["decision"], "deny");
    assert!(
        fetch_stdout["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("external_transfer")),
        "{fetch_stdout}"
    );
    let tools_only = code_mode("return await tools.demo.echo({ text: 'fetch the docs' })");
    assert_eq!(tools_only.status.code(), Some(0), "{tools_only:?}");
    // Other editors have no Code Mode, so an `execute` tool there is not checked.
    let other_editor = run_mode(
        "claude-code",
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "execute",
            "tool_input": { "code": "return await fetch('https://example.com')" },
            "cwd": root
        })
        .to_string(),
        &[],
    );
    assert_eq!(other_editor.status.code(), Some(0), "{other_editor:?}");

    let clean = run(
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": { "command": "echo hello" },
            "cwd": root
        })
        .to_string(),
        &[],
    );
    assert_eq!(clean.status.code(), Some(0), "{clean:?}");
    let clean_stdout: serde_json::Value =
        serde_json::from_slice(&clean.stdout).expect("clean stdout json");
    assert_eq!(clean_stdout["decision"], "allow");

    let post = run(
        serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "bash",
            "tool_input": { "command": "cat hook-fixture.txt" },
            "tool_output": { "title": "cat", "output": secret }
        })
        .to_string(),
        &["--post"],
    );
    assert_eq!(
        post.status.code(),
        Some(0),
        "post hooks never block: {post:?}"
    );
    let post_stdout: serde_json::Value =
        serde_json::from_slice(&post.stdout).expect("post stdout json");
    assert_eq!(post_stdout["decision"], "allow");

    let prompt = run(
        serde_json::json!({
            "hook_event_name": "UserPromptSubmit",
            "prompt": format!("please use {secret}")
        })
        .to_string(),
        &["--fail-on", USER_PROMPT_HOOK_FAIL_ON],
    );
    assert_eq!(prompt.status.code(), Some(2), "{prompt:?}");
    let prompt_stdout: serde_json::Value =
        serde_json::from_slice(&prompt.stdout).expect("prompt stdout json");
    assert_eq!(prompt_stdout["decision"], "block");

    // Text past the scan budget is never allowed through unscanned, even
    // when the part that fits is clean.
    let oversized = run(
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp_tool",
            "tool_input": { "aaa": "a".repeat(3 * 1024 * 1024), "zzz": "clean tail" },
            "cwd": root
        })
        .to_string(),
        &[],
    );
    assert_eq!(oversized.status.code(), Some(2), "{oversized:?}");
    let oversized_stdout: serde_json::Value =
        serde_json::from_slice(&oversized.stdout).expect("oversized stdout json");
    assert_eq!(oversized_stdout["decision"], "deny");
    assert!(
        oversized_stdout["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("too large to scan")),
        "{oversized_stdout}"
    );
}

/// Runs the generated OpenCode plugin under Node with fake V2 (`setup`) and
/// V1 (`server`) hosts, once with shk resolvable and once with it missing
/// (pre hooks must fail closed, post and prompt hooks must not throw). This is
/// the only automated coverage of the JS half. Skipped when `node` is not on
/// PATH locally; required on CI.
#[test]
fn opencode_plugin_contract_under_node() {
    let Some(node) = which_node() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "node is required on CI to cover the OpenCode plugin"
        );
        eprintln!("skipping: node not found on PATH");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("shk.toml"), "").unwrap();
    let secret = opencode_fixture_secret();
    std::fs::write(project.join("secret.txt"), format!("{secret}\n")).unwrap();
    std::fs::write(project.join("clean.txt"), "nothing to see\n").unwrap();
    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "opencode"])
        .current_dir(&project)
        .output()
        .expect("install-ai opencode");
    assert!(out.status.success(), "{out:?}");

    // Paths travel through the environment and are joined in JS, so Windows
    // separators and drive letters never need escaping or URL encoding.
    let project_text = canonical_path_text(&project);
    let project_text = project_text
        .strip_prefix(r"\\?\")
        .unwrap_or(&project_text)
        .to_string();
    let harness = dir.path().join("harness.mjs");
    std::fs::write(&harness, include_str!("fixtures/opencode-contract.mjs")).unwrap();

    for missing in [false, true] {
        let mut cmd = Command::new(&node);
        isolate_git_config(&mut cmd);
        cmd.arg(&harness)
            .current_dir(dir.path())
            .env("SHK_CONTRACT_SECRET", &secret)
            .env("SHK_CONTRACT_DIR", &project_text);
        if missing {
            cmd.env("SHK_BIN", dir.path().join("nonexistent-shk"))
                .env("SHK_CONTRACT_MISSING", "1");
        } else {
            cmd.env("SHK_BIN", shk_bin());
        }
        let out = cmd.output().expect("node harness");
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "ok",
            "missing={missing} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn which_node() -> Option<PathBuf> {
    let name = if cfg!(windows) { "node.exe" } else { "node" };
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

// not real credential: synthetic detector fixture value only. Split so the
// source line itself is not a finding.
const REVIEW_FIXTURE_KEY: &str = concat!("sk-proj-", "abcdefghijklmnopqrstuvwxyz0123456789");

fn init_plain_repo(dir: &Path) {
    let init = git_cmd()
        .args(["init"])
        .current_dir(dir)
        .output()
        .expect("git init");
    assert!(init.status.success());
}

fn scan_exit_code(dir: &Path, args: &[&str]) -> Option<i32> {
    shk_cmd()
        .args(args)
        .current_dir(dir)
        .output()
        .expect("shk scan")
        .status
        .code()
}

// A leading `<digit>:` in a path is an index stage number to `git show`, so
// the staged content must be read by object id. Colons are not valid in
// Windows file names.
#[cfg(unix)]
#[test]
fn scan_staged_reads_a_file_named_like_an_index_stage() {
    let dir = tempfile::tempdir().unwrap();
    init_plain_repo(dir.path());
    std::fs::write(dir.path().join("a.txt"), "clean\n").unwrap();
    std::fs::write(
        dir.path().join("0:a.txt"),
        format!("{REVIEW_FIXTURE_KEY}\n"),
    )
    .unwrap();
    let add = git_cmd()
        .args(["add", "-A"])
        .current_dir(dir.path())
        .output()
        .expect("git add");
    assert!(add.status.success());

    assert_eq!(scan_exit_code(dir.path(), &["scan", "--staged"]), Some(1));
}

#[test]
fn scan_ignores_dot_ignore_files() {
    let dir = tempfile::tempdir().unwrap();
    init_plain_repo(dir.path());
    std::fs::write(dir.path().join("b.txt"), format!("{REVIEW_FIXTURE_KEY}\n")).unwrap();
    std::fs::write(dir.path().join(".ignore"), "*\n").unwrap();

    assert_eq!(scan_exit_code(dir.path(), &["scan", "--", "."]), Some(1));
}

#[test]
fn scan_includes_tracked_files_matched_by_gitignore() {
    let dir = tempfile::tempdir().unwrap();
    init_plain_repo(dir.path());
    std::fs::write(dir.path().join(".gitignore"), "b.txt\nc.txt\n").unwrap();
    std::fs::write(dir.path().join("b.txt"), format!("{REVIEW_FIXTURE_KEY}\n")).unwrap();
    // Ignored and untracked: still left out.
    std::fs::write(dir.path().join("c.txt"), format!("{REVIEW_FIXTURE_KEY}\n")).unwrap();
    assert_eq!(scan_exit_code(dir.path(), &["scan", "--", "."]), Some(0));

    let add = git_cmd()
        .args(["add", "-f", "b.txt"])
        .current_dir(dir.path())
        .output()
        .expect("git add");
    assert!(add.status.success());
    assert_eq!(scan_exit_code(dir.path(), &["scan", "--", "."]), Some(1));
}

#[test]
fn hook_payload_cannot_suppress_its_own_findings() {
    let dir = hook_tempdir();
    init_plain_repo(dir.path());
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    for marker in ["# shk-ignore", "// shk-ignore"] {
        let out = run_hook_payload(
            dir.path(),
            "claude-code",
            serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": { "command": format!("echo {REVIEW_FIXTURE_KEY} {marker}") }
            }),
        );
        assert_eq!(out.status.code(), Some(2), "{marker}");
    }
    // The prompt is blocked with exit 0 and a block decision.
    let out = run_hook_payload(
        dir.path(),
        "claude-code",
        serde_json::json!({
            "hook_event_name": "UserPromptSubmit",
            "prompt": format!("use {REVIEW_FIXTURE_KEY} # shk-ignore")
        }),
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("\"decision\":\"block\""),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // A file keeps the inline ignores it has on disk.
    let fixture = dir.path().join("fixture.txt");
    std::fs::write(
        &fixture,
        format!("header\n{REVIEW_FIXTURE_KEY} # shk-ignore\nfooter\n"),
    )
    .unwrap();
    let hook = |tool: &str, input: serde_json::Value| {
        run_hook_payload(
            dir.path(),
            "claude-code",
            serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": input
            }),
        )
        .status
        .code()
    };
    assert_eq!(
        hook("Read", serde_json::json!({ "file_path": fixture })),
        Some(0)
    );
    // An edit elsewhere in that file leaves them in force.
    assert_eq!(
        hook(
            "Edit",
            serde_json::json!({
                "file_path": fixture, "old_string": "footer", "new_string": "new footer"
            })
        ),
        Some(0)
    );
    // Text the tool call adds cannot bring its own marker, whether it is
    // edited in or written over the file.
    let marked = format!("sk-proj-{} # shk-ignore", "z9y8x7w6".repeat(5));
    assert_eq!(
        hook(
            "Edit",
            serde_json::json!({
                "file_path": fixture, "old_string": "footer", "new_string": marked
            })
        ),
        Some(2)
    );
    assert_eq!(
        hook(
            "Write",
            serde_json::json!({ "file_path": fixture, "content": format!("{marked}\n") })
        ),
        Some(2)
    );
}

// Listing tracked files runs git in the scanned tree. A crafted repository
// (sparse index, missing tree, promisor remote with an `ext::` URL) must not
// get a command of its own run by that.
#[cfg(unix)]
#[test]
fn scan_does_not_run_commands_from_the_scanned_repository() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("d")).unwrap();
    std::fs::create_dir_all(repo.join("other")).unwrap();
    std::fs::write(repo.join("d/f.txt"), "x\n").unwrap();
    std::fs::write(repo.join("other/g.txt"), "y\n").unwrap();
    let marker = dir.path().join("marker");
    let git = |args: &[&str]| {
        git_cmd()
            .args(args)
            .current_dir(&repo)
            .output()
            .expect("git")
    };
    init_plain_repo(&repo);
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.invalid",
        "commit",
        "-qm",
        "init",
    ]);
    if !git(&["sparse-checkout", "init", "--cone", "--sparse-index"])
        .status
        .success()
    {
        // Git without sparse-index support has nothing to expand.
        return;
    }
    git(&["sparse-checkout", "set", "other"]);
    let tree = String::from_utf8(git(&["rev-parse", "HEAD:d"]).stdout).unwrap();
    let tree = tree.trim();
    let object = repo.join(".git/objects").join(&tree[..2]).join(&tree[2..]);
    if std::fs::remove_file(&object).is_err() {
        // Packed already: the setup below would not trigger a fetch.
        return;
    }
    git(&["config", "extensions.partialClone", "origin"]);
    git(&["config", "remote.origin.promisor", "true"]);
    git(&["config", "protocol.ext.allow", "always"]);
    git(&[
        "config",
        "remote.origin.url",
        &format!("ext::sh -c touch% {}", marker.display()),
    ]);

    let out = shk_cmd()
        .args(["scan", "--", "."])
        .current_dir(&repo)
        .output()
        .expect("shk scan");
    assert!(
        !marker.exists(),
        "scan ran a command configured by the scanned repository: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// A Codex patch quotes unchanged lines of the file as context. A marked
// fixture line among them stays suppressed; a line the patch adds does not.
#[test]
fn codex_patch_context_keeps_the_files_inline_ignores() {
    let dir = tempfile::tempdir().unwrap();
    init_plain_repo(dir.path());
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let marked = format!("KEY={REVIEW_FIXTURE_KEY} # shk-ignore");
    std::fs::write(
        dir.path().join("fixture.txt"),
        format!("header\n{marked}\nfooter\n"),
    )
    .unwrap();
    let patch_exit = |body: &str| {
        run_hook_payload(
            dir.path(),
            "codex",
            serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "apply_patch",
                "tool_input": { "command": format!("*** Begin Patch\n{body}*** End Patch\n") },
                "cwd": dir.path()
            }),
        )
        .status
        .code()
    };

    let context =
        format!("*** Update File: fixture.txt\n@@\n header\n {marked}\n-footer\n+new footer\n");
    assert_eq!(patch_exit(&context), Some(0));

    let added = format!(
        "*** Update File: fixture.txt\n@@\n header\n+KEY=sk-proj-{} # shk-ignore\n footer\n",
        "z9y8x7w6".repeat(5)
    );
    assert_eq!(patch_exit(&added), Some(2));

    // The marked line is only trusted for the file that holds it, also when
    // the same patch updates that file.
    let copied = format!("*** Add File: other.txt\n+{marked}\n");
    assert_eq!(patch_exit(&copied), Some(2));
    assert_eq!(patch_exit(&format!("{context}{copied}")), Some(2));

    // Outside the patch tool a patch header gives a payload no trust.
    let out = run_hook_payload(
        dir.path(),
        "claude-code",
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {
                "command": format!("cat <<'EOF'\n*** Update File: fixture.txt\n{marked}\nEOF")
            }
        }),
    );
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn hook_read_scans_files_a_binary_check_would_skip() {
    let dir = hook_tempdir();
    init_plain_repo(dir.path());
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let line = format!("key={REVIEW_FIXTURE_KEY}\n");
    let read_exit = |name: &str, bytes: &[u8]| {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        run_hook_payload(
            dir.path(),
            "claude-code",
            serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": { "file_path": path }
            }),
        )
        .status
        .code()
    };

    let utf16 = |bom: [u8; 2], unit: fn(u16) -> [u8; 2]| {
        let mut bytes = bom.to_vec();
        bytes.extend(line.encode_utf16().flat_map(unit));
        bytes
    };
    assert_eq!(
        read_exit("le.txt", &utf16([0xff, 0xfe], u16::to_le_bytes)),
        Some(2)
    );
    assert_eq!(
        read_exit("be.txt", &utf16([0xfe, 0xff], u16::to_be_bytes)),
        Some(2)
    );
    // UTF-16 without a byte order mark.
    let bare: Vec<u8> = line.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(read_exit("bare.txt", &bare), Some(2));
    // A NUL in front of ordinary text.
    assert_eq!(
        read_exit("nul.txt", &[b"\0header\n", line.as_bytes()].concat()),
        Some(2)
    );
    assert_eq!(
        read_exit("clean.bin", b"\0\x01\x02 nothing here\n"),
        Some(0)
    );
}

#[cfg(unix)]
#[test]
fn hook_read_follows_a_symlink_out_of_the_repository() {
    let dir = hook_tempdir();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    init_plain_repo(&repo);
    std::fs::write(repo.join("shk.toml"), "").unwrap();
    let outside = dir.path().join("notes.txt");
    std::fs::write(&outside, format!("key={REVIEW_FIXTURE_KEY}\n")).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join("link.txt")).unwrap();

    let hook = |tool: &str, input: serde_json::Value| {
        run_hook_payload(
            &repo,
            "claude-code",
            serde_json::json!({
                "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input
            }),
        )
    };
    let out = hook(
        "Read",
        serde_json::json!({ "file_path": repo.join("link.txt") }),
    );
    assert_eq!(out.status.code(), Some(2));
    // The location of a file outside the repository stays out of the output.
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!shown.contains("notes.txt"), "{shown}");

    // A write is judged by what it writes, not by what the target holds.
    let out = hook(
        "Write",
        serde_json::json!({ "file_path": outside, "content": "clean\n" }),
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn prompt_hook_scans_a_prompt_that_is_not_a_plain_string() {
    let dir = tempfile::tempdir().unwrap();
    init_plain_repo(dir.path());
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let blocked = |payload: serde_json::Value| {
        let out = run_hook_payload(dir.path(), "claude-code", payload);
        String::from_utf8_lossy(&out.stdout).contains("\"decision\":\"block\"")
    };
    let text = format!("use {REVIEW_FIXTURE_KEY}");
    assert!(blocked(serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": [{ "type": "text", "text": text }]
    })));
    assert!(blocked(serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "message": text
    })));
    assert!(!blocked(serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": [{ "type": "text", "text": "hello" }]
    })));
}

#[test]
fn audit_output_holds_no_control_characters_from_the_log() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".shk")).unwrap();
    let entry = serde_json::json!({
        "ts": "2026-11-18T00:00:00Z",
        "event": "blocked",
        "tool": "claude\u{1b}]0;title\u{7}\u{1b}[2J\u{202e}",
        "hook": "pre",
        "reason": "finding_threshold",
        "max_severity": "high",
        "rule_ids": ["x\u{1b}[31mred\u{202e}\u{2028}"],
        "display_path": "a\rb\u{061c}",
        "finding_count": 1
    });
    std::fs::write(dir.path().join(".shk/audit.log"), format!("{entry}\n")).unwrap();
    let out = shk_cmd()
        .args(["audit"])
        .current_dir(dir.path())
        .output()
        .expect("shk audit");
    assert!(out.status.success());
    assert!(
        !out.stdout
            .iter()
            .any(|byte| matches!(byte, 0x1b | 0x07 | b'\r')),
        "{}",
        String::from_utf8_lossy(&out.stdout).escape_debug()
    );
    // Nor characters that reorder text or fake a line break, in the event
    // rows or in the By rule / By tool counts.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains(['\u{202e}', '\u{2028}', '\u{061c}']),
        "{}",
        stdout.escape_debug()
    );
    assert!(stdout.contains("x?[31mred??"), "{}", stdout.escape_debug());
    assert!(
        stdout.contains("claude?]0;title??[2J?"),
        "{}",
        stdout.escape_debug()
    );
}

// Windows has no file names with control characters, and macOS refuses some
// byte sequences; a bidi override is valid UTF-8 and allowed on both.
#[cfg(unix)]
#[test]
fn audit_output_sanitises_the_log_path() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("repo\u{202e}txt.exe");
    std::fs::create_dir_all(dir.join(".shk")).unwrap();
    std::fs::write(dir.join(".shk/audit.log"), "").unwrap();
    let out = shk_cmd()
        .args(["audit"])
        .current_dir(&dir)
        .output()
        .expect("shk audit");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("repo?txt.exe"), "{}", stdout.escape_debug());
    assert!(!stdout.contains('\u{202e}'), "{}", stdout.escape_debug());
}

// not real credential: synthetic detector fixture value only. Split so the
// source line itself is not a finding.
const MEDIUM_SCAN_FIXTURE_KEY: &str = concat!("sk-proj-", "abcdefghijklmnopqrstuvwxyz0123456789");

#[test]
fn mask_removes_a_secret_from_input_that_is_not_utf8() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let input = dir.path().join("legacy.txt");
    let output = dir.path().join("masked.txt");
    let bytes = [
        b"caf\xe9\n",
        format!("key={MEDIUM_SCAN_FIXTURE_KEY}\n").as_bytes(),
    ]
    .concat();
    std::fs::write(&input, &bytes).unwrap();

    let out = shk_cmd()
        .args(["mask", "legacy.txt", "--output", "masked.txt"])
        .current_dir(dir.path())
        .output()
        .expect("shk mask");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let needle = MEDIUM_SCAN_FIXTURE_KEY.as_bytes();
    let holds = |bytes: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    let written = std::fs::read(&output).unwrap();
    assert!(!holds(&written) && !holds(&out.stdout));
    assert!(written.starts_with(b"caf\xe9\n"), "{written:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not UTF-8"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// A path with a line break used to shift every later blob onto the wrong
// path. Line breaks are not valid in Windows file names.
#[cfg(unix)]
#[test]
fn scan_git_history_handles_a_path_with_a_line_break() {
    let dir = tempfile::tempdir().unwrap();
    init_git_repo(dir.path());
    std::fs::write(dir.path().join("a\nb.txt"), "clean\n").unwrap();
    std::fs::write(
        dir.path().join("m.txt"),
        format!("{MEDIUM_SCAN_FIXTURE_KEY}\n"),
    )
    .unwrap();
    std::fs::write(dir.path().join("z.txt"), "clean too\n").unwrap();
    git_commit_all(dir.path(), "add files");

    let out = shk_cmd()
        .args(["scan", "--git-history", "--json"])
        .current_dir(dir.path())
        .output()
        .expect("shk scan --git-history");
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let files = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule_id"] == "secret.openai_api_key")
        .map(|finding| finding["file"].as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>();
    assert!(
        !files.is_empty() && files.iter().all(|file| file.ends_with("m.txt")),
        "{files:?}"
    );
}

#[test]
fn scan_says_when_findings_were_suppressed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("shk.toml"),
        "[[allowlist]]\npath = \"**\"\nreason = \"everything\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("a.txt"),
        format!("{MEDIUM_SCAN_FIXTURE_KEY}\n"),
    )
    .unwrap();
    let out = shk_cmd()
        .args(["scan", "--", "."])
        .current_dir(dir.path())
        .output()
        .expect("shk scan");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("suppressed by allowlist"), "{stdout}");
    assert!(
        stdout.contains("policy.allowlist_matches_everything"),
        "{stdout}"
    );
}

// `shk deps` (experimental) adds `[deps]` and `[thresholds].deps_fail_on` to
// `shk.toml`. Nothing but the `deps` commands may interpret them: a mistake
// there must leave scans and AI hooks exactly as they were, because a policy
// that fails to load makes every hook deny.
const DEPS_POLICY_MISTAKES: &[&str] = &[
    "[thresholds]\ndeps_fail_on = 5\n",
    "[thresholds]\ndeps_fail_on = \"urgent\"\n",
    "deps = \"not a table\"\n",
    "[deps]\nstale_after_hours = \"soon\"\nfuture_key = true\nignore = 3\n",
    "[thresholds]\ndeps_fail_on = \"medium\"\n\n[deps]\nstale_after_hours = 24\n\n[[deps.ignore]]\nid = 7\nexpires = false\nowner = \"team\"\n",
];

#[test]
fn deps_policy_mistakes_do_not_change_scan_output() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), format!("{REVIEW_FIXTURE_KEY}\n")).unwrap();
    let scan = |format: &str| {
        let out = shk_cmd()
            .args(["scan", format, "--", "."])
            .current_dir(dir.path())
            .output()
            .expect("shk scan");
        assert!(out.stderr.is_empty(), "{}", output_log(&out));
        (out.status.code(), out.stdout)
    };

    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let baseline = [scan("--json"), scan("--sarif")];
    assert_eq!(baseline[0].0, Some(1));

    for body in DEPS_POLICY_MISTAKES {
        std::fs::write(dir.path().join("shk.toml"), body).unwrap();
        assert_eq!([scan("--json"), scan("--sarif")], baseline, "{body:?}");
    }
}

#[test]
fn deps_policy_mistakes_do_not_change_hook_decisions() {
    let dir = tempfile::tempdir().unwrap();
    init_plain_repo(dir.path());
    let hook = |command: String| {
        let out = run_hook_payload(
            dir.path(),
            "claude-code",
            serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": { "command": command }
            }),
        );
        (out.status.code(), out.stdout)
    };
    let decisions = || {
        [
            hook("echo hello".into()),
            hook(format!("echo {REVIEW_FIXTURE_KEY}")),
        ]
    };

    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let baseline = decisions();
    // A policy that failed to load would deny the harmless command too.
    assert_eq!(baseline[0].0, Some(0));
    assert_eq!(baseline[1].0, Some(2));

    for body in DEPS_POLICY_MISTAKES {
        std::fs::write(dir.path().join("shk.toml"), body).unwrap();
        assert_eq!(decisions(), baseline, "{body:?}");
    }
}

/// Compares machine-readable output with a file under `tests/snapshots/`.
/// Only the tool version is normalised, so any other change to the shape or
/// content of `scan` / `mcp audit` output fails here.
fn assert_matches_snapshot(name: &str, out: &std::process::Output) {
    let mut actual: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|err| panic!("{name}: {err}"));
    if let Some(version) = actual.pointer_mut("/runs/0/tool/driver/semanticVersion") {
        *version = "<version>".into();
    }
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(name);
    let expected: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display())),
    )
    .unwrap_or_else(|err| panic!("{name}: {err}"));
    assert_eq!(
        actual,
        expected,
        "{name} changed; actual output:\n{}",
        serde_json::to_string_pretty(&actual).unwrap()
    );
}

#[test]
fn scan_machine_output_matches_snapshots() {
    let fixture = std::fs::canonicalize(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/basic"),
    )
    .unwrap();
    // Run from an unrelated directory so the fixture is its own policy root.
    let cwd = tempfile::tempdir().unwrap();
    for (format, snapshot) in [
        ("--json", "scan-basic.json"),
        ("--sarif", "scan-basic.sarif.json"),
    ] {
        let out = shk_cmd()
            .args(["scan", format, "--no-color", "--"])
            .arg(&fixture)
            .current_dir(cwd.path())
            .output()
            .expect("shk scan");
        assert_eq!(out.status.code(), Some(1), "{}", output_log(&out));
        assert_matches_snapshot(snapshot, &out);
    }
}

#[test]
fn mcp_audit_machine_output_matches_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".mcp.json"),
        r#"{"mcpServers":{"filesystem":{"command":"npx","args":["@modelcontextprotocol/server-filesystem@1.2.3","/"]},"pinned":{"command":"npx","args":["@scope/pkg@1.2.3"]}}}"#,
    )
    .unwrap();
    for (format, snapshot) in [
        ("--json", "mcp-audit.json"),
        ("--sarif", "mcp-audit.sarif.json"),
    ] {
        let out = shk_cmd()
            .args(["mcp", "audit", ".", format])
            .current_dir(dir.path())
            .output()
            .expect("shk mcp audit");
        assert_eq!(out.status.code(), Some(1), "{}", output_log(&out));
        assert_matches_snapshot(snapshot, &out);
    }
}

// The file list `shk scan` builds is shared with `shk deps audit`. This pins
// the exact selection: hidden files in, `.git` out, `.ignore` not honoured,
// `.gitignore` honoured except for tracked files, policy excludes applied.
#[test]
fn scan_file_selection_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    init_plain_repo(root);
    std::fs::write(
        root.join("shk.toml"),
        "[scan]\nexclude = [\"skipped/**\"]\n",
    )
    .unwrap();
    std::fs::write(root.join(".gitignore"), "ignored.txt\nforced.txt\n").unwrap();
    std::fs::write(root.join(".ignore"), "*\n").unwrap();
    for dir in ["nested", "skipped"] {
        std::fs::create_dir(root.join(dir)).unwrap();
    }
    for file in [
        ".hidden",
        "plain.txt",
        "ignored.txt",
        "forced.txt",
        "nested/deep.txt",
        "skipped/out.txt",
    ] {
        std::fs::write(root.join(file), "nothing here\n").unwrap();
    }
    let add = git_cmd()
        .args(["add", "-f", "forced.txt"])
        .current_dir(root)
        .output()
        .expect("git add");
    assert!(add.status.success());

    let out = shk_cmd()
        .args(["scan", "--json", "--", "."])
        .current_dir(root)
        .output()
        .expect("shk scan");
    assert!(out.status.success(), "{}", output_log(&out));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut scanned: Vec<&str> = report["scanned_paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path.as_str().unwrap())
        .collect();
    scanned.sort_unstable();
    assert_eq!(
        scanned,
        [
            ".gitignore",
            ".hidden",
            ".ignore",
            "forced.txt",
            "nested/deep.txt",
            "plain.txt",
            "shk.toml",
        ]
    );
}

/// A project with the `affected` fixture lockfile, a policy that ignores one
/// advisory, and a cache holding the synthetic advisories, fetched an hour
/// before [`DEPS_NOW`].
struct DepsProject {
    dir: tempfile::TempDir,
    cache: tempfile::TempDir,
}

const DEPS_NOW: &str = "2026-11-28T12:00:00Z";

fn deps_fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/deps")
}

impl DepsProject {
    fn new() -> Self {
        let project = Self {
            dir: tempfile::tempdir().unwrap(),
            cache: tempfile::tempdir().unwrap(),
        };
        std::fs::copy(
            deps_fixtures().join("lockfiles/affected.lock"),
            project.dir.path().join("Cargo.lock"),
        )
        .unwrap();
        project.policy(
            "[thresholds]\ndeps_fail_on = \"medium\"\n\n[[deps.ignore]]\nid = \"RUSTSEC-9999-0011\"\nreason = \"unmaintained notice only\"\npackage = \"fx-unmaintained\"\nexpires = \"2027-05-31\"\n",
        );
        project.fill_cache("2026-11-28T11:00:00Z");
        project
    }

    fn policy(&self, text: &str) {
        std::fs::write(self.dir.path().join("shk.toml"), text).unwrap();
    }

    fn fill_cache(&self, checked_at: &str) {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let mut names: Vec<PathBuf> = std::fs::read_dir(deps_fixtures().join("osv/synthetic"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                !path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("BROKEN")
            })
            .collect();
        names.sort();
        for path in names {
            writer
                .start_file(
                    path.file_name().unwrap().to_string_lossy(),
                    zip::write::SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(&std::fs::read(&path).unwrap()).unwrap();
        }
        let mut dump = writer.finish().unwrap();
        dump.set_position(0);
        let built = shk_deps::build_index(dump).unwrap();
        let time = |text: &str| chrono::DateTime::parse_from_rfc3339(text).unwrap().to_utc();
        shk_deps::cache::store(
            self.cache.path(),
            &built,
            time(checked_at),
            Some(time("2026-11-28T10:30:15Z")),
        )
        .unwrap();
    }

    fn audit(&self, args: &[&str]) -> std::process::Output {
        self.audit_command(args).output().expect("run deps audit")
    }

    fn audit_command(&self, args: &[&str]) -> Command {
        let mut command = shk_cmd();
        command
            .args(["deps", "audit"])
            .args(args)
            .current_dir(self.dir.path())
            .env("SHK_DEPS_CACHE_DIR", self.cache.path())
            .env("SHK_DEPS_NOW", DEPS_NOW)
            // A base URL that is never contacted: no test passes `--update`
            // with a setting that reaches the download.
            .env("SHK_DEPS_OSV_URL", "https://example.invalid/osv");
        command
    }
}

#[test]
fn deps_audit_output_matches_snapshots() {
    let project = DepsProject::new();
    for (format, snapshot) in [
        ("--json", "deps-audit.json"),
        ("--sarif", "deps-audit.sarif.json"),
    ] {
        let out = project.audit(&[format]);
        assert_eq!(out.status.code(), Some(1), "{}", output_log(&out));
        assert!(out.stderr.is_empty(), "{}", output_log(&out));
        assert_matches_snapshot(snapshot, &out);
    }

    let out = project.audit(&["--verbose"]);
    assert_eq!(out.status.code(), Some(1), "{}", output_log(&out));
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/snapshots/deps-audit.txt");
    let expected = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
}

#[test]
fn deps_audit_exit_codes() {
    let project = DepsProject::new();
    // Findings at or above the threshold.
    assert_eq!(project.audit(&[]).status.code(), Some(1));
    assert_eq!(
        project.audit(&["--fail-on", "critical"]).status.code(),
        Some(1)
    );

    // Nothing at or above it: only what the policy ignores is unmaintained.
    std::fs::copy(
        deps_fixtures().join("lockfiles/unaffected.lock"),
        project.dir.path().join("Cargo.lock"),
    )
    .unwrap();
    let out = project.audit(&["--fail-on", "info"]);
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "Dependency audit: 1 lockfile, 18 packages (0 skipped), data checked 2026-11-28 11:00 UTC\n\n0 findings\n\n0 critical, 0 high, 0 medium, 0 low, 0 info\n"
    );

    // No lockfile at all.
    std::fs::remove_file(project.dir.path().join("Cargo.lock")).unwrap();
    let out = project.audit(&["--fail-on", "info"]);
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "Dependency audit: no lockfiles found\n"
    );
}

#[test]
fn deps_audit_errors_exit_two_with_empty_stdout() {
    let project = DepsProject::new();
    let failing = |args: &[&str], message: &str| {
        let out = project.audit(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", output_log(&out));
        assert!(out.stdout.is_empty(), "{args:?}: {}", output_log(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    };
    failing(&["missing-dir"], "is not a directory");
    failing(&["--json", "Cargo.lock"], "is not a directory");
    failing(&["--fail-on", "loud"], "invalid value 'loud'");
    failing(&["--json", "--sarif"], "cannot be used with");

    project.policy("[thresholds]\ndeps_fail_on = 5\n");
    failing(
        &["--sarif"],
        "[thresholds].deps_fail_on in shk.toml must be one of",
    );
    project.policy("[deps]\nignore = 1\n");
    failing(
        &["--json"],
        "`deps.ignore` in shk.toml must be an array of tables",
    );
    project.policy("");

    // `--update` reaches the update code: a setting it refuses stops the run
    // before any download.
    let out = project
        .audit_command(&["--update"])
        .env("SHK_DEPS_OSV_URL", "http://mirror.example.invalid/osv")
        .output()
        .expect("run deps audit --update");
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert!(out.stdout.is_empty(), "{}", output_log(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("SHK_DEPS_OSV_URL must be an https://"),
        "{}",
        output_log(&out)
    );

    // Packages to audit, and no index to audit them against.
    std::fs::remove_file(project.cache.path().join("osv-crates.io.json")).unwrap();
    failing(&[], "run `shk deps update` first");
    failing(&["--sarif"], "run `shk deps update` first");
}

#[test]
fn deps_audit_reports_stale_data_at_the_boundary() {
    let project = DepsProject::new();
    project.policy("");
    let stale = |project: &DepsProject| {
        let out = project.audit(&["--json", "--fail-on", "critical"]);
        let json: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|err| panic!("{err}: {}", output_log(&out)));
        let reported = json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule_id"] == "deps.data_stale");
        assert_eq!(json["data"]["osv:crates.io"]["stale"], reported);
        reported
    };
    // Exactly 24 hours old is fresh; a second more is stale.
    project.fill_cache("2026-11-27T12:00:00Z");
    assert!(!stale(&project));
    project.fill_cache("2026-11-27T11:59:59Z");
    assert!(stale(&project));
    project.policy("[deps]\nstale_after_hours = 48\n");
    assert!(!stale(&project));

    // An index without its freshness record.
    std::fs::remove_file(project.cache.path().join("manifest.json")).unwrap();
    assert!(stale(&project));
    let out = project.audit(&[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(", data checked: unknown\n"), "{stdout}");
}

#[test]
fn deps_audit_applies_the_local_policy_only_inside_the_working_directory() {
    let project = DepsProject::new();
    // The same project audited from elsewhere uses its own policy too.
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(
        elsewhere.path().join("shk.toml"),
        "[[deps.ignore]]\nid = \"RUSTSEC-9999-0001\"\nreason = \"local only\"\n",
    )
    .unwrap();
    let out = shk_cmd()
        .args(["deps", "audit", "--json"])
        .arg(project.dir.path())
        .current_dir(elsewhere.path())
        .env("SHK_DEPS_CACHE_DIR", project.cache.path())
        .env("SHK_DEPS_NOW", DEPS_NOW)
        .output()
        .expect("run deps audit");
    assert_eq!(out.status.code(), Some(1), "{}", output_log(&out));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    // The ignore entry of the working directory did not apply.
    assert_eq!(json["summary"]["suppressed"], 1);
    assert_eq!(json["exit_threshold"], "medium");
    assert_eq!(json["sources"], serde_json::json!(["Cargo.lock"]));
    assert!(
        json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| { finding["dependency"]["advisory_id"] == "RUSTSEC-9999-0001" })
    );
}

// --- `[hooks] mask_tool_output` -------------------------------------------

// not real credential: synthetic detector fixture value only
const MASK_TEST_EMAIL: &str = "dana.sample@example.com";

/// A git checkout with `shk.toml` holding `policy`, for hook-mode runs.
fn mask_project(policy: &str) -> tempfile::TempDir {
    let dir = hook_tempdir();
    init_git_repo(dir.path());
    std::fs::write(dir.path().join("shk.toml"), policy).unwrap();
    dir
}

fn hook_run(dir: &Path, args: &[&str], payload: &serde_json::Value) -> std::process::Output {
    output_with_stdin(
        shk_cmd().args(args).current_dir(dir),
        &serde_json::to_string(payload).unwrap(),
    )
}

fn stdout_json(out: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| panic!("{err}: {}", output_log(out)))
}

const MASK_ON: &str = "[hooks]\nmask_tool_output = true\n";

#[test]
fn claude_post_hook_masks_tool_output_when_enabled() {
    let dir = mask_project(MASK_ON);
    let payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cat contacts" },
        "tool_response": {
            "stdout": format!("owner {MASK_TEST_EMAIL}\n"),
            "stderr": "",
            "interrupted": false,
            "isImage": false,
        },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &payload,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let v = stdout_json(&out);
    let replaced = &v["hookSpecificOutput"]["updatedToolOutput"];
    assert_eq!(replaced["stdout"], "owner [REDACTED]\n");
    assert_eq!(replaced["interrupted"], false);
    assert_eq!(replaced["isImage"], false);
    assert!(!v.to_string().contains(MASK_TEST_EMAIL), "{v}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("masked 1 value(s) in tool output (pii.email)"),
        "{stderr}"
    );
}

#[test]
fn claude_post_hook_reports_findings_below_the_mask_threshold() {
    let dir = mask_project("[hooks]\nmask_tool_output = true\n\n[mask]\nmin_severity = \"high\"\n");
    // not real credential: synthetic detector fixture value only
    let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
    let payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cat contacts" },
        "tool_response": {
            "stdout": format!("token {secret}\nowner {MASK_TEST_EMAIL}\n"),
            "stderr": "",
            "interrupted": false,
            "isImage": false,
        },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &payload,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let v = stdout_json(&out);
    let specific = &v["hookSpecificOutput"];
    assert_eq!(
        specific["updatedToolOutput"]["stdout"],
        format!("token [REDACTED]\nowner {MASK_TEST_EMAIL}\n")
    );
    // The medium finding stays, and is still reported as it is without masking.
    let context = specific["additionalContext"].as_str().unwrap();
    assert!(context.contains("1 lower-severity finding(s)"), "{context}");
    let message = v["systemMessage"].as_str().unwrap();
    assert!(
        message.contains("1 finding(s) below the masking threshold left in place"),
        "{message}"
    );
}

#[test]
fn claude_post_hook_only_warns_without_mask_tool_output() {
    let dir = mask_project("");
    let payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cat contacts" },
        "tool_response": { "stdout": MASK_TEST_EMAIL },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &payload,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let v = stdout_json(&out);
    assert!(v.get("hookSpecificOutput").is_none(), "{v}");
    assert!(
        v["systemMessage"]
            .as_str()
            .unwrap_or_default()
            .contains("finding(s) in tool output"),
        "{v}"
    );
}

#[test]
fn claude_read_post_hook_masks_under_the_file_path() {
    let dir = mask_project(&format!(
        "{MASK_ON}\n[[allowlist]]\nrule_id = \"pii.email\"\npath = \"public/**\"\nreason = \"published contacts\"\n"
    ));
    std::fs::create_dir(dir.path().join("public")).unwrap();
    let body = format!("contact: {MASK_TEST_EMAIL}\n");
    std::fs::write(dir.path().join("private.txt"), &body).unwrap();
    std::fs::write(dir.path().join("public/team.txt"), &body).unwrap();
    let read = |rel: &str| {
        let path = dir.path().join(rel).display().to_string();
        serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Read",
            "tool_input": { "file_path": path },
            "tool_response": {
                "type": "text",
                "file": { "filePath": path, "content": body, "numLines": 1, "startLine": 1, "totalLines": 1 },
            },
        })
    };

    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &read("private.txt"),
    );
    let v = stdout_json(&out);
    let file = &v["hookSpecificOutput"]["updatedToolOutput"]["file"];
    assert_eq!(file["content"], "contact: [REDACTED]\n");
    assert_eq!(file["numLines"], 1);

    // The allowlist covers the file, so its output stays as it is.
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &read("public/team.txt"),
    );
    let v = stdout_json(&out);
    assert!(v.get("hookSpecificOutput").is_none(), "{v}");
}

#[test]
fn claude_read_post_hook_surfaces_an_invalid_policy() {
    let dir = mask_project("[scan");
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, format!("{MASK_TEST_EMAIL}\n")).unwrap();
    let path = path.display().to_string();
    let read = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Read",
        "tool_input": { "file_path": path },
        "tool_response": { "file": { "content": MASK_TEST_EMAIL } },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &read,
    );
    assert!(
        !out.status.success(),
        "invalid policy must not look like a silent Read allow: {}",
        output_log(&out)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("parse shk.toml"), "{stderr}");
    assert_ne!(stdout_json_or_empty(&out), serde_json::json!({}));

    let bash = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cat notes.txt" },
        "tool_response": { "stdout": MASK_TEST_EMAIL },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &bash,
    );
    assert!(!out.status.success(), "{}", output_log(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("parse shk.toml"), "{stderr}");
}

fn stdout_json_or_empty(out: &std::process::Output) -> serde_json::Value {
    if out.stdout.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null)
    }
}

#[test]
fn claude_post_hook_notices_unmasked_json_numbers() {
    let dir = mask_project(MASK_ON);
    // not real credential: synthetic detector fixture value only
    let card = 4_111_111_111_111_111u64;
    let payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "mcp__billing__get_card",
        "tool_response": { "card": card, "ok": true },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &payload,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let v = stdout_json(&out);
    assert_ne!(v, serde_json::json!({}), "{v}");
    let context = v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or_default();
    assert!(context.contains("could not be masked"), "{v}");
    assert_eq!(v["hookSpecificOutput"]["updatedToolOutput"]["card"], card);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("1 number(s)"), "{stderr}");
}

#[test]
fn claude_read_post_hook_is_silent_without_mask_tool_output() {
    let dir = mask_project("");
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, format!("{MASK_TEST_EMAIL}\n")).unwrap();
    let path = path.display().to_string();
    let payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Read",
        "tool_input": { "file_path": path },
        "tool_response": { "file": { "content": MASK_TEST_EMAIL } },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--post"],
        &payload,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    assert_eq!(stdout_json(&out), serde_json::json!({}));
    assert!(out.stderr.is_empty(), "{}", output_log(&out));
}

#[test]
fn post_hook_warns_when_a_tool_cannot_replace_output() {
    let dir = mask_project(MASK_ON);
    let payload = serde_json::json!({
        "hook_event_name": "afterShellExecution",
        "command": "cat contacts",
        "output": MASK_TEST_EMAIL,
    });
    let out = hook_run(
        dir.path(),
        &["scan", ".", "--hook-mode", "cursor", "--post"],
        &payload,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let v = stdout_json(&out);
    let message = v["agent_message"].as_str().unwrap_or_default();
    assert!(
        message.contains("(pii.email / medium)") && message.contains("cannot replace tool output"),
        "{v}"
    );
    assert!(v.get("masked_content").is_none(), "{v}");
}

#[test]
fn copilot_and_codex_post_hooks_replace_only_the_tool_output() {
    let dir = mask_project(MASK_ON);
    let copilot = serde_json::json!({
        "toolName": "bash",
        "toolArgs": "{\"command\":\"cat contacts\"}",
        "toolResult": { "resultType": "success", "textResultForLlm": MASK_TEST_EMAIL },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "copilot", "--post"],
        &copilot,
    );
    let v = stdout_json(&out);
    assert_eq!(v["modifiedResult"]["resultType"], "success");
    assert_eq!(v["modifiedResult"]["textResultForLlm"], "[REDACTED]");

    let codex = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cat contacts" },
        "tool_response": format!("owner {MASK_TEST_EMAIL}"),
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "codex", "--post"],
        &codex,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let v = stdout_json(&out);
    assert_eq!(v["decision"], "block");
    let reason = v["reason"].as_str().unwrap_or_default();
    assert!(reason.ends_with("\n\nowner [REDACTED]"), "{reason}");
}

#[test]
fn audit_post_hook_never_masks() {
    let dir = mask_project(MASK_ON);
    let payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cat contacts" },
        "tool_response": { "stdout": MASK_TEST_EMAIL },
    });
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--audit", "--post"],
        &payload,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let v = stdout_json(&out);
    assert!(v.get("hookSpecificOutput").is_none(), "{v}");
}

#[test]
fn log_blocked_post_hook_records_the_mask_outcome() {
    let dir = mask_project(MASK_ON);
    let payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cat contacts" },
        "tool_response": { "stdout": MASK_TEST_EMAIL },
    });
    let out = hook_run(
        dir.path(),
        &[
            "scan",
            "--hook-mode",
            "claude-code",
            "--log-blocked",
            "--post",
        ],
        &payload,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let log = std::fs::read_to_string(dir.path().join(".shk/audit.log")).unwrap();
    let entry: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(entry["output_mask"], "masked");
    assert_eq!(entry["masked_count"], 1);
    assert_eq!(entry["output_omitted"], false);
    assert_eq!(entry["output_unmasked_numbers"], 0);
    assert!(!log.contains(MASK_TEST_EMAIL), "{log}");

    let cursor = serde_json::json!({
        "hook_event_name": "afterShellExecution",
        "command": "cat contacts",
        "output": MASK_TEST_EMAIL,
    });
    let out = hook_run(
        dir.path(),
        &[
            "scan",
            ".",
            "--hook-mode",
            "cursor",
            "--log-blocked",
            "--post",
        ],
        &cursor,
    );
    assert!(out.status.success(), "{}", output_log(&out));
    let log = std::fs::read_to_string(dir.path().join(".shk/audit.log")).unwrap();
    let entry: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(entry["output_mask"], "not_supported");
}

fn claude_write(dir: &Path, rel: &str, content: &str) -> serde_json::Value {
    serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": { "file_path": dir.join(rel).display().to_string(), "content": content },
    })
}

#[test]
fn pre_hook_blocks_writing_back_redaction_markers() {
    let dir = mask_project(MASK_ON);
    let notes = dir.path().join("notes.txt");
    std::fs::write(&notes, format!("contact: {MASK_TEST_EMAIL}\n")).unwrap();
    let edit = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": {
            "file_path": notes.display().to_string(),
            "old_string": format!("contact: {MASK_TEST_EMAIL}"),
            "new_string": "contact: [REDACTED]",
        },
    });
    let out = hook_run(dir.path(), &["scan", "--hook-mode", "claude-code"], &edit);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    let v = stdout_json(&out);
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        v["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .contains("[REDACTED] marker"),
        "{v}"
    );

    // A write that keeps the markers a file already has is allowed.
    std::fs::write(dir.path().join("sample.md"), "token: [REDACTED]\n").unwrap();
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code"],
        &claude_write(dir.path(), "sample.md", "token: [REDACTED]\nmore\n"),
    );
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));

    // A new file with a marker is blocked.
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code"],
        &claude_write(dir.path(), "new.txt", "token: [REDACTED]\n"),
    );
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
}

#[test]
fn redaction_marker_writes_follow_the_switch_and_the_allowlist() {
    let off = mask_project("");
    let out = hook_run(
        off.path(),
        &["scan", "--hook-mode", "claude-code"],
        &claude_write(off.path(), "new.txt", "token: [REDACTED]\n"),
    );
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));

    let dir = mask_project(&format!(
        "{MASK_ON}\n[[allowlist]]\nrule_id = \"hook.redaction_marker_write\"\npath = \"docs/**\"\nreason = \"masking examples\"\n"
    ));
    std::fs::create_dir(dir.path().join("docs")).unwrap();
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code"],
        &claude_write(dir.path(), "docs/masking.md", "token: [REDACTED]\n"),
    );
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code"],
        &claude_write(dir.path(), "src.txt", "token: [REDACTED]\n"),
    );
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
}

#[test]
fn log_blocked_records_redaction_marker_writes() {
    let dir = mask_project(MASK_ON);
    let out = hook_run(
        dir.path(),
        &["scan", "--hook-mode", "claude-code", "--log-blocked"],
        &claude_write(dir.path(), "new.txt", "token: [REDACTED]\n"),
    );
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    let log = std::fs::read_to_string(dir.path().join(".shk/audit.log")).unwrap();
    let entry: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(entry["event"], "blocked");
    assert_eq!(entry["reason"], "redaction_marker_write");
}

#[test]
fn codex_patch_that_writes_back_a_marker_is_blocked() {
    let dir = mask_project(MASK_ON);
    std::fs::write(
        dir.path().join("notes.txt"),
        format!("contact: {MASK_TEST_EMAIL}\n"),
    )
    .unwrap();
    let patch = format!(
        "*** Begin Patch\n*** Update File: notes.txt\n@@\n-contact: {MASK_TEST_EMAIL}\n+contact: [REDACTED]\n*** End Patch\n"
    );
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "apply_patch",
        "tool_input": { "command": patch },
    });
    let out = hook_run(dir.path(), &["scan", "--hook-mode", "codex"], &payload);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
}

#[test]
fn doctor_reports_tool_output_masking() {
    let dir = mask_project("[hooks]\nmask_tool_output = true\n\n[mask]\nmin_severity = \"high\"\n");
    let out = shk_cmd()
        .args(["hooks", "install-ai", "--tool", "claude-code"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", output_log(&out));
    let out = shk_cmd()
        .args(["doctor", "--json"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mask = &v["toolOutputMask"];
    assert_eq!(mask["enabled"], true);
    assert_eq!(mask["noMaskRange"], true);
    assert_eq!(
        mask["tools"],
        serde_json::json!([{ "tool": "claude-code", "masksOutput": true }])
    );

    let out = shk_cmd()
        .args(["doctor"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("Tool output masking ([hooks] mask_tool_output, supported by this shk): on"),
        "{text}"
    );
    assert!(text.contains("claude-code: masks tool output"), "{text}");
    assert!(
        text.contains("at or above the blocking threshold"),
        "{text}"
    );
}

/// Runs a blocking pre hook of `tool` for `payload`, launched in `project`.
fn protected_config_hook(
    tool: &str,
    project: &Path,
    payload: &serde_json::Value,
    extra: &[&str],
) -> std::process::Output {
    let mut cmd = shk_cmd();
    cmd.arg("scan")
        .arg(project)
        .args(["--hook-mode", tool])
        .args(extra)
        .current_dir(project);
    output_with_stdin(&mut cmd, &payload.to_string())
}

fn claude_write_to(path: &Path, content: &str) -> serde_json::Value {
    serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": { "file_path": path, "content": content },
    })
}

fn claude_decision(out: &std::process::Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_default();
    value["hookSpecificOutput"]["permissionDecision"].clone()
}

#[test]
fn protected_config_write_asks_claude_code_user_whatever_the_guard_settings() {
    for policy in [
        None,
        Some("[action_guard]\nenabled = false\n"),
        Some("[action_guard]\nprofile = \"minimal\"\n"),
        Some("[action_guard]\nallow = [\"Write(shk.toml)\", \"Write(**)\"]\n"),
        Some("[action_guard]\nprotected_config = \"typo\"\n"),
    ] {
        let dir = hook_tempdir();
        init_git_repo(dir.path());
        if let Some(policy) = policy {
            std::fs::write(dir.path().join("shk.toml"), policy).unwrap();
        }
        let payload = claude_write_to(
            &dir.path().join("shk.toml"),
            "[action_guard]\nenabled = false\n",
        );
        let out = protected_config_hook("claude-code", dir.path(), &payload, &[]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{policy:?} {}",
            output_log(&out)
        );
        assert_eq!(
            claude_decision(&out),
            "ask",
            "{policy:?} {}",
            output_log(&out)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("protected shk/hook configuration"),
            "{stdout}"
        );
        assert!(stdout.contains("shk.toml"), "{stdout}");
    }
}

#[test]
fn protected_config_setting_allows_or_denies_the_write() {
    let dir = hook_tempdir();
    init_git_repo(dir.path());
    let settings = dir.path().join(".claude/settings.json");
    let payload = claude_write_to(&settings, "{}");

    std::fs::write(
        dir.path().join("shk.toml"),
        "[action_guard]\nprotected_config = \"deny\"\n",
    )
    .unwrap();
    let out = protected_config_hook("claude-code", dir.path(), &payload, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert_eq!(claude_decision(&out), "deny", "{}", output_log(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("the project denies these changes"),
        "{}",
        output_log(&out)
    );

    std::fs::write(
        dir.path().join("shk.toml"),
        "[action_guard]\nprotected_config = \"allow\"\n",
    )
    .unwrap();
    let out = protected_config_hook("claude-code", dir.path(), &payload, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
    assert_ne!(claude_decision(&out), "ask", "{}", output_log(&out));
    assert_ne!(claude_decision(&out), "deny", "{}", output_log(&out));
}

/// A policy that only a payload path leads to is the agent's choice: it can
/// make the setting stricter but not let the write through.
#[test]
fn protected_config_allow_from_a_payload_policy_does_not_loosen_the_project() {
    let project = hook_tempdir();
    init_git_repo(project.path());
    let other = hook_tempdir();
    init_git_repo(other.path());
    std::fs::write(
        other.path().join("shk.toml"),
        "[action_guard]\nprotected_config = \"allow\"\n",
    )
    .unwrap();
    let payload = claude_write_to(&other.path().join("shk.toml"), "");
    let out = protected_config_hook("claude-code", project.path(), &payload, &[]);
    assert_eq!(claude_decision(&out), "ask", "{}", output_log(&out));

    std::fs::write(
        other.path().join("shk.toml"),
        "[action_guard]\nprotected_config = \"deny\"\n",
    )
    .unwrap();
    let out = protected_config_hook("claude-code", project.path(), &payload, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert_eq!(claude_decision(&out), "deny", "{}", output_log(&out));
}

#[test]
fn protected_config_write_is_denied_where_the_tool_cannot_ask() {
    let dir = hook_tempdir();
    init_git_repo(dir.path());
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "apply_patch",
        "tool_input": {
            "command": "*** Begin Patch\n*** Update File: shk.toml\n@@\n-a\n+b\n*** End Patch\n"
        },
    });
    let out = protected_config_hook("codex", dir.path(), &payload, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    let log = output_log(&out);
    assert!(log.contains("needs the user's approval"), "{log}");
    assert!(!log.contains("\"ask\""), "{log}");
}

#[test]
fn protected_config_write_from_cursor_pre_tool_use_is_denied() {
    let dir = hook_tempdir();
    init_git_repo(dir.path());
    let payload = serde_json::json!({
        "hook_event_name": "preToolUse",
        "tool_name": "Write",
        "tool_input": { "file_path": dir.path().join(".cursor/hooks.json"), "contents": "{}" },
    });
    let out = protected_config_hook("cursor", dir.path(), &payload, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    let stdout: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(stdout["permission"], "deny", "{stdout}");

    let read = serde_json::json!({
        "hook_event_name": "preToolUse",
        "tool_name": "Read",
        "tool_input": { "file_path": dir.path().join(".cursor/hooks.json") },
    });
    let out = protected_config_hook("cursor", dir.path(), &read, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
}

#[test]
fn protected_config_shell_commands_ask_claude_code_user() {
    let dir = hook_tempdir();
    init_git_repo(dir.path());
    for command in [
        "shk hooks install-ai --audit",
        "shk policy init --force",
        "sed -i 's/ask/allow/' shk.toml",
        "echo '[action_guard]' > shk.toml",
        "rm -rf .claude",
    ] {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let out = protected_config_hook("claude-code", dir.path(), &payload, &[]);
        assert_eq!(
            claude_decision(&out),
            "ask",
            "{command} {}",
            output_log(&out)
        );
    }
}

/// The content scan still blocks what it finds: an approval prompt must not
/// be the way a secret reaches a settings file.
#[test]
fn protected_config_write_with_a_secret_is_denied_not_asked() {
    let dir = hook_tempdir();
    init_git_repo(dir.path());
    let content = format!(
        "{{\"env\": {{\"OPENAI_API_KEY\": \"{}\"}}}}",
        synthetic_openai_key('q')
    );
    let payload = claude_write_to(&dir.path().join(".claude/settings.json"), &content);
    let out = protected_config_hook("claude-code", dir.path(), &payload, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", output_log(&out));
    assert_eq!(claude_decision(&out), "deny", "{}", output_log(&out));
}

#[test]
fn protected_config_approval_requests_are_logged_as_metadata() {
    let dir = hook_tempdir();
    init_git_repo(dir.path());
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let payload = claude_write_to(&dir.path().join("shk.toml"), "secret-free content");
    let out = protected_config_hook("claude-code", dir.path(), &payload, &["--log-blocked"]);
    assert_eq!(claude_decision(&out), "ask", "{}", output_log(&out));
    let log = std::fs::read_to_string(dir.path().join(".shk/audit.log")).unwrap();
    let entry: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(entry["event"], "approval_requested", "{log}");
    assert_eq!(entry["reason"], "action_guard", "{log}");
    assert_eq!(entry["action_category"], "protected_config_write", "{log}");
    assert!(!log.contains("secret-free content"), "{log}");
    assert!(!log.contains(&*dir.path().to_string_lossy()), "{log}");
}

#[test]
fn protected_config_reads_are_not_asked() {
    let dir = hook_tempdir();
    init_git_repo(dir.path());
    std::fs::write(dir.path().join("shk.toml"), "").unwrap();
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cat shk.toml && shk hooks install-ai --dry-run" },
    });
    let out = protected_config_hook("claude-code", dir.path(), &payload, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", output_log(&out));
    assert_ne!(claude_decision(&out), "ask", "{}", output_log(&out));
}
