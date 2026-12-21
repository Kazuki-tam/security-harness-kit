use crate::args::AiTool;
use crate::env_store::{OpPathSource, collect_onepassword_doctor_status};
use crate::exit::CliExit;
use crate::shk_executable;
use crate::{npm_hardening, safety, workflow_hardening};
use anyhow::Result;
use serde_json::Value;
use shk_core::git;
use shk_core::policy::{Policy, SecretStoreBackend};
use shk_core::scanner::{ScanOptions, scan_string};
use shk_integrations::{
    CONFIG_REL_PATH, HOOKS_FEATURE_KEY, LEGACY_HOOKS_FEATURE_KEY, ProtectedConfigMode,
    RISKY_APPROVAL_POLICY, RISKY_DEFAULT_PERMISSIONS, RISKY_SANDBOX_MODE, claude_deny_entry_covers,
    claude_recommended_ask_entries, claude_recommended_deny_entries,
};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

const IGNORE_CANDIDATES: &[&str] = &[
    ".gitignore",
    ".cursorignore",
    ".cursorindexingignore",
    ".codeiumignore",
    ".clineignore",
    ".aiderignore",
    ".continueignore",
    ".tabnineignore",
    ".ignore",
    ".aiignore",
];

const DOTENVX_PRIVATE_KEY_FILE: &str = ".env.keys";
const DOTENVX_VAULT_FILE: &str = ".env.vault";
const DOTENVX_HINT_FILES: &[&str] = &[DOTENVX_PRIVATE_KEY_FILE, DOTENVX_VAULT_FILE];
const DOTENV_ENCRYPTED_VALUE_PREFIX: &str = "encrypted:";
const DOTENV_PUBLIC_KEY_PREFIX: &str = "DOTENV_PUBLIC_KEY";
const DOTENV_PRIVATE_KEY_PREFIX: &str = "DOTENV_PRIVATE_KEY";

#[derive(Debug, Clone, serde::Serialize)]
pub struct IgnoreStatus {
    pub missing_patterns: Vec<String>,
    pub load_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IgnoreFileUpdate {
    pub relative_path: String,
    pub appended: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct IgnoreFixResult {
    pub updates: Vec<IgnoreFileUpdate>,
    pub already_ok: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct IgnoreFixTargetStatus {
    pub name: String,
    pub exists: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvFileState {
    Plaintext,
    Mixed,
    Encrypted,
}

/// Per-file env encryption report. Key names only — values are never collected.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvFileStatus {
    pub name: String,
    pub state: EnvFileState,
    pub plaintext_keys: Vec<String>,
    pub encrypted_key_count: usize,
}

/// Report for a dotenv schema (`.env.schema`): the number of values in it that
/// look like secrets. Values are never collected.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvSchemaStatus {
    pub name: String,
    pub finding_count: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ClaudePermissionsStatus {
    pub settings_exists: bool,
    pub deny_ok: bool,
    pub sandbox_ok: bool,
    pub missing_entries: Vec<String>,
    /// `false` when a recommended `permissions.ask` entry for protected
    /// configuration (`Edit(shk.toml)`, ...) is missing.
    pub ask_ok: bool,
    pub missing_ask_entries: Vec<String>,
    /// `false` when a shk-managed `PreToolUse` block carries a matcher other
    /// than the one `shk hooks install-ai` writes today (older install or hand edit).
    pub pre_tool_matcher_ok: bool,
    /// The same for shk-managed `PostToolUse` blocks.
    pub post_tool_matcher_ok: bool,
    /// `false` when a blocking shk-managed handler would let the action proceed
    /// if `shk` cannot run (older install or hand edit).
    pub hook_on_failure_ok: bool,
}

impl ClaudePermissionsStatus {
    /// `true` when re-running `shk hooks install-ai` would not change the
    /// behavior of the managed hooks.
    pub fn managed_hooks_current(&self) -> bool {
        self.pre_tool_matcher_ok && self.post_tool_matcher_ok && self.hook_on_failure_ok
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CodexConfigStatus {
    pub config_exists: bool,
    pub hooks_enabled: bool,
    pub sandbox_ok: bool,
    pub approval_ok: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShkExecutableCandidate {
    pub path: PathBuf,
    pub resolved_path: PathBuf,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShkExecutableStatus {
    pub current_executable: Option<PathBuf>,
    pub current_resolved_path: Option<PathBuf>,
    pub current_matches_path_candidate: bool,
    pub active_on_path: Option<PathBuf>,
    pub candidates: Vec<ShkExecutableCandidate>,
    pub multiple_distinct: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SecretStoreDoctorStatus {
    backend: String,
    backend_supported: bool,
    warning_count: usize,
    live_checks_performed: bool,
    one_password: Option<OnePasswordDoctorSummary>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordDoctorSummary {
    project_id_ok: bool,
    vault_ok: bool,
}

#[derive(Debug, Eq, PartialEq)]
enum EnvFileEncryptionState {
    Plaintext,
    FullyEncrypted,
    MixedPlaintext { keys: Vec<String> },
}

pub fn ignore_fix_targets() -> &'static [&'static str] {
    IGNORE_CANDIDATES
}

pub fn ignore_fix_target_statuses(root: &Path) -> Vec<IgnoreFixTargetStatus> {
    ignore_fix_targets()
        .iter()
        .map(|name| {
            let path = root.join(name);
            IgnoreFixTargetStatus {
                name: (*name).to_string(),
                exists: path.exists(),
            }
        })
        .collect()
}

pub fn collect_ignore_status(root: &Path) -> IgnoreStatus {
    collect_ignore_status_result(root).unwrap_or_else(|err| IgnoreStatus {
        missing_patterns: Vec::new(),
        load_error: Some(err.to_string()),
    })
}

pub fn collect_env_file_statuses(root: &Path) -> Vec<EnvFileStatus> {
    collect_env_file_statuses_matching(root, is_native_env_candidate_name)
}

fn collect_doctor_env_file_statuses(root: &Path) -> Vec<EnvFileStatus> {
    collect_env_file_statuses_matching(root, is_doctor_env_candidate_name)
}

fn collect_env_file_statuses_matching(
    root: &Path,
    candidate: fn(&str) -> bool,
) -> Vec<EnvFileStatus> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let path = e.path();
            if is_env_file_entry(&name, &path, candidate) {
                let content = fs::read_to_string(&path).unwrap_or_default();
                files.push(env_file_status(name, &content));
            }
        }
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    files
}

/// True for a directory entry that is reported as an env file: a file with
/// a candidate name, or a symlink that only wears the schema's name and is
/// the file it points at. An exact schema file is reported as `envSchema`.
fn is_env_file_entry(name: &str, path: &Path, candidate: fn(&str) -> bool) -> bool {
    if name.eq_ignore_ascii_case(DOTENV_SCHEMA_FILE) {
        return !is_exact_dotenv_schema_file(path)
            && fs::metadata(path).is_ok_and(|meta| meta.is_file());
    }
    candidate(name) && path.is_file()
}

fn is_doctor_env_candidate_name(name: &str) -> bool {
    name == DOTENVX_PRIVATE_KEY_FILE || is_native_env_candidate_name(name)
}

fn is_native_env_candidate_name(name: &str) -> bool {
    (name == ".env" || name.starts_with(".env."))
        && !matches!(
            name,
            ".env.example" | ".env.sample" | ".env.keys" | ".env.vault" | DOTENV_SCHEMA_FILE
        )
}

/// A dotenv schema declares variables, placeholders and resolver calls. It is
/// committed and read by tools as written, so it is neither an env file to
/// encrypt nor unsafe for existing. Only values in it that look like secrets
/// are reported.
const DOTENV_SCHEMA_FILE: &str = ".env.schema";

/// A regular file named `.env.schema`, or a symlink whose target is a file
/// of that name. A symlink to `.env` is not a schema.
fn is_exact_dotenv_schema_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        let Ok(target) = fs::canonicalize(path) else {
            return false;
        };
        return target.is_file()
            && target.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .eq_ignore_ascii_case(DOTENV_SCHEMA_FILE)
            });
    }
    meta.is_file()
}

/// The names of the schema files at `root`, the one spelled in lower case
/// first. A file system that tells case apart can hold more than one
/// (`.env.schema` and `.ENV.SCHEMA`).
fn exact_dotenv_schema_names(root: &Path) -> Vec<String> {
    let mut names = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| is_exact_dotenv_schema_file(&entry.path()))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.eq_ignore_ascii_case(DOTENV_SCHEMA_FILE))
        .collect::<Vec<_>>();
    names.sort_by_key(|name| (name != DOTENV_SCHEMA_FILE, name.clone()));
    names
}

/// The schema at `root`, with the findings of every spelling of its name
/// counted together.
fn collect_env_schema_status(root: &Path) -> Result<Option<EnvSchemaStatus>> {
    let names = exact_dotenv_schema_names(root);
    let mut finding_count = 0;
    for name in &names {
        let content = fs::read_to_string(root.join(name)).unwrap_or_default();
        finding_count += scan_string(root, name, &content, ScanOptions::default())?
            .findings
            .iter()
            .filter(|finding| matches!(finding.kind.as_str(), "secret" | "env"))
            .count();
    }
    Ok(names.into_iter().next().map(|name| EnvSchemaStatus {
        name,
        finding_count,
    }))
}

fn env_schema_warning_count(schema: Option<&EnvSchemaStatus>) -> usize {
    usize::from(schema.is_some_and(|status| status.finding_count > 0))
}

fn print_env_schema_status(schema: Option<&EnvSchemaStatus>) {
    let Some(status) = schema else {
        return;
    };
    let name = &status.name;
    if status.finding_count == 0 {
        println!("env: {name} is a schema (not an encryption target; no secret-like values)");
        return;
    }
    println!(
        "env: {name} holds values that look like secrets ({} finding(s)):",
        status.finding_count
    );
    println!(
        "  recommendation: keep declarations, placeholders and resolver calls in the schema; move real values to a secret manager or an encrypted env file"
    );
    println!("  recommendation: run `shk scan {name}` to list them");
}

fn env_file_status(name: String, content: &str) -> EnvFileStatus {
    let state = match dotenv_encryption_state(content) {
        EnvFileEncryptionState::FullyEncrypted => EnvFileState::Encrypted,
        EnvFileEncryptionState::MixedPlaintext { .. } => EnvFileState::Mixed,
        EnvFileEncryptionState::Plaintext => EnvFileState::Plaintext,
    };
    let (plaintext_keys, encrypted_key_count) = dotenv_key_summary(content);
    EnvFileStatus {
        name,
        state,
        plaintext_keys,
        encrypted_key_count,
    }
}

/// Count encrypted values and collect plaintext key names (never values).
/// Private-key entries count as plaintext: key material inside an env file is
/// exactly what the doctor should surface.
fn dotenv_key_summary(content: &str) -> (Vec<String>, usize) {
    let mut plaintext_keys = Vec::new();
    let mut encrypted_key_count = 0usize;
    for raw_line in content.lines() {
        match classify_dotenv_line(raw_line) {
            DotenvLine::Skip | DotenvLine::Malformed => {}
            DotenvLine::Entry {
                encrypted: true,
                parse_error: false,
                private_key: false,
                ..
            } => encrypted_key_count += 1,
            DotenvLine::Entry { key, .. } => plaintext_keys.push(key.to_string()),
        }
    }
    (plaintext_keys, encrypted_key_count)
}

/// A single dotenv line as seen by the doctor checks. Only key names and value
/// shape are inspected; values themselves are never retained.
enum DotenvLine<'a> {
    /// Blank line, comment, or a public-key entry — not a secret-bearing entry.
    Skip,
    /// No `=` or an empty key.
    Malformed,
    Entry {
        key: &'a str,
        /// Value parsed and carries the `encrypted:` prefix.
        encrypted: bool,
        /// Value quoting could not be parsed.
        parse_error: bool,
        /// Key names dotenv private-key material.
        private_key: bool,
    },
}

fn classify_dotenv_line(raw_line: &str) -> DotenvLine<'_> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') {
        return DotenvLine::Skip;
    }
    let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
    let Some((raw_key, raw_value)) = line.split_once('=') else {
        return DotenvLine::Malformed;
    };
    let key = raw_key.trim();
    if key.is_empty() {
        return DotenvLine::Malformed;
    }
    if is_dotenv_public_key_name(key) {
        return DotenvLine::Skip;
    }
    let private_key = is_dotenv_private_key_name(key);
    match dotenv_value_without_wrapping_quotes(raw_value.trim()) {
        Some(value) => DotenvLine::Entry {
            key,
            encrypted: value.starts_with(DOTENV_ENCRYPTED_VALUE_PREFIX),
            parse_error: false,
            private_key,
        },
        None => DotenvLine::Entry {
            key,
            encrypted: false,
            parse_error: true,
            private_key,
        },
    }
}

pub fn run_ignore(root: &Path, fix: bool) -> Result<()> {
    if fix {
        safety::require_project_policy(root, "doctor ignore --fix")?;
        safety::ensure_writable_path_allowed(&root.join(".gitignore"))?;
    }
    let status = collect_ignore_status_result(root)?;
    print_ignore_status(&status.missing_patterns);
    if fix {
        let result = fix_ignore_patterns(root, &[".gitignore".to_string()])?;
        for update in &result.updates {
            println!(
                "Wrote {} pattern(s) to {}",
                update.appended.len(),
                update.relative_path
            );
        }
    }
    run_claude_permissions_check(root);
    run_codex_config_check(root);
    Ok(())
}

pub fn fix_ignore_patterns(root: &Path, targets: &[String]) -> Result<IgnoreFixResult> {
    safety::require_project_policy(root, "doctor ignore --fix")?;
    let normalized = normalize_ignore_fix_targets(targets)?;
    if normalized.is_empty() {
        anyhow::bail!("at least one ignore fix target is required");
    }

    let missing = collect_ignore_status_result(root)?.missing_patterns;
    if missing.is_empty() {
        return Ok(IgnoreFixResult {
            updates: Vec::new(),
            already_ok: true,
        });
    }

    let mut updates = Vec::new();
    for relative_path in normalized {
        let path = root.join(&relative_path);
        safety::ensure_writable_path_allowed(&path)?;
        safety::ensure_write_path_within(root, &path)?;
        let appended = append_patterns_to_ignore_file(&path, &missing)?;
        if !appended.is_empty() {
            updates.push(IgnoreFileUpdate {
                relative_path,
                appended,
            });
        }
    }

    Ok(IgnoreFixResult {
        already_ok: updates.is_empty(),
        updates,
    })
}

fn normalize_ignore_fix_targets(targets: &[String]) -> Result<Vec<String>> {
    let mut normalized = Vec::new();
    for target in targets {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !ignore_fix_targets().contains(&trimmed) {
            anyhow::bail!("unknown ignore fix target: {trimmed}");
        }
        if !normalized.iter().any(|existing| existing == trimmed) {
            normalized.push(trimmed.to_string());
        }
    }
    Ok(normalized)
}

fn collect_ignore_status_result(root: &Path) -> Result<IgnoreStatus> {
    let (policy, _) = Policy::load_from_dir(root)?;
    collect_ignore_status_with_policy(root, &policy)
}

fn collect_ignore_status_with_policy(root: &Path, policy: &Policy) -> Result<IgnoreStatus> {
    let combined = read_ignore_candidate_files(root)?;
    let missing_patterns = policy
        .doctor
        .ignore
        .effective_required_patterns()
        .iter()
        .filter(|pat| !pattern_present(&combined, pat))
        .cloned()
        .collect();

    Ok(IgnoreStatus {
        missing_patterns,
        load_error: None,
    })
}

fn read_ignore_candidate_files(root: &Path) -> Result<String> {
    let mut combined = String::new();
    for candidate in IGNORE_CANDIDATES {
        let path = root.join(candidate);
        if !path.is_file() {
            continue;
        }
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&fs::read_to_string(&path)?);
    }
    Ok(combined)
}

fn print_ignore_status(missing: &[String]) {
    if missing.is_empty() {
        println!("ignore: OK (required patterns present in ignore files)");
    } else {
        println!("ignore: missing recommended patterns:");
        for pat in missing {
            println!("  - {pat}");
        }
    }
}

fn append_patterns_to_ignore_file(path: &Path, patterns: &[String]) -> Result<Vec<String>> {
    if path.exists() && !path.is_file() {
        anyhow::bail!("ignore target is not a file: {}", path.display());
    }
    let existing = if path.is_file() {
        fs::read_to_string(path)?
    } else {
        String::new()
    };
    let mut appended = Vec::new();
    for pat in patterns {
        if !pattern_present(&existing, pat) {
            appended.push(pat.clone());
        }
    }
    if appended.is_empty() {
        return Ok(Vec::new());
    }

    let mut body = existing;
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str("\n# shk: appended required patterns\n");
    for pat in &appended {
        body.push_str(pat);
        body.push('\n');
    }
    crate::fs_atomic::write_atomic(path, body.as_bytes())?;
    Ok(appended)
}

pub fn collect_claude_permissions_status(root: &Path) -> ClaudePermissionsStatus {
    let path = root.join(".claude/settings.json");
    if !path.is_file() {
        return ClaudePermissionsStatus {
            settings_exists: false,
            deny_ok: true,
            sandbox_ok: true,
            missing_entries: Vec::new(),
            ask_ok: true,
            missing_ask_entries: Vec::new(),
            pre_tool_matcher_ok: true,
            post_tool_matcher_ok: true,
            hook_on_failure_ok: true,
        };
    }

    let Ok(text) = fs::read_to_string(&path) else {
        return ClaudePermissionsStatus {
            settings_exists: true,
            deny_ok: false,
            sandbox_ok: false,
            missing_entries: vec!["unable to read .claude/settings.json".into()],
            ask_ok: false,
            missing_ask_entries: Vec::new(),
            pre_tool_matcher_ok: true,
            post_tool_matcher_ok: true,
            hook_on_failure_ok: true,
        };
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return ClaudePermissionsStatus {
            settings_exists: true,
            deny_ok: false,
            sandbox_ok: false,
            missing_entries: vec!["unable to parse .claude/settings.json".into()],
            ask_ok: false,
            missing_ask_entries: Vec::new(),
            pre_tool_matcher_ok: true,
            post_tool_matcher_ok: true,
            hook_on_failure_ok: true,
        };
    };

    let denies = value
        .pointer("/permissions/deny")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<&str>>()
        })
        .unwrap_or_default();

    let missing_entries = claude_recommended_deny_entries()
        .iter()
        .copied()
        .filter(|entry| !claude_deny_covers(&denies, entry))
        .map(str::to_string)
        .collect::<Vec<_>>();

    let asks = value
        .pointer("/permissions/ask")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<&str>>()
        })
        .unwrap_or_default();
    let missing_ask_entries = claude_recommended_ask_entries()
        .into_iter()
        .filter(|entry| !claude_deny_covers(&asks, entry))
        .map(str::to_string)
        .collect::<Vec<_>>();

    ClaudePermissionsStatus {
        settings_exists: true,
        deny_ok: missing_entries.is_empty(),
        sandbox_ok: claude_sandbox_ok(&value),
        missing_entries,
        ask_ok: missing_ask_entries.is_empty(),
        missing_ask_entries,
        pre_tool_matcher_ok: claude_tool_matcher_ok(
            &value,
            "/hooks/PreToolUse",
            crate::hooks::CLAUDE_PRE_TOOL_USE_MATCHER,
        ),
        post_tool_matcher_ok: claude_tool_matcher_ok(
            &value,
            "/hooks/PostToolUse",
            crate::hooks::CLAUDE_POST_TOOL_USE_MATCHER,
        ),
        hook_on_failure_ok: claude_hook_on_failure_ok(&value),
    }
}

/// Every handler in a blocking shk-managed block must block when `shk` cannot
/// run. `--audit` handlers never block, and `PostToolUse` runs after the tool.
fn claude_hook_on_failure_ok(value: &Value) -> bool {
    ["/hooks/PreToolUse", "/hooks/UserPromptSubmit"]
        .into_iter()
        .filter_map(|pointer| value.pointer(pointer).and_then(Value::as_array))
        .flatten()
        .filter(|block| crate::hooks::is_managed_claude_block(block))
        .filter_map(|block| block.get("hooks").and_then(Value::as_array))
        .flatten()
        .all(|hook| {
            let audit = hook
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(crate::hooks::claude_command_is_audit);
            audit
                || hook.get("onFailure").and_then(Value::as_str)
                    == Some(crate::hooks::CLAUDE_HOOK_ON_FAILURE)
        })
}

/// Every shk-managed block of the event at `pointer` must use the `current`
/// matcher; settings without managed blocks pass (missing hooks are reported
/// separately).
fn claude_tool_matcher_ok(value: &Value, pointer: &str, current: &str) -> bool {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|block| crate::hooks::is_managed_claude_block(block))
        .all(|block| block.get("matcher").and_then(Value::as_str) == Some(current))
}

/// Advisory text for an outdated managed Claude Code `PreToolUse` matcher.
const CLAUDE_PRE_TOOL_MATCHER_WARNING: &str = ".claude/settings.json has a shk-managed PreToolUse matcher that differs from the current one (older install or hand edit), so some tools may go unscanned; rerun `shk hooks install-ai --tool claude-code` (with `--audit` or `--log-blocked` if the hooks were installed that way)";

/// Advisory text for an outdated managed Claude Code `PostToolUse` matcher.
const CLAUDE_POST_TOOL_MATCHER_WARNING: &str = ".claude/settings.json has a shk-managed PostToolUse matcher that differs from the current one (older install or hand edit), so the output of some tools may go unscanned; rerun `shk hooks install-ai --tool claude-code` (with `--audit` or `--log-blocked` if the hooks were installed that way)";

/// Advisory text for managed Claude Code hooks that would not block when `shk` cannot run.
const CLAUDE_HOOK_ON_FAILURE_WARNING: &str = ".claude/settings.json has shk-managed hooks without `onFailure: \"block\"` (older install or hand edit), so Claude Code lets actions proceed when `shk` is missing or cannot start; rerun `shk hooks install-ai --tool claude-code` (with `--audit` or `--log-blocked` if the hooks were installed that way)";

fn run_claude_permissions_check(root: &Path) {
    let status = collect_claude_permissions_status(root);
    print_claude_permissions_status(&status);
}

fn print_claude_permissions_status(status: &ClaudePermissionsStatus) {
    if !status.settings_exists {
        return;
    }
    if status.deny_ok {
        println!("claude permissions: OK (recommended action deny entries present)");
    } else {
        println!("claude permissions: missing recommended action deny entries:");
        for pat in &status.missing_entries {
            println!("  - {pat}");
        }
    }
    // Without the deny entries the advice above (`--apply-deny`) adds these
    // too; on their own they mean an install from before they existed.
    if status.deny_ok && !status.ask_ok {
        println!(
            "claude permissions: missing recommended ask entries for protected shk/hook configuration (rerun `shk hooks install-ai --tool claude-code --apply-deny`):"
        );
        for pat in &status.missing_ask_entries {
            println!("  - {pat}");
        }
    }
    if status.sandbox_ok {
        println!("claude sandbox: OK");
    } else {
        println!("claude sandbox: recommended project sandbox settings missing");
    }
}

fn claude_deny_covers(denies: &[&str], required: &str) -> bool {
    denies
        .iter()
        .any(|entry| claude_deny_entry_covers(entry, required))
}

fn claude_sandbox_ok(value: &Value) -> bool {
    let Some(sandbox) = value.get("sandbox") else {
        return false;
    };
    let enabled = sandbox
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let fail_if_unavailable = sandbox
        .get("failIfUnavailable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let blocks_unsandboxed = sandbox
        .get("allowUnsandboxedCommands")
        .and_then(Value::as_bool)
        .map(|allowed| !allowed)
        .unwrap_or(false);
    let filesystem = sandbox.get("filesystem").unwrap_or(&Value::Null);
    enabled
        && fail_if_unavailable
        && blocks_unsandboxed
        && json_array_contains(filesystem.get("denyRead"), "~/")
        && json_array_contains(filesystem.get("allowRead"), ".")
}

fn json_array_contains(value: Option<&Value>, needle: &str) -> bool {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().any(|item| item.as_str() == Some(needle)))
        .unwrap_or(false)
}

pub fn collect_codex_config_status(root: &Path) -> CodexConfigStatus {
    snapshot_codex_config(root).status
}

#[derive(Debug)]
struct CodexConfigSnapshot {
    status: CodexConfigStatus,
    value: Option<toml::Value>,
}

fn snapshot_codex_config(root: &Path) -> CodexConfigSnapshot {
    let path = root.join(CONFIG_REL_PATH);
    if !path.is_file() {
        return CodexConfigSnapshot {
            status: CodexConfigStatus {
                config_exists: false,
                hooks_enabled: false,
                sandbox_ok: true,
                approval_ok: true,
            },
            value: None,
        };
    }

    let Ok(text) = fs::read_to_string(&path) else {
        return CodexConfigSnapshot {
            status: CodexConfigStatus {
                config_exists: true,
                hooks_enabled: false,
                sandbox_ok: false,
                approval_ok: false,
            },
            value: None,
        };
    };
    let Ok(value) = toml::from_str::<toml::Value>(&text) else {
        return CodexConfigSnapshot {
            status: CodexConfigStatus {
                config_exists: true,
                hooks_enabled: false,
                sandbox_ok: false,
                approval_ok: false,
            },
            value: None,
        };
    };

    CodexConfigSnapshot {
        status: codex_config_status_from_value(&value),
        value: Some(value),
    }
}

fn codex_config_status_from_value(value: &toml::Value) -> CodexConfigStatus {
    CodexConfigStatus {
        config_exists: true,
        hooks_enabled: codex_hooks_feature_enabled(value.get("features")),
        sandbox_ok: !matches!(
            value.get("sandbox_mode").and_then(toml::Value::as_str),
            Some(RISKY_SANDBOX_MODE)
        ) && !matches!(
            value
                .get("default_permissions")
                .and_then(toml::Value::as_str),
            Some(RISKY_DEFAULT_PERMISSIONS)
        ),
        approval_ok: !matches!(
            value.get("approval_policy").and_then(toml::Value::as_str),
            Some(RISKY_APPROVAL_POLICY)
        ),
    }
}

fn codex_hooks_feature_enabled(features: Option<&toml::Value>) -> bool {
    let Some(features) = features else {
        return true;
    };
    features
        .get(HOOKS_FEATURE_KEY)
        .and_then(toml::Value::as_bool)
        .or_else(|| {
            features
                .get(LEGACY_HOOKS_FEATURE_KEY)
                .and_then(toml::Value::as_bool)
        })
        .unwrap_or(true)
}

fn run_codex_config_check(root: &Path) {
    let snapshot = snapshot_codex_config(root);
    print_codex_config_snapshot(&snapshot);
}

fn print_codex_config_snapshot(snapshot: &CodexConfigSnapshot) {
    if !snapshot.status.config_exists {
        return;
    }
    if snapshot.status.hooks_enabled {
        println!("codex config: hooks feature enabled");
    } else {
        println!("codex config: hooks feature disabled (`features.hooks = false`)");
    }

    let Some(value) = snapshot.value.as_ref() else {
        println!("codex config: unable to read or parse {CONFIG_REL_PATH}");
        return;
    };
    print_codex_string_setting(value, "sandbox_mode", Some(RISKY_SANDBOX_MODE));
    print_codex_string_setting(
        value,
        "default_permissions",
        Some(RISKY_DEFAULT_PERMISSIONS),
    );
    print_codex_string_setting(value, "approval_policy", Some(RISKY_APPROVAL_POLICY));
}

fn print_codex_string_setting(value: &toml::Value, key: &str, risky_value: Option<&str>) {
    match value.get(key).and_then(toml::Value::as_str) {
        Some(current) if risky_value == Some(current) => {
            println!("codex config: warning {key}={current}");
        }
        Some(current) => println!("codex config: {key}={current}"),
        None => {
            println!("codex config: {key} not set");
        }
    }
}

fn pattern_present(hay: &str, pat: &str) -> bool {
    let needle = pat.trim();
    hay.lines()
        .filter_map(normalize_ignore_pattern)
        .any(|line| ignore_pattern_covers(line, needle))
}

fn normalize_ignore_pattern(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        None
    } else {
        Some(line)
    }
}

fn ignore_pattern_covers(existing: &str, required: &str) -> bool {
    if existing == required
        || existing.trim_end_matches('/') == required.trim_end_matches('/')
        || directory_pattern_covers(existing, required)
    {
        return true;
    }

    matches!(
        (existing, required),
        (".env*", ".env") | (".env*", ".env.*")
    )
}

fn directory_pattern_covers(existing: &str, required: &str) -> bool {
    let Some(required_dir) = required.strip_suffix("/**") else {
        return false;
    };
    existing.trim_end_matches('/') == required_dir
}

pub fn run_env(root: &Path, dotenvx: bool) -> Result<()> {
    run_env_with_warning_count(root, dotenvx).map(|_| ())
}

fn run_env_with_warning_count(root: &Path, dotenvx: bool) -> Result<usize> {
    let (policy, _) = Policy::load_from_dir(root)?;
    let mut warning_count = print_secret_store_status(root, &policy)?;
    let mut env_files = Vec::new();
    let mut mixed_env_files = Vec::new();
    for e in fs::read_dir(root)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().to_string();
        if is_env_file_entry(&name, &e.path(), is_doctor_env_candidate_name) {
            let content = fs::read_to_string(e.path()).unwrap_or_default();
            match dotenv_encryption_state(&content) {
                EnvFileEncryptionState::FullyEncrypted => {}
                EnvFileEncryptionState::MixedPlaintext { keys } => {
                    mixed_env_files.push((name, keys));
                }
                EnvFileEncryptionState::Plaintext => {
                    env_files.push((name, e.path(), content));
                }
            }
        }
    }
    if env_files.is_empty() && mixed_env_files.is_empty() {
        println!(
            "env: no plaintext .env / .env.* files (templates, .env.schema and .env.vault excluded) at repo root"
        );
    } else if !env_files.is_empty() {
        warning_count += 1;
        println!("env: plaintext env files detected (review + prefer dotenvx / secret manager):");
        for (name, _path, content) in env_files {
            let findings = scan_string(root, &name, &content, ScanOptions::default())?
                .findings
                .into_iter()
                .filter(|f| f.kind != "ignore")
                .count();
            if findings == 0 {
                println!("  - {name} (no rule hits; still unsafe by default)");
            } else {
                println!("  - {name} ({findings} finding(s))");
            }
        }
        println!("  recommendation: encrypt env files or migrate secrets to a secret manager");
        println!("  recommendation: deny direct AI reads of .env files via tool-specific controls");
    }

    if !mixed_env_files.is_empty() {
        warning_count += 1;
        println!("env: encrypted env files contain plaintext values:");
        for (name, keys) in mixed_env_files {
            let preview = keys.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
            let suffix = if keys.len() > 5 {
                format!(" (+{} more)", keys.len() - 5)
            } else {
                String::new()
            };
            println!(
                "  - {name} ({} plaintext key(s): {preview}{suffix})",
                keys.len()
            );
        }
        println!(
            "  recommendation: run `shk env encrypt <file> --in-place` after editing encrypted env files"
        );
    }

    let env_schema = collect_env_schema_status(root)?;
    warning_count += env_schema_warning_count(env_schema.as_ref());
    print_env_schema_status(env_schema.as_ref());

    if dotenvx {
        run_dotenvx(root);
    }
    Ok(warning_count)
}

fn print_secret_store_status(root: &Path, policy: &Policy) -> Result<usize> {
    println!(
        "env secret store: {} (configured in shk.toml [env])",
        policy.env.secret_store
    );
    match policy.env.secret_store.parse::<SecretStoreBackend>() {
        Ok(SecretStoreBackend::Keyring) => {
            println!("  backend: OS keyring (default)");
            return Ok(0);
        }
        Ok(SecretStoreBackend::OnePassword) => {}
        Err(err) => {
            println!("  warning: {err}");
            return Ok(1);
        }
    }

    if policy
        .env
        .project_id
        .as_ref()
        .is_none_or(|v| v.trim().is_empty())
    {
        println!("  warning: env.project_id is required for 1Password");
        if let Some(candidate) = shk_core::policy::suggest_env_project_id(root) {
            println!("  suggestion: project_id = \"{candidate}\"");
        }
    }
    if policy
        .env
        .onepassword
        .vault
        .as_ref()
        .is_none_or(|v| v.trim().is_empty())
    {
        println!("  warning: env.onepassword.vault is required for 1Password");
    }

    let status = collect_onepassword_doctor_status(policy)?;
    let warning_count = onepassword_warning_count(policy, &status);
    if let Some(err) = &status.op_resolution_error {
        println!("  1Password CLI: not resolved ({err})");
        println!("  hint: install `op`, set SHK_OP_PATH, or add it to PATH");
        return Ok(warning_count);
    }
    if let Some(path) = &status.op_path {
        let source = status
            .op_path_source
            .map(OpPathSource::label)
            .unwrap_or("unknown");
        println!("  1Password CLI: {path} (via {source})");
    }
    if let Some(version) = &status.op_version {
        if status.op_version_ok {
            println!("  op version: {version} (>= 2.24.0)");
        } else {
            println!("  warning: op version {version} is below supported minimum 2.24.0");
        }
    } else if let Some(err) = &status.op_version_error {
        println!("  warning: could not read op version: {err}");
    }
    if status.op_signed_in {
        println!("  op sign-in: ok (`op whoami`)");
    } else if let Some(err) = &status.op_sign_in_error {
        println!("  warning: op sign-in check failed: {err}");
        println!("  hint: unlock 1Password and run `op signin`");
    } else {
        println!("  warning: op sign-in check failed");
    }
    Ok(warning_count)
}

fn print_secret_store_doctor_summary(status: &SecretStoreDoctorStatus) {
    println!(
        "env secret store: {} (static configuration check)",
        status.backend
    );
    if !status.backend_supported {
        println!("  warning: unsupported secret-store backend");
        return;
    }
    if let Some(one_password) = &status.one_password {
        if !one_password.project_id_ok {
            println!("  warning: env.project_id is required for 1Password");
        }
        if !one_password.vault_ok {
            println!("  warning: env.onepassword.vault is required for 1Password");
        }
        println!("  live op checks: skipped (run `shk doctor env` to verify sign-in)");
    } else {
        println!("  backend: OS keyring (default)");
    }
}

fn print_env_file_statuses(env_files: &[EnvFileStatus]) {
    let plaintext = env_files
        .iter()
        .filter(|status| status.state == EnvFileState::Plaintext)
        .collect::<Vec<_>>();
    let mixed = env_files
        .iter()
        .filter(|status| status.state == EnvFileState::Mixed)
        .collect::<Vec<_>>();

    if plaintext.is_empty() && mixed.is_empty() {
        println!(
            "env: no plaintext .env / .env.* files (templates, .env.schema and .env.vault excluded) at repo root"
        );
    }
    if !plaintext.is_empty() {
        println!(
            "env: plaintext env files detected (review + prefer encryption / secret manager):"
        );
        for status in plaintext {
            println!("  - {} (unsafe by default)", status.name);
        }
        println!("  recommendation: encrypt env files or migrate secrets to a secret manager");
        println!("  recommendation: deny direct AI reads of .env files via tool-specific controls");
    }
    if !mixed.is_empty() {
        println!("env: encrypted env files contain plaintext values:");
        for status in mixed {
            let preview = status
                .plaintext_keys
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let suffix = if status.plaintext_keys.len() > 5 {
                format!(" (+{} more)", status.plaintext_keys.len() - 5)
            } else {
                String::new()
            };
            println!(
                "  - {} ({} plaintext key(s): {preview}{suffix})",
                status.name,
                status.plaintext_keys.len()
            );
        }
        println!(
            "  recommendation: run `shk env encrypt <file> --in-place` after editing encrypted env files"
        );
    }
}

fn dotenv_encryption_state(content: &str) -> EnvFileEncryptionState {
    let mut saw_encrypted_value = false;
    let mut plaintext_keys = Vec::new();

    for raw_line in content.lines() {
        match classify_dotenv_line(raw_line) {
            DotenvLine::Skip => {}
            // Malformed lines, unparsable values, and private-key material make
            // the whole file untrusted: report it as plaintext.
            DotenvLine::Malformed
            | DotenvLine::Entry {
                private_key: true, ..
            }
            | DotenvLine::Entry {
                parse_error: true, ..
            } => return EnvFileEncryptionState::Plaintext,
            DotenvLine::Entry {
                encrypted: true, ..
            } => saw_encrypted_value = true,
            DotenvLine::Entry { key, .. } => plaintext_keys.push(key.to_string()),
        }
    }

    match (saw_encrypted_value, plaintext_keys.is_empty()) {
        (true, true) => EnvFileEncryptionState::FullyEncrypted,
        (true, false) => EnvFileEncryptionState::MixedPlaintext {
            keys: plaintext_keys,
        },
        _ => EnvFileEncryptionState::Plaintext,
    }
}

fn dotenv_value_without_wrapping_quotes(value: &str) -> Option<&str> {
    match value.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            let rest = &value[quote.len_utf8()..];
            let end = rest.find(quote)?;
            let trailing = rest[end + quote.len_utf8()..].trim();
            if !trailing.is_empty() && !trailing.starts_with('#') {
                return None;
            }
            Some(&rest[..end])
        }
        _ => Some(
            value
                .split_once(" #")
                .map(|(before, _)| before.trim_end())
                .unwrap_or(value),
        ),
    }
}

fn is_dotenv_public_key_name(key: &str) -> bool {
    key == DOTENV_PUBLIC_KEY_PREFIX
        || key
            .strip_prefix(&format!("{DOTENV_PUBLIC_KEY_PREFIX}_"))
            .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(is_env_key_char))
}

fn is_dotenv_private_key_name(key: &str) -> bool {
    key == DOTENV_PRIVATE_KEY_PREFIX
        || key
            .strip_prefix(&format!("{DOTENV_PRIVATE_KEY_PREFIX}_"))
            .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(is_env_key_char))
}

fn is_env_key_char(ch: char) -> bool {
    ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_'
}

fn run_dotenvx(root: &Path) {
    let present: Vec<&str> = DOTENVX_HINT_FILES
        .iter()
        .copied()
        .filter(|p| root.join(p).is_file())
        .collect();

    if present.is_empty() {
        println!("dotenvx: no known dotenvx artifact files detected");
        return;
    }

    println!("dotenvx: artifact files detected:");
    for p in &present {
        match *p {
            DOTENVX_PRIVATE_KEY_FILE => {
                println!("  - {p} (private key material; do not commit or expose to AI tools)");
            }
            DOTENVX_VAULT_FILE => {
                println!("  - {p} (encrypted vault; keep private keys separate)");
            }
            _ => println!("  - {p}"),
        }
    }

    if root.join(DOTENVX_PRIVATE_KEY_FILE).is_file() {
        println!(
            "  warning: .env.keys should be stored outside the repository or explicitly ignored"
        );
    }
    if root.join(DOTENVX_VAULT_FILE).is_file() && !root.join(DOTENVX_PRIVATE_KEY_FILE).is_file() {
        println!("  ok: encrypted vault present without local .env.keys");
    }
}

pub fn has_managed_ai_hooks(root: &Path) -> bool {
    AiTool::all().iter().copied().any(|tool| {
        crate::hooks::resolve_ai_config_path(tool, root, false)
            .ok()
            .and_then(|path| fs::read_to_string(path).ok())
            .is_some_and(|content| crate::hooks::has_managed_hooks(tool, &content))
    })
}

pub fn has_shk_pre_commit(root: &Path) -> bool {
    git::discover_repo_root(root)
        .is_some_and(|repo_root| crate::hooks::has_shk_pre_commit(&repo_root))
}

pub fn collect_shk_executable_status() -> ShkExecutableStatus {
    collect_shk_executable_status_from(
        std::env::var_os("PATH").as_deref(),
        std::env::current_exe().ok(),
        std::env::var_os("PATHEXT").as_deref(),
    )
}

fn collect_shk_executable_status_from(
    path: Option<&OsStr>,
    current_executable: Option<PathBuf>,
    pathext: Option<&OsStr>,
) -> ShkExecutableStatus {
    let mut candidates = Vec::new();
    let mut resolved_seen = HashSet::new();

    if let Some(path) = path {
        for candidate in shk_executable::candidates_in_dirs(std::env::split_paths(path), pathext) {
            let resolved_path = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if resolved_seen.insert(resolved_path.clone()) {
                candidates.push(ShkExecutableCandidate {
                    path: candidate,
                    resolved_path,
                });
            }
        }
    }

    let current_resolved_path = current_executable
        .as_ref()
        .map(|path| fs::canonicalize(path).unwrap_or_else(|_| path.clone()));
    let current_matches_path_candidate = current_resolved_path.as_ref().is_some_and(|current| {
        candidates
            .iter()
            .any(|candidate| &candidate.resolved_path == current)
    });
    let active_on_path = candidates.first().map(|candidate| candidate.path.clone());
    ShkExecutableStatus {
        current_executable,
        current_resolved_path,
        current_matches_path_candidate,
        active_on_path,
        multiple_distinct: candidates.len() > 1,
        candidates,
    }
}

fn print_shk_executable_status(status: &ShkExecutableStatus) {
    println!("shk executable:");
    match &status.current_executable {
        Some(path) => println!("  running: {}", path.display()),
        None => println!("  running: unavailable"),
    }
    match &status.active_on_path {
        Some(path) => println!("  first on PATH: {}", path.display()),
        None => println!("  first on PATH: not found"),
    }
    if status.multiple_distinct {
        println!("  warning: multiple distinct shk executable installations detected:");
        for candidate in &status.candidates {
            println!("    - {}", candidate.path.display());
        }
    } else {
        println!("  PATH: OK (no shadowed shk executable detected)");
    }
}

pub fn run_workflows(root: &Path, fix: bool, json: bool) -> Result<()> {
    let fixes = if fix {
        safety::require_project_policy(root, "doctor workflows --fix")?;
        workflow_hardening::fix_all(root)?
    } else {
        Vec::new()
    };

    // Scan after any fix so the reported state reflects the result.
    let statuses = workflow_hardening::scan_workflows(root);

    if json {
        let v = serde_json::json!({
            "workflows": statuses,
            "fixes": fixes,
            "ok": statuses.iter().all(|s| s.ok()),
        });
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }

    print_workflow_status(&statuses);
    for fix_result in &fixes {
        println!(
            "Hardened {} checkout step(s) in {}",
            fix_result.fixed_steps, fix_result.relative_path
        );
    }
    Ok(())
}

fn print_workflow_status(statuses: &[workflow_hardening::WorkflowFileStatus]) {
    if statuses.is_empty() {
        println!("workflows: no GitHub Actions checkout steps found under .github/workflows");
        return;
    }
    if statuses.iter().all(|s| s.ok()) {
        println!("workflows: OK (all actions/checkout steps set persist-credentials: false)");
        return;
    }
    println!("workflows: actions/checkout steps missing persist-credentials: false:");
    for status in statuses {
        for step in status.findings() {
            if step.manual_fix {
                println!(
                    "  - {}:{} (flow-style `with: {{ ... }}`; add persist-credentials: false by hand)",
                    status.relative_path, step.line
                );
            } else {
                println!("  - {}:{}", status.relative_path, step.line);
            }
        }
    }
    println!(
        "  fix with `shk doctor workflows --fix` (flow-style `with:` steps are not rewritten automatically)"
    );
}

/// `[hooks] mask_tool_output` and what each tool with shk-managed hooks can
/// do with it.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolOutputMaskStatus {
    enabled: bool,
    min_severity: String,
    block_threshold: String,
    /// `[mask] min_severity` is at or above the blocking threshold, so a file
    /// read is either blocked or passed unmasked.
    no_mask_range: bool,
    tools: Vec<ToolOutputMaskTool>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolOutputMaskTool {
    tool: &'static str,
    /// The tool lets a post hook replace tool output, so shk masks it.
    masks_output: bool,
}

impl ToolOutputMaskStatus {
    fn warning_count(&self) -> usize {
        usize::from(self.enabled && self.no_mask_range)
    }
}

fn collect_tool_output_mask_status(root: &Path, policy: &Policy) -> ToolOutputMaskStatus {
    let block = policy.scan_fail_on();
    let min = policy.mask_min_severity().ok();
    let tools = AiTool::all()
        .iter()
        .copied()
        .filter(|tool| {
            crate::hooks::resolve_ai_config_path(*tool, root, false)
                .ok()
                .and_then(|path| fs::read_to_string(path).ok())
                .is_some_and(|content| crate::hooks::has_managed_hooks(*tool, &content))
        })
        .map(|tool| ToolOutputMaskTool {
            tool: tool.kebab_str(),
            masks_output: crate::hook_mask::tool_can_replace_output(tool),
        })
        .collect();
    ToolOutputMaskStatus {
        enabled: policy.hooks.mask_tool_output,
        min_severity: policy.mask.min_severity.clone(),
        block_threshold: block.as_str().to_string(),
        no_mask_range: min.is_some_and(|min| min.meets_threshold(block)),
        tools,
    }
}

const TOOL_OUTPUT_NO_MASK_RANGE_WARNING: &str = "`[mask] min_severity` is at or above the blocking threshold (`[thresholds] scan_fail_on`), so a file read is either blocked or passed unmasked; lower `min_severity` to mask values below the threshold";

fn print_tool_output_mask_status(status: &ToolOutputMaskStatus, claude: &ClaudePermissionsStatus) {
    println!(
        "Tool output masking ([hooks] mask_tool_output, supported by this shk): {}",
        if status.enabled { "on" } else { "off" }
    );
    if !status.enabled {
        return;
    }
    println!(
        "  masks values at {} and above; blocks file reads at {} and above",
        status.min_severity, status.block_threshold
    );
    for tool in &status.tools {
        let state = if tool.masks_output {
            "masks tool output"
        } else {
            "warning only (this tool cannot replace tool output)"
        };
        println!("  {}: {state}", tool.tool);
        if tool.tool == AiTool::ClaudeCode.kebab_str() && !claude.post_tool_matcher_ok {
            println!(
                "    warning: the managed PostToolUse matcher is out of date, so what Read, Glob, and Task return is not masked; rerun `shk hooks install-ai --tool claude-code`"
            );
        }
    }
    if status.no_mask_range {
        println!("  warning: {TOOL_OUTPUT_NO_MASK_RANGE_WARNING}");
    }
}

struct DoctorReport {
    hook_ok: bool,
    ai_managed: bool,
    npm: npm_hardening::NpmHardeningStatus,
    workflows: Vec<workflow_hardening::WorkflowFileStatus>,
    executable: ShkExecutableStatus,
    ignore: IgnoreStatus,
    claude: ClaudePermissionsStatus,
    codex: CodexConfigSnapshot,
    env_files: Vec<EnvFileStatus>,
    env_schema: Option<EnvSchemaStatus>,
    secret_store: SecretStoreDoctorStatus,
    opencode_plugin_drift: Option<String>,
    grok_project_root_drift: Option<&'static str>,
    tool_output_mask: ToolOutputMaskStatus,
    protected_config_warning: Option<String>,
    warning_count: usize,
}

fn collect_doctor_report(root: &Path) -> Result<DoctorReport> {
    let (policy, _) = Policy::load_from_dir(root)?;
    let hook_ok = has_shk_pre_commit(root);
    let ai_managed = has_managed_ai_hooks(root);
    let npm = npm_hardening::status(root);
    let workflows = workflow_hardening::scan_workflows(root);
    let executable = collect_shk_executable_status();
    let ignore = collect_ignore_status_with_policy(root, &policy)?;
    let claude = collect_claude_permissions_status(root);
    let codex = snapshot_codex_config(root);
    let env_files = collect_doctor_env_file_statuses(root);
    let env_schema = collect_env_schema_status(root)?;
    let secret_store = collect_secret_store_doctor_status(&policy);
    let opencode_plugin_drift = crate::hooks::opencode_plugin_drift(root);
    let grok_project_root_drift = crate::hooks::grok_project_root_drift(root);
    let tool_output_mask = collect_tool_output_mask_status(root, &policy);
    let protected_config_warning = protected_config_warning(&policy);
    let warning_count = doctor_warning_count(DoctorWarningInputs {
        hook_ok,
        ai_managed,
        executable: &executable,
        ignore: &ignore,
        claude: &claude,
        codex: &codex.status,
        workflows: &workflows,
        npm: &npm,
        env_files: &env_files,
        env_schema: env_schema.as_ref(),
        secret_store: &secret_store,
        opencode_plugin_drift: opencode_plugin_drift.as_deref(),
        grok_project_root_drift,
        tool_output_mask: &tool_output_mask,
        protected_config_warning: protected_config_warning.as_deref(),
    });
    Ok(DoctorReport {
        hook_ok,
        ai_managed,
        npm,
        workflows,
        executable,
        ignore,
        claude,
        codex,
        env_files,
        env_schema,
        secret_store,
        opencode_plugin_drift,
        grok_project_root_drift,
        tool_output_mask,
        protected_config_warning,
        warning_count,
    })
}

/// A warning when `[action_guard] protected_config` holds a value shk does
/// not know: it is read as `ask`, which may not be what was meant.
fn protected_config_warning(policy: &Policy) -> Option<String> {
    let raw = policy.action_guard.protected_config.as_str();
    let mode = ProtectedConfigMode::parse(raw);
    (!raw.trim().eq_ignore_ascii_case(mode.as_str())).then(|| {
        format!(
            "shk.toml [action_guard] protected_config = {raw:?} is not \"ask\", \"deny\" or \"allow\"; shk treats it as \"ask\""
        )
    })
}

pub fn run_all(root: &Path, json: bool, strict: bool) -> Result<()> {
    let report = match collect_doctor_report(root) {
        Ok(report) => report,
        Err(err) if json => {
            let value = serde_json::json!({
                "ok": false,
                "strict": strict,
                "warningCount": 0,
                "error": {
                    "kind": "configuration",
                    "message": format!("{err:#}"),
                },
            });
            println!("{}", serde_json::to_string_pretty(&value)?);
            return Err(CliExit::silent(2).into());
        }
        Err(err) => return Err(err),
    };
    let warning_count = report.warning_count;
    if json {
        let mut v = serde_json::json!({
            "ok": warning_count == 0,
            "strict": strict,
            "warningCount": warning_count,
            "git_pre_commit_shk": report.hook_ok,
            "ai_managed_hooks": report.ai_managed,
            "opencodePluginDrift": report.opencode_plugin_drift,
            "grokProjectRootDrift": report.grok_project_root_drift,
            "shkExecutable": report.executable,
            "ignore": report.ignore,
            "claudePermissions": report.claude,
            "codexConfig": report.codex.status,
            "envFiles": report.env_files,
            "envSchema": report.env_schema,
            "envSecretStore": report.secret_store,
            "workflows": {
                "files": report.workflows,
                "ok": report.workflows.iter().all(|s| s.ok()),
            },
            "npm_supply_chain_hardening": {
                "package_json_detected": report.npm.has_npm_projects(),
                "package_dirs": report.npm.package_dirs,
                "package_dirs_without_lockfile": report.npm.package_dirs_without_lockfile,
                "package_managers": report.npm.package_managers.iter().map(|manager| manager.as_str()).collect::<Vec<_>>(),
                "npmrc": report.npm.npmrc_path,
                "pnpm_workspace": report.npm.pnpm_workspace_path,
                "yarnrc": report.npm.yarnrc_path,
                "bunfig": report.npm.bunfig_path,
                "ignore_scripts": report.npm.ignore_scripts_ok,
                "min_release_age": report.npm.min_release_age,
                "min_release_age_ok": report.npm.min_release_age_ok,
                "pnpm_min_release_age_minutes": report.npm.pnpm_min_release_age_minutes,
                "pnpm_min_release_age_ok": report.npm.pnpm_min_release_age_ok,
                "yarn_min_release_age_minutes": report.npm.yarn_min_release_age_minutes,
                "yarn_min_release_age_ok": report.npm.yarn_min_release_age_ok,
                "bun_min_release_age_seconds": report.npm.bun_min_release_age_seconds,
                "bun_min_release_age_ok": report.npm.bun_min_release_age_ok,
                "package_scripts_ok": report.npm.package_scripts_ok(),
                "age_gates_ok": report.npm.age_gates_ok(),
                "dependabot": {
                    "configured": report.npm.dependabot.configured,
                    "config_path": report.npm.dependabot.config_path,
                    "cooldown_days": report.npm.dependabot.cooldown_days,
                    "cooldown_ok": report.npm.dependabot.cooldown_ok,
                },
                "renovate": {
                    "configured": report.npm.renovate.configured,
                    "config_path": report.npm.renovate.config_path,
                    "cooldown_days": report.npm.renovate.cooldown_days,
                    "cooldown_ok": report.npm.renovate.cooldown_ok,
                },
                "dependency_bot_cooldown_ok": report.npm.dependency_bot_cooldown_ok(),
                "ok": report.npm.ok(),
            },
        });
        v["toolOutputMask"] = serde_json::to_value(&report.tool_output_mask)?;
        v["protectedConfigWarning"] = serde_json::to_value(&report.protected_config_warning)?;
        println!("{}", serde_json::to_string_pretty(&v)?);
        return finish_doctor(strict, warning_count);
    }
    println!("doctor:");
    println!(
        "  Git pre-commit (shk): {}",
        if report.hook_ok {
            "detected"
        } else {
            "not installed"
        }
    );
    println!(
        "  AI managed hooks (shk): {}",
        if report.ai_managed {
            "present"
        } else {
            "not found — run `shk hooks install-ai`"
        }
    );
    if !report.claude.pre_tool_matcher_ok {
        println!("  warning: {CLAUDE_PRE_TOOL_MATCHER_WARNING}");
    }
    if !report.claude.post_tool_matcher_ok {
        println!("  warning: {CLAUDE_POST_TOOL_MATCHER_WARNING}");
    }
    if !report.claude.hook_on_failure_ok {
        println!("  warning: {CLAUDE_HOOK_ON_FAILURE_WARNING}");
    }
    if let Some(drift) = &report.opencode_plugin_drift {
        println!("  warning: {drift}");
    }
    if let Some(drift) = report.grok_project_root_drift {
        println!("  warning: {drift}");
    }
    if let Some(warning) = &report.protected_config_warning {
        println!("  warning: {warning}");
    }
    println!();
    print_shk_executable_status(&report.executable);
    println!();
    print_ignore_status(&report.ignore.missing_patterns);
    print_claude_permissions_status(&report.claude);
    print_codex_config_snapshot(&report.codex);
    println!();
    print_tool_output_mask_status(&report.tool_output_mask, &report.claude);
    println!();
    print_secret_store_doctor_summary(&report.secret_store);
    print_env_file_statuses(&report.env_files);
    print_env_schema_status(report.env_schema.as_ref());
    println!();
    print_workflow_status(&report.workflows);
    println!();
    print_npm_hardening_check(&report.npm);
    println!();
    if warning_count == 0 {
        println!("doctor summary: OK (no advisory warnings)");
    } else {
        println!("doctor summary: {warning_count} advisory warning(s)");
        if strict {
            println!("doctor strict: failing because advisory warnings were reported");
        }
    }
    finish_doctor(strict, warning_count)
}

struct DoctorWarningInputs<'a> {
    hook_ok: bool,
    ai_managed: bool,
    executable: &'a ShkExecutableStatus,
    ignore: &'a IgnoreStatus,
    claude: &'a ClaudePermissionsStatus,
    codex: &'a CodexConfigStatus,
    workflows: &'a [workflow_hardening::WorkflowFileStatus],
    npm: &'a npm_hardening::NpmHardeningStatus,
    env_files: &'a [EnvFileStatus],
    env_schema: Option<&'a EnvSchemaStatus>,
    secret_store: &'a SecretStoreDoctorStatus,
    opencode_plugin_drift: Option<&'a str>,
    grok_project_root_drift: Option<&'static str>,
    tool_output_mask: &'a ToolOutputMaskStatus,
    protected_config_warning: Option<&'a str>,
}

fn doctor_warning_count(inputs: DoctorWarningInputs<'_>) -> usize {
    let mut warnings = 0usize;
    warnings += usize::from(!inputs.hook_ok);
    warnings += usize::from(!inputs.ai_managed);
    warnings += usize::from(inputs.executable.multiple_distinct);
    warnings += usize::from(!inputs.ignore.missing_patterns.is_empty());
    if inputs.claude.settings_exists {
        warnings += usize::from(!inputs.claude.deny_ok);
        warnings += usize::from(inputs.claude.deny_ok && !inputs.claude.ask_ok);
        warnings += usize::from(!inputs.claude.sandbox_ok);
        warnings += usize::from(!inputs.claude.pre_tool_matcher_ok);
        warnings += usize::from(!inputs.claude.post_tool_matcher_ok);
        warnings += usize::from(!inputs.claude.hook_on_failure_ok);
    }
    if inputs.codex.config_exists {
        warnings += usize::from(!inputs.codex.hooks_enabled);
        warnings += usize::from(!inputs.codex.sandbox_ok);
        warnings += usize::from(!inputs.codex.approval_ok);
    }
    warnings += usize::from(inputs.workflows.iter().any(|status| !status.ok()));
    warnings += usize::from(!inputs.npm.ok());
    warnings += env_file_warning_count(inputs.env_files);
    warnings += env_schema_warning_count(inputs.env_schema);
    warnings += inputs.secret_store.warning_count;
    warnings += usize::from(inputs.opencode_plugin_drift.is_some());
    warnings += usize::from(inputs.grok_project_root_drift.is_some());
    warnings += usize::from(inputs.protected_config_warning.is_some());
    warnings += inputs.tool_output_mask.warning_count();
    warnings
}

fn env_file_warning_count(env_files: &[EnvFileStatus]) -> usize {
    usize::from(
        env_files
            .iter()
            .any(|status| status.state == EnvFileState::Plaintext),
    ) + usize::from(
        env_files
            .iter()
            .any(|status| status.state == EnvFileState::Mixed),
    )
}

fn collect_secret_store_doctor_status(policy: &Policy) -> SecretStoreDoctorStatus {
    let backend = policy.env.secret_store.clone();
    match policy.env.secret_store.parse::<SecretStoreBackend>() {
        Ok(SecretStoreBackend::Keyring) => SecretStoreDoctorStatus {
            backend,
            backend_supported: true,
            warning_count: 0,
            live_checks_performed: false,
            one_password: None,
        },
        Err(_) => SecretStoreDoctorStatus {
            backend,
            backend_supported: false,
            warning_count: 1,
            live_checks_performed: false,
            one_password: None,
        },
        Ok(SecretStoreBackend::OnePassword) => {
            let project_id_ok = policy
                .env
                .project_id
                .as_ref()
                .is_some_and(|value| !value.trim().is_empty());
            let vault_ok = policy
                .env
                .onepassword
                .vault
                .as_ref()
                .is_some_and(|value| !value.trim().is_empty());
            SecretStoreDoctorStatus {
                backend,
                backend_supported: true,
                warning_count: usize::from(!project_id_ok) + usize::from(!vault_ok),
                live_checks_performed: false,
                one_password: Some(OnePasswordDoctorSummary {
                    project_id_ok,
                    vault_ok,
                }),
            }
        }
    }
}

fn onepassword_warning_count(
    policy: &Policy,
    status: &crate::env_store::OnePasswordDoctorStatus,
) -> usize {
    let mut warnings = 0usize;
    warnings += usize::from(
        policy
            .env
            .project_id
            .as_ref()
            .is_none_or(|value| value.trim().is_empty()),
    );
    warnings += usize::from(
        policy
            .env
            .onepassword
            .vault
            .as_ref()
            .is_none_or(|value| value.trim().is_empty()),
    );
    warnings += usize::from(status.op_resolution_error.is_some());
    if status.op_resolution_error.is_none() {
        warnings += usize::from(
            status
                .op_version
                .as_ref()
                .is_some_and(|_| !status.op_version_ok)
                || status.op_version_error.is_some(),
        );
        warnings += usize::from(!status.op_signed_in);
    }
    warnings
}

fn finish_doctor(strict: bool, warning_count: usize) -> Result<()> {
    if strict && warning_count > 0 {
        return Err(CliExit::silent(1).into());
    }
    Ok(())
}

pub fn doctor_ignore_path(path: Option<PathBuf>) -> PathBuf {
    path.unwrap_or_else(|| PathBuf::from("."))
}

fn print_npm_hardening_check(status: &npm_hardening::NpmHardeningStatus) {
    if !status.has_npm_projects() {
        println!("npm hardening: no package.json detected under project");
        return;
    }

    if status.ok() {
        println!(
            "npm hardening: OK ({} package.json file(s), lockfile and cooldown present)",
            status.package_dirs.len()
        );
        return;
    }

    println!(
        "npm hardening: package.json detected, missing recommended package-manager hardening:"
    );
    if !status.package_scripts_ok() {
        println!("  - {}: ignore-scripts=true", status.npmrc_path.display());
    }
    if status
        .package_managers
        .contains(&npm_hardening::PackageManager::Npm)
        && !status.min_release_age_ok
    {
        match status.min_release_age {
            Some(days) => println!(
                "  - {}: min-release-age=7 days (current: {days} days)",
                status.npmrc_path.display()
            ),
            None => println!(
                "  - {}: min-release-age=7 days",
                status.npmrc_path.display()
            ),
        }
    }
    if status
        .package_managers
        .contains(&npm_hardening::PackageManager::Pnpm)
        && !status.pnpm_min_release_age_ok
    {
        match status.pnpm_min_release_age_minutes {
            Some(minutes) => println!(
                "  - {}: minimumReleaseAge=10080 minutes for pnpm (current: {minutes} minutes)",
                status.pnpm_workspace_path.display()
            ),
            None => println!(
                "  - {}: minimumReleaseAge=10080 minutes for pnpm",
                status.pnpm_workspace_path.display()
            ),
        }
    }
    if status
        .package_managers
        .contains(&npm_hardening::PackageManager::Yarn)
        && !status.yarn_min_release_age_ok
    {
        match status.yarn_min_release_age_minutes {
            Some(minutes) => println!(
                "  - {}: npmMinimalAgeGate=10080 minutes for Yarn (current: {minutes} minutes)",
                status.yarnrc_path.display()
            ),
            None => println!(
                "  - {}: npmMinimalAgeGate=10080 minutes for Yarn",
                status.yarnrc_path.display()
            ),
        }
    }
    if status
        .package_managers
        .contains(&npm_hardening::PackageManager::Bun)
        && !status.bun_min_release_age_ok
    {
        match status.bun_min_release_age_seconds {
            Some(seconds) => println!(
                "  - {}: install.minimumReleaseAge=604800 seconds for Bun (current: {seconds} seconds)",
                status.bunfig_path.display()
            ),
            None => println!(
                "  - {}: install.minimumReleaseAge=604800 seconds for Bun",
                status.bunfig_path.display()
            ),
        }
    }
    if !status.package_dirs_without_lockfile.is_empty() {
        println!("  - lockfile missing for package.json directory:");
        for dir in &status.package_dirs_without_lockfile {
            println!("    - {}", dir.display());
        }
    }
    if !status.dependency_bot_cooldown_ok() {
        println!("  - Renovate minimumReleaseAge=7 days or Dependabot cooldown.default-days=7");
        print_dependency_bot_status("dependabot", &status.dependabot);
        print_dependency_bot_status("renovate", &status.renovate);
    }
    if !status.package_scripts_ok() || !status.age_gates_ok() {
        println!(
            "  recommendation: run `shk init --yes` from the project root to apply package-manager settings"
        );
    }
    if !status.package_dirs_without_lockfile.is_empty() {
        println!("  recommendation: commit a package lockfile manually");
    }
    if !status.dependency_bot_cooldown_ok() {
        println!("  recommendation: add update-bot cooldown manually");
    }
}

fn print_dependency_bot_status(name: &str, status: &npm_hardening::DependencyBotStatus) {
    match (&status.config_path, status.cooldown_days) {
        (Some(path), Some(days)) => {
            println!("    {name}: {} cooldown is {days} day(s)", path.display())
        }
        (Some(path), None) => println!("    {name}: {} has no cooldown", path.display()),
        (None, _) => println!("    {name}: config not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn unknown_protected_config_values_are_warned_about() {
        let mut policy = Policy::default();
        for known in ["ask", "deny", "allow", " Deny "] {
            policy.action_guard.protected_config = known.into();
            assert_eq!(protected_config_warning(&policy), None, "{known}");
        }
        for unknown in ["alow", "off", ""] {
            policy.action_guard.protected_config = unknown.into();
            let warning = protected_config_warning(&policy).expect(unknown);
            assert!(warning.contains("treats it as \"ask\""), "{warning}");
        }
    }

    #[test]
    fn claude_permissions_report_missing_protected_config_ask_entries() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join(".claude")).unwrap();
        let deny = claude_recommended_deny_entries();
        let settings = serde_json::json!({ "permissions": { "deny": deny } });
        fs::write(
            dir.path().join(".claude/settings.json"),
            settings.to_string(),
        )
        .unwrap();
        let status = collect_claude_permissions_status(dir.path());
        assert!(status.deny_ok);
        assert!(!status.ask_ok);
        assert_eq!(
            status.missing_ask_entries.len(),
            claude_recommended_ask_entries().len()
        );

        let settings = serde_json::json!({
            "permissions": { "deny": deny, "ask": claude_recommended_ask_entries() }
        });
        fs::write(
            dir.path().join(".claude/settings.json"),
            settings.to_string(),
        )
        .unwrap();
        let status = collect_claude_permissions_status(dir.path());
        assert!(status.ask_ok, "{:?}", status.missing_ask_entries);
    }

    #[cfg(unix)]
    fn make_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn executable_status_detects_distinct_path_entries_without_running_them() {
        let first = tempdir().unwrap();
        let second = tempdir().unwrap();
        make_executable(&first.path().join("shk"));
        make_executable(&second.path().join("shk"));
        let path = std::env::join_paths([first.path(), second.path()]).unwrap();

        let status = collect_shk_executable_status_from(Some(&path), None, None);

        assert!(status.multiple_distinct);
        assert_eq!(status.candidates.len(), 2);
        assert_eq!(status.active_on_path, Some(first.path().join("shk")));
    }

    #[cfg(unix)]
    #[test]
    fn executable_status_deduplicates_symlinks_to_the_same_binary() {
        use std::os::unix::fs::symlink;

        let real = tempdir().unwrap();
        let linked = tempdir().unwrap();
        let binary = real.path().join("shk");
        make_executable(&binary);
        symlink(&binary, linked.path().join("shk")).unwrap();
        let path = std::env::join_paths([linked.path(), real.path()]).unwrap();

        let status = collect_shk_executable_status_from(Some(&path), Some(binary.clone()), None);

        assert!(!status.multiple_distinct);
        assert_eq!(status.candidates.len(), 1);
        assert_eq!(status.active_on_path, Some(linked.path().join("shk")));
        assert!(status.current_matches_path_candidate);
        assert_eq!(
            status.current_resolved_path,
            Some(fs::canonicalize(binary).unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn executable_status_keeps_running_binary_mismatch_informational() {
        let running = tempdir().unwrap();
        let path_dir = tempdir().unwrap();
        let running_binary = running.path().join("shk");
        make_executable(&running_binary);
        make_executable(&path_dir.path().join("shk"));
        let path = std::env::join_paths([path_dir.path()]).unwrap();

        let status =
            collect_shk_executable_status_from(Some(&path), Some(running_binary.clone()), None);

        assert!(!status.multiple_distinct);
        assert!(!status.current_matches_path_candidate);
        assert_eq!(
            status.current_resolved_path,
            Some(fs::canonicalize(running_binary).unwrap())
        );
    }

    #[cfg(windows)]
    #[test]
    fn executable_status_respects_windows_pathext_order() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("shk.exe"), "native").unwrap();
        fs::write(dir.path().join("shk.cmd"), "wrapper").unwrap();
        let path = std::env::join_paths([dir.path()]).unwrap();

        let status =
            collect_shk_executable_status_from(Some(&path), None, Some(OsStr::new(".EXE;.CMD")));

        assert!(status.multiple_distinct);
        assert_eq!(status.candidates.len(), 2);
        assert_eq!(status.active_on_path, Some(dir.path().join("shk.exe")));
    }

    #[cfg(windows)]
    #[test]
    fn executable_status_does_not_warn_for_single_npm_cmd_wrapper() {
        let path_dir = tempdir().unwrap();
        let running_dir = tempdir().unwrap();
        fs::write(path_dir.path().join("shk.cmd"), "wrapper").unwrap();
        let running_binary = running_dir.path().join("shk.exe");
        fs::write(&running_binary, "native").unwrap();
        let path = std::env::join_paths([path_dir.path()]).unwrap();

        let status = collect_shk_executable_status_from(
            Some(&path),
            Some(running_binary),
            Some(OsStr::new(".CMD")),
        );

        assert!(!status.multiple_distinct);
        assert_eq!(status.candidates.len(), 1);
        assert!(!status.current_matches_path_candidate);
    }

    fn write_claude_settings(root: &Path, settings: &serde_json::Value) {
        fs::create_dir_all(root.join(".claude")).unwrap();
        fs::write(
            root.join(".claude/settings.json"),
            serde_json::to_string_pretty(settings).unwrap(),
        )
        .unwrap();
    }

    /// Managed `PreToolUse` matcher written before Edit/MultiEdit/NotebookEdit coverage.
    const LEGACY_CLAUDE_PRE_TOOL_MATCHER: &str = "Read|Write|Bash|WebFetch|mcp__.*";

    fn claude_pre_tool_settings(blocks: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "hooks": { "PreToolUse": blocks } })
    }

    #[test]
    fn claude_pre_tool_matcher_accepts_current_managed_matcher() {
        let dir = tempdir().unwrap();
        write_claude_settings(
            dir.path(),
            &claude_pre_tool_settings(serde_json::json!([
                {
                    "_shk_managed": true,
                    "matcher": crate::hooks::CLAUDE_PRE_TOOL_USE_MATCHER,
                    "hooks": [{ "type": "command", "command": "shk scan . --hook-mode claude" }]
                },
                // Unmanaged blocks keep whatever matcher the user chose.
                {
                    "matcher": "Bash",
                    "hooks": [{ "type": "command", "command": "./mine.sh" }]
                }
            ])),
        );

        assert!(collect_claude_permissions_status(dir.path()).pre_tool_matcher_ok);
    }

    #[test]
    fn claude_pre_tool_matcher_flags_outdated_or_missing_managed_matcher() {
        for block in [
            serde_json::json!({
                "_shk_managed": true,
                "matcher": LEGACY_CLAUDE_PRE_TOOL_MATCHER,
                "hooks": []
            }),
            serde_json::json!({ "_shk_managed": true, "hooks": [] }),
        ] {
            let dir = tempdir().unwrap();
            write_claude_settings(
                dir.path(),
                &claude_pre_tool_settings(serde_json::json!([block])),
            );

            let status = collect_claude_permissions_status(dir.path());
            assert!(!status.pre_tool_matcher_ok, "{block}");
        }
    }

    #[test]
    fn claude_post_tool_matcher_is_checked_on_its_own() {
        let settings = |pre: &str, post: &str| {
            serde_json::json!({ "hooks": {
                "PreToolUse": [{ "_shk_managed": true, "matcher": pre, "hooks": [] }],
                "PostToolUse": [
                    { "_shk_managed": true, "matcher": post, "hooks": [] },
                    // Unmanaged blocks keep whatever matcher the user chose.
                    { "matcher": "Bash", "hooks": [] }
                ]
            } })
        };
        let pre = crate::hooks::CLAUDE_PRE_TOOL_USE_MATCHER;
        let post = crate::hooks::CLAUDE_POST_TOOL_USE_MATCHER;
        // The managed post matcher written before Grep coverage.
        let legacy_post = "WebFetch|WebSearch|Bash|mcp__.*|Skill|Agent";

        let dir = tempdir().unwrap();
        write_claude_settings(dir.path(), &settings(pre, post));
        let status = collect_claude_permissions_status(dir.path());
        assert!(status.post_tool_matcher_ok && status.managed_hooks_current());

        write_claude_settings(dir.path(), &settings(pre, legacy_post));
        let status = collect_claude_permissions_status(dir.path());
        assert!(status.pre_tool_matcher_ok);
        assert!(!status.post_tool_matcher_ok);
        assert!(!status.managed_hooks_current());
        let report = collect_doctor_report(dir.path()).unwrap();
        assert!(!report.claude.post_tool_matcher_ok);
    }

    #[test]
    fn claude_hook_on_failure_requires_block_on_blocking_events() {
        let block_on_failure = serde_json::json!({
            "type": "command", "command": "shk scan . --hook-mode claude-code", "onFailure": "block"
        });
        let fail_open = serde_json::json!({
            "type": "command", "command": "shk scan . --hook-mode claude-code"
        });
        let audit = serde_json::json!({
            "type": "command", "command": "shk scan . --hook-mode claude-code --audit"
        });
        let managed = |event: &str, hook: &serde_json::Value| serde_json::json!({ "hooks": { event: [{ "_shk_managed": true, "hooks": [hook] }] } });

        for (settings, expected) in [
            (managed("PreToolUse", &block_on_failure), true),
            (managed("UserPromptSubmit", &block_on_failure), true),
            (managed("PreToolUse", &fail_open), false),
            (managed("UserPromptSubmit", &fail_open), false),
            (managed("PreToolUse", &audit), true),
            // The tool already ran, and unmanaged blocks belong to the user.
            (managed("PostToolUse", &fail_open), true),
            (
                serde_json::json!({ "hooks": { "PreToolUse": [{ "hooks": [fail_open.clone()] }] } }),
                true,
            ),
        ] {
            let dir = tempdir().unwrap();
            write_claude_settings(dir.path(), &settings);
            let status = collect_claude_permissions_status(dir.path());
            assert_eq!(status.hook_on_failure_ok, expected, "{settings}");
        }
    }

    #[test]
    fn claude_pre_tool_matcher_passes_without_managed_hooks() {
        let dir = tempdir().unwrap();
        write_claude_settings(dir.path(), &serde_json::json!({ "permissions": {} }));
        assert!(collect_claude_permissions_status(dir.path()).pre_tool_matcher_ok);

        let missing = tempdir().unwrap();
        assert!(collect_claude_permissions_status(missing.path()).pre_tool_matcher_ok);

        // Unparseable settings are already reported through deny/sandbox.
        let broken = tempdir().unwrap();
        fs::create_dir_all(broken.path().join(".claude")).unwrap();
        fs::write(broken.path().join(".claude/settings.json"), "{").unwrap();
        assert!(collect_claude_permissions_status(broken.path()).pre_tool_matcher_ok);
    }

    #[test]
    fn doctor_report_counts_outdated_claude_pre_tool_matcher() {
        let current = tempdir().unwrap();
        let outdated = tempdir().unwrap();
        for (dir, matcher) in [
            (&current, crate::hooks::CLAUDE_PRE_TOOL_USE_MATCHER),
            (&outdated, LEGACY_CLAUDE_PRE_TOOL_MATCHER),
        ] {
            write_claude_settings(
                dir.path(),
                &claude_pre_tool_settings(serde_json::json!([
                    { "_shk_managed": true, "matcher": matcher, "hooks": [] }
                ])),
            );
        }

        let current = collect_doctor_report(current.path()).unwrap();
        let outdated = collect_doctor_report(outdated.path()).unwrap();

        assert!(current.claude.pre_tool_matcher_ok);
        assert!(!outdated.claude.pre_tool_matcher_ok);
        assert_eq!(outdated.warning_count, current.warning_count + 1);
    }

    #[test]
    fn doctor_report_counts_outdated_grok_project_root_arg() {
        let current = tempdir().unwrap();
        let outdated = tempdir().unwrap();
        for (dir, command) in [
            (
                current.path(),
                r#"shk scan "${GROK_WORKSPACE_ROOT:-${CLAUDE_PROJECT_DIR:-.}}" --hook-mode grok"#,
            ),
            (
                outdated.path(),
                r#"shk scan "${CLAUDE_PROJECT_DIR:-.}" --hook-mode grok"#,
            ),
        ] {
            fs::create_dir_all(dir.join(".grok/hooks")).unwrap();
            let mut handler = serde_json::json!({
                "type": "command",
                "command": command,
                "timeout": 30
            });
            handler["failClosed"] = serde_json::json!(true);
            fs::write(
                dir.join(".grok/hooks/shk-security.json"),
                serde_json::to_string(&serde_json::json!({
                    "hooks": { "PreToolUse": [{ "hooks": [handler] }] }
                }))
                .unwrap(),
            )
            .unwrap();
        }

        let current = collect_doctor_report(current.path()).unwrap();
        let outdated = collect_doctor_report(outdated.path()).unwrap();
        assert!(current.grok_project_root_drift.is_none());
        assert!(outdated.grok_project_root_drift.is_some());
        assert_eq!(outdated.warning_count, current.warning_count + 1);
    }

    #[test]
    fn doctor_ignore_path_defaults_to_dot() {
        assert_eq!(doctor_ignore_path(None), PathBuf::from("."));
        assert_eq!(
            doctor_ignore_path(Some(PathBuf::from("/tmp/proj"))),
            PathBuf::from("/tmp/proj")
        );
    }

    #[test]
    fn has_managed_ai_hooks_detects_windsurf_command_marker() {
        let dir = tempdir().unwrap();
        assert!(
            !has_managed_ai_hooks(dir.path()),
            "empty project has no managed hooks"
        );

        fs::create_dir_all(dir.path().join(".windsurf")).unwrap();
        // Windsurf entries carry no `_shk_managed` marker; detection relies on
        // the `--hook-mode windsurf` command string.
        fs::write(
            dir.path().join(".windsurf/hooks.json"),
            r#"{"hooks":{"pre_run_command":[{"command":"shk scan --hook-mode windsurf","show_output":true}]}}"#,
        )
        .unwrap();

        assert!(
            has_managed_ai_hooks(dir.path()),
            "managed Windsurf Cascade hooks should be detected"
        );
    }

    #[test]
    fn has_managed_ai_hooks_detects_compact_json_configs() {
        for (rel_path, content) in [
            (
                ".claude/settings.json",
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":true,"matcher":"Bash","hooks":[{"type":"command","command":"shk scan --hook-mode claude-code"}]}]}}"#,
            ),
            (
                ".cursor/hooks.json",
                r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"shk scan . --hook-mode cursor","_shk_managed":true}]}}"#,
            ),
            (
                ".agents/hooks.json",
                r#"{"shk-security":{"PreToolUse":[{"_shk_managed":true,"matcher":".*","hooks":[{"command":"shk scan --hook-mode antigravity"}]}]}}"#,
            ),
        ] {
            let dir = tempdir().unwrap();
            let path = dir.path().join(rel_path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, content).unwrap();
            assert!(has_managed_ai_hooks(dir.path()), "{rel_path}: {content}");
        }
    }

    #[test]
    fn normalize_ignore_pattern_skips_comments_and_blanks() {
        assert_eq!(normalize_ignore_pattern("  "), None);
        assert_eq!(normalize_ignore_pattern("# comment"), None);
        assert_eq!(normalize_ignore_pattern("  .env  "), Some(".env"));
    }

    #[test]
    fn ignore_pattern_covers_directory_and_env_aliases() {
        assert!(ignore_pattern_covers("secrets/**", "secrets/**"));
        assert!(ignore_pattern_covers(".env*", ".env"));
        assert!(directory_pattern_covers("secrets", "secrets/**"));
        assert!(!directory_pattern_covers(".env", "secrets/**"));
    }

    #[test]
    fn normalize_ignore_fix_targets_rejects_unknown() {
        let err = normalize_ignore_fix_targets(&["not-a-real-ignore".into()]).unwrap_err();
        assert!(err.to_string().contains("unknown ignore fix target"));
    }

    #[test]
    fn collect_env_file_statuses_reports_key_names_per_file() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".env"), "API_KEY=plain\nDB_URL=postgres\n").unwrap();
        fs::write(
            dir.path().join(".env.production"),
            "DOTENV_PUBLIC_KEY=pk\nSECRET=encrypted:abc\nPLAIN=value\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(".env.ci"),
            "DOTENV_PUBLIC_KEY=pk\nTOKEN=encrypted:abc\n",
        )
        .unwrap();
        fs::write(dir.path().join(".env.example"), "DEMO=ok\n").unwrap();
        fs::write(dir.path().join(".env.sample"), "DEMO=ok\n").unwrap();
        fs::write(dir.path().join(".env.keys"), "PLACEHOLDER=ok\n").unwrap();
        fs::write(dir.path().join(".env.vault"), "PLACEHOLDER=ok\n").unwrap();
        fs::write(dir.path().join(".env.schema"), "APP_ENV=development\n").unwrap();

        let files = collect_env_file_statuses(dir.path());
        assert_eq!(
            files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            vec![".env", ".env.ci", ".env.production"],
            "sorted, templates, schemas and dotenvx metadata files excluded"
        );

        let plain = &files[0];
        assert_eq!(plain.state, EnvFileState::Plaintext);
        assert_eq!(plain.plaintext_keys, vec!["API_KEY", "DB_URL"]);
        assert_eq!(plain.encrypted_key_count, 0);

        let encrypted = &files[1];
        assert_eq!(encrypted.state, EnvFileState::Encrypted);
        assert!(encrypted.plaintext_keys.is_empty());
        assert_eq!(encrypted.encrypted_key_count, 1);

        let mixed = &files[2];
        assert_eq!(mixed.state, EnvFileState::Mixed);
        assert_eq!(mixed.plaintext_keys, vec!["PLAIN"]);
        assert_eq!(mixed.encrypted_key_count, 1);
    }

    #[test]
    fn dotenv_schema_is_not_an_env_file_and_reports_only_secret_like_values() {
        let dir = tempdir().unwrap();
        let schema = dir.path().join(".env.schema");
        let declarations = [
            "# @defaultSensitive=false",
            "# ---",
            "APP_ENV=development",
            "# @sensitive",
            "API_TOKEN=op(\"op://vault/item/token\")",
            "",
        ]
        .join("\n");
        fs::write(&schema, &declarations).unwrap();

        assert!(collect_doctor_env_file_statuses(dir.path()).is_empty());
        let status = collect_env_schema_status(dir.path()).unwrap().unwrap();
        assert_eq!(status.name, ".env.schema");
        assert_eq!(status.finding_count, 0);
        assert_eq!(env_schema_warning_count(Some(&status)), 0);

        let plain_value = ["DB_PASSWORD", "correct-horse-battery"].join("=");
        fs::write(&schema, format!("{declarations}{plain_value}\n")).unwrap();
        let status = collect_env_schema_status(dir.path()).unwrap().unwrap();
        assert_eq!(status.finding_count, 1);
        assert_eq!(env_schema_warning_count(Some(&status)), 1);

        fs::remove_file(&schema).unwrap();
        assert!(collect_env_schema_status(dir.path()).unwrap().is_none());
        assert_eq!(env_schema_warning_count(None), 0);

        fs::write(&schema, format!("{declarations}{plain_value}\n")).unwrap();
        let status = collect_env_schema_status(dir.path()).unwrap().unwrap();
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["name"], ".env.schema");
        assert_eq!(json["findingCount"], 1);
        assert!(json.get("finding_count").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn dotenv_schema_symlink_to_an_env_file_is_listed_as_an_env_file() {
        let dir = tempdir().unwrap();
        let env = dir.path().join(".env");
        fs::write(&env, "DB_PASSWORD=correct-horse-battery-staple\n").unwrap();
        std::os::unix::fs::symlink(&env, dir.path().join(".env.schema")).unwrap();

        assert!(collect_env_schema_status(dir.path()).unwrap().is_none());
        let files = collect_env_file_statuses(dir.path());
        let names: Vec<&str> = files.iter().map(|file| file.name.as_str()).collect();
        assert!(names.contains(&".env"), "{names:?}");
        assert!(names.contains(&".env.schema"), "{names:?}");
        assert!(
            files
                .iter()
                .all(|file| file.state == EnvFileState::Plaintext)
        );
    }

    #[cfg(unix)]
    #[test]
    fn doctor_env_counts_a_schema_symlink_to_another_file_as_an_env_file() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("values.txt"),
            "DB_PASSWORD=correct-horse-battery-staple\n",
        )
        .unwrap();
        let before = run_env_with_warning_count(dir.path(), false).unwrap();
        std::os::unix::fs::symlink("values.txt", dir.path().join(".env.schema")).unwrap();

        assert_eq!(
            run_env_with_warning_count(dir.path(), false).unwrap(),
            before + 1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dotenv_schema_findings_are_counted_for_every_spelling_of_the_name() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".env.schema"), "APP_ENV=development\n").unwrap();
        fs::write(
            dir.path().join(".ENV.SCHEMA"),
            "DB_PASSWORD=correct-horse-battery-staple\n",
        )
        .unwrap();

        let status = collect_env_schema_status(dir.path()).unwrap().unwrap();
        assert_eq!(status.name, ".env.schema");
        assert_eq!(status.finding_count, 1);
    }

    #[test]
    fn doctor_env_statuses_include_dotenvx_private_key_file() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".env.keys"), "PLACEHOLDER=example\n").unwrap();
        fs::write(dir.path().join(".env.vault"), "encrypted metadata\n").unwrap();

        let files = collect_doctor_env_file_statuses(dir.path());

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, ".env.keys");
        assert_eq!(files[0].state, EnvFileState::Plaintext);
    }

    #[test]
    fn dotenv_key_summary_counts_private_key_material_as_plaintext() {
        let (keys, encrypted) = dotenv_key_summary(
            "DOTENV_PUBLIC_KEY=pk\nDOTENV_PRIVATE_KEY=encrypted:looks-encrypted\nTOKEN=encrypted:abc\n",
        );
        assert_eq!(keys, vec!["DOTENV_PRIVATE_KEY"]);
        assert_eq!(encrypted, 1);
    }

    #[test]
    fn ignore_fix_target_statuses_reflect_existing_files() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".gitignore"), "node_modules/\n").unwrap();
        let statuses = ignore_fix_target_statuses(dir.path());
        let gitignore = statuses
            .iter()
            .find(|s| s.name == ".gitignore")
            .expect(".gitignore status");
        assert!(gitignore.exists);
        let cursor = statuses
            .iter()
            .find(|s| s.name == ".cursorignore")
            .expect(".cursorignore status");
        assert!(!cursor.exists);
    }
}
