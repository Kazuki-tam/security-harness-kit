use crate::args::AiTool;
use crate::safety;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::{Value, json};
use shk_integrations::{
    CONFIG_REL_PATH, HOOKS_FEATURE_KEY, LEGACY_HOOKS_FEATURE_KEY, MANAGED_MARKER_JSON,
    MANAGED_MARKER_SH, RECOMMENDED_APPROVAL_POLICY, RECOMMENDED_SANDBOX_MODE,
    RISKY_APPROVAL_POLICY, RISKY_SANDBOX_MODE, USER_PROMPT_HOOK_FAIL_ON,
    normalize_claude_deny_entry,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Timeout (seconds) embedded in Cursor / Codex hook command payloads (CLI JSON / TOML).
const HOOK_CLI_TIMEOUT_SEC: u64 = 30;
const CODEX_GIT_ROOT_ARG: &str = r#""$(git rev-parse --show-toplevel)""#;
// `:-.` keeps the hook command runnable when the editor does not provide the
// variable: the argument degrades to `.` and scan hook mode resolves the
// project root from the hook process cwd.
const CLAUDE_PROJECT_DIR_ARG: &str = r#""${CLAUDE_PROJECT_DIR:-.}""#;
const CURSOR_PROJECT_DIR_ARG: &str = r#""${CURSOR_PROJECT_DIR:-.}""#;
/// Grok Build's Terminal UI documents `GROK_WORKSPACE_ROOT` on every hook
/// process. `CLAUDE_PROJECT_DIR` stays as a fallback for older builds.
/// Shells that do not expand nested `${VAR:-default}` leave this literal in
/// the argument; `resolve_hook_repo_root` then uses cwd because that path
/// does not exist.
const GROK_PROJECT_DIR_ARG: &str = r#""${GROK_WORKSPACE_ROOT:-${CLAUDE_PROJECT_DIR:-.}}""#;
/// Tool matcher of the managed Claude Code `PreToolUse` block. Existing installs
/// keep the matcher they were written with, so `shk doctor` warns when a managed
/// block's matcher differs from this one.
pub(crate) const CLAUDE_PRE_TOOL_USE_MATCHER: &str =
    "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|Grep|Glob|WebFetch|WebSearch|Agent|Task|mcp__.*";
/// `Grep` is here because its output is file content that no pre hook sees.
/// `Read` is here so `[hooks] mask_tool_output` can mask what a read returns;
/// without that setting its post hook reports nothing, as the pre hook has
/// already judged the file. `Glob` and `Task` are here because a post hook
/// can replace their output (`Task` is the earlier name of `Agent`).
pub(crate) const CLAUDE_POST_TOOL_USE_MATCHER: &str =
    "WebFetch|WebSearch|Bash|Grep|Glob|Read|mcp__.*|Skill|Agent|Task";
/// `onFailure` value on managed Claude Code handlers for events that can block.
/// Existing installs keep what they were written with, so `shk doctor` warns
/// when a blocking handler lacks it.
pub(crate) const CLAUDE_HOOK_ON_FAILURE: &str = "block";

#[derive(Clone, Copy, Debug)]
pub struct InstallAiOptions {
    pub audit: bool,
    pub log_blocked: bool,
    pub dry_run: bool,
    pub global: bool,
    /// Cursor and Grok Build managed hooks. Set by the CLI `--fail-closed`
    /// flag and by the desktop app's fail-closed setting.
    pub fail_closed: bool,
    pub apply_deny: bool,
    pub apply_sandbox: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ConfigureAiOptions {
    pub audit: bool,
    pub log_blocked: bool,
    pub dry_run: bool,
    pub global: bool,
    pub fail_closed: bool,
    pub scan_hooks_claude_code: bool,
    pub scan_hooks_cursor: bool,
    pub scan_hooks_codex: bool,
    pub scan_hooks_copilot: bool,
    pub scan_hooks_antigravity: bool,
    pub scan_hooks_grok: bool,
    pub scan_hooks_opencode: bool,
    pub scan_hooks_windsurf: bool,
    pub claude_deny: bool,
    pub claude_sandbox: bool,
    pub codex_sandbox: bool,
}

fn scan_hooks_enabled_for(opts: &ConfigureAiOptions, tool: AiTool) -> bool {
    match tool {
        AiTool::ClaudeCode => opts.scan_hooks_claude_code,
        AiTool::Cursor => opts.scan_hooks_cursor,
        AiTool::Codex => opts.scan_hooks_codex,
        AiTool::Copilot => opts.scan_hooks_copilot,
        AiTool::Antigravity => opts.scan_hooks_antigravity,
        AiTool::Grok => opts.scan_hooks_grok,
        AiTool::Opencode => opts.scan_hooks_opencode,
        AiTool::Windsurf => opts.scan_hooks_windsurf,
    }
}

fn home_or_error() -> Result<PathBuf> {
    dirs::home_dir().ok_or_else(|| anyhow::anyhow!("unable to resolve user home directory"))
}

fn ai_config_relative_path(tool: AiTool) -> &'static str {
    match tool {
        AiTool::ClaudeCode => ".claude/settings.json",
        AiTool::Cursor => ".cursor/hooks.json",
        AiTool::Codex => CONFIG_REL_PATH,
        AiTool::Copilot => ".github/hooks/shk-security.json",
        AiTool::Antigravity => ".agents/hooks.json",
        AiTool::Grok => ".grok/hooks/shk-security.json",
        AiTool::Opencode => OPENCODE_PLUGIN_REL_PATH,
        AiTool::Windsurf => ".windsurf/hooks.json",
    }
}

/// Home-relative config path for `--global` installs. Antigravity's
/// user-level customization directory is `~/.gemini/config/`, not a
/// dot-directory mirroring the project layout. Windsurf reads
/// user-level hooks from `~/.codeium/windsurf/hooks.json`. OpenCode is
/// resolved separately in `resolve_ai_config_path` (XDG config dir).
fn ai_config_global_relative_path(tool: AiTool) -> &'static str {
    match tool {
        AiTool::Antigravity => ".gemini/config/hooks.json",
        AiTool::Copilot => ".copilot/hooks/shk-security.json",
        AiTool::Windsurf => ".codeium/windsurf/hooks.json",
        _ => ai_config_relative_path(tool),
    }
}

pub(crate) fn resolve_ai_config_path(tool: AiTool, cwd: &Path, global: bool) -> Result<PathBuf> {
    Ok(match (tool, global) {
        (AiTool::Opencode, true) => opencode_global_plugin_path(
            &home_or_error()?,
            std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        ),
        (_, true) => home_or_error()?.join(ai_config_global_relative_path(tool)),
        (_, false) => cwd.join(ai_config_relative_path(tool)),
    })
}

#[cfg(test)]
fn hook_scan_cli_command(tool: AiTool, audit: bool, log_blocked: bool, post: bool) -> String {
    hook_scan_cli_command_with_root_arg(tool, audit, log_blocked, post, None, None)
}

/// Project-root argument embedded in managed hook commands for project-level
/// installs. Config files under the project are commonly committed, so the
/// argument must stay portable across machines: editor-provided environment
/// variables where available, otherwise no argument (the hook process cwd is
/// the project root for these tools, matching global installs). Shells that
/// don't expand the variable leave a nonexistent path, which
/// `resolve_hook_repo_root` resolves from cwd instead. Commands without the
/// argument still read the same variables through `AiTool::project_dir_envs`.
fn project_hook_root_arg(tool: AiTool) -> Option<&'static str> {
    match tool {
        AiTool::ClaudeCode => Some(CLAUDE_PROJECT_DIR_ARG),
        AiTool::Cursor => Some(CURSOR_PROJECT_DIR_ARG),
        // Codex embeds CODEX_GIT_ROOT_ARG via codex_hook_command instead.
        AiTool::Grok => Some(GROK_PROJECT_DIR_ARG),
        // The OpenCode plugin passes its runtime project directory itself.
        AiTool::Codex
        | AiTool::Copilot
        | AiTool::Antigravity
        | AiTool::Opencode
        | AiTool::Windsurf => None,
    }
}

fn user_prompt_hook_scan_command(
    tool: AiTool,
    audit: bool,
    log_blocked: bool,
    root_arg: Option<&str>,
) -> String {
    hook_scan_cli_command_with_root_arg(
        tool,
        audit,
        log_blocked,
        false,
        Some(USER_PROMPT_HOOK_FAIL_ON),
        root_arg,
    )
}

fn hook_scan_cli_command_with_root_arg(
    tool: AiTool,
    audit: bool,
    log_blocked: bool,
    post: bool,
    fail_on: Option<&str>,
    root_arg: Option<&str>,
) -> String {
    let suf_audit = if audit { " --audit" } else { "" };
    let suf_log_blocked = if log_blocked && !audit {
        " --log-blocked"
    } else {
        ""
    };
    let suf_post = if post { " --post" } else { "" };
    let suf_fail_on = fail_on
        .map(|severity| format!(" --fail-on {severity}"))
        .unwrap_or_default();
    let path_arg = root_arg.map(|arg| format!(" {arg}")).unwrap_or_default();
    format!(
        "shk scan{} --hook-mode {}{}{}{}{}",
        path_arg,
        tool.kebab_str(),
        suf_audit,
        suf_log_blocked,
        suf_post,
        suf_fail_on,
    )
}

struct HookScanCommands {
    pre: String,
    post: String,
    user_prompt: String,
}

fn hook_scan_commands(
    tool: AiTool,
    audit: bool,
    log_blocked: bool,
    root_arg: Option<&str>,
) -> HookScanCommands {
    HookScanCommands {
        pre: hook_scan_cli_command_with_root_arg(tool, audit, log_blocked, false, None, root_arg),
        post: hook_scan_cli_command_with_root_arg(tool, audit, log_blocked, true, None, root_arg),
        user_prompt: user_prompt_hook_scan_command(tool, audit, log_blocked, root_arg),
    }
}

pub fn install_ai(cwd: &Path, maybe_tool: Option<AiTool>, opts: InstallAiOptions) -> Result<()> {
    let report = install_ai_with_summaries(cwd, maybe_tool, opts)?;
    for summary in report.summaries {
        println!("{summary}");
    }
    Ok(())
}

/// What an install or configure run changed, plus tools it had to leave alone.
#[derive(Debug)]
pub struct AiHookInstallReport {
    pub summaries: Vec<String>,
    pub skipped: Vec<AiTool>,
}

/// Directory managed writes must stay inside. `None` during a dry run, which
/// only reports what it would change.
fn hook_write_base(
    tool: AiTool,
    global: bool,
    dry_run: bool,
    cwd: &Path,
) -> Result<Option<PathBuf>> {
    if dry_run {
        return Ok(None);
    }
    if !global {
        return Ok(Some(cwd.to_path_buf()));
    }
    // OpenCode's global plugin lives under the XDG config dir, which may sit
    // outside the home directory.
    if tool == AiTool::Opencode
        && let Some(config_dir) =
            absolute_xdg_config_home(std::env::var_os("XDG_CONFIG_HOME").as_deref())
    {
        fs::create_dir_all(&config_dir)
            .with_context(|| format!("create {}", config_dir.display()))?;
        return Ok(Some(config_dir));
    }
    Ok(Some(dirs::home_dir().context("home directory not found")?))
}

/// Why an all-tools run must leave this OpenCode path alone. A read error
/// counts: the file cannot be identified as shk's, and aborting would stop
/// the other tools. An explicit `--tool opencode` install does not use this
/// and still refuses to overwrite.
fn opencode_conflict_summary(path: &Path, base: Option<&Path>) -> Result<Option<String>> {
    if let Some(base) = base
        && let Err(err) = safety::ensure_write_path_within(base, path)
    {
        return Ok(Some(format!(
            "{}: {OPENCODE_SKIPPED}: {err:#}",
            path.display()
        )));
    }
    if !path.is_file() {
        return Ok(None);
    }
    match fs::read(path) {
        Ok(bytes) if is_managed_opencode_plugin(&String::from_utf8_lossy(&bytes)) => Ok(None),
        Ok(_) => Ok(Some(format!(
            "{}: {OPENCODE_SKIPPED}: not an shk-managed plugin (move it aside and rerun)",
            path.display()
        ))),
        Err(err) => Ok(Some(format!(
            "{}: {OPENCODE_SKIPPED}: {err}",
            path.display()
        ))),
    }
}

fn record_opencode_skip(
    report: &mut AiHookInstallReport,
    path: &Path,
    base: Option<&Path>,
) -> Result<bool> {
    let Some(line) = opencode_conflict_summary(path, base)? else {
        return Ok(false);
    };
    report.skipped.push(AiTool::Opencode);
    report.summaries.push(line);
    Ok(true)
}

pub fn install_ai_with_summaries(
    cwd: &Path,
    maybe_tool: Option<AiTool>,
    opts: InstallAiOptions,
) -> Result<AiHookInstallReport> {
    let tools = match maybe_tool {
        Some(tool) => vec![tool],
        None => AiTool::all().to_vec(),
    };

    println!(
        "shk hooks install-ai (global={}, audit={}, log-blocked={}, dry-run={}, apply-sandbox={})",
        opts.global, opts.audit, opts.log_blocked, opts.dry_run, opts.apply_sandbox
    );
    let cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let mut report = AiHookInstallReport {
        summaries: Vec::new(),
        skipped: Vec::new(),
    };

    for tool in tools {
        let path = resolve_ai_config_path(tool, &cwd, opts.global)?;
        let write_base = hook_write_base(tool, opts.global, opts.dry_run, &cwd)?;
        // In an all-tools install, OpenCode conflicts the user has to resolve
        // by hand are reported and skipped so the other tools still get
        // installed. Any other error still aborts.
        if maybe_tool.is_none() && tool == AiTool::Opencode {
            if record_opencode_skip(&mut report, &path, write_base.as_deref())? {
                continue;
            }
        } else if let Some(base) = &write_base {
            safety::ensure_write_path_within(base, &path)?;
        }
        let project_root = (!opts.global).then_some(cwd.as_path());
        let summary = apply_tool(&path, tool, opts, project_root)?;
        report
            .summaries
            .push(format!("{}: {}", path.display(), summary.trim()));
    }
    Ok(report)
}

pub fn configure_ai_with_summaries(
    cwd: &Path,
    opts: ConfigureAiOptions,
) -> Result<AiHookInstallReport> {
    let cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let mut report = AiHookInstallReport {
        summaries: Vec::new(),
        skipped: Vec::new(),
    };
    let install_opts = InstallAiOptions {
        audit: opts.audit,
        log_blocked: opts.log_blocked,
        dry_run: opts.dry_run,
        global: opts.global,
        fail_closed: opts.fail_closed,
        apply_deny: false,
        apply_sandbox: false,
    };
    let write_base = |tool| hook_write_base(tool, opts.global, opts.dry_run, &cwd);

    for tool in AiTool::all() {
        let path = resolve_ai_config_path(tool, &cwd, opts.global)?;
        let enabled = scan_hooks_enabled_for(&opts, tool);
        // Nothing is written for a tool that is off and has no config file, so
        // its directory must not be able to abort the other tools.
        if !enabled && !path.is_file() {
            continue;
        }
        let write_base = write_base(tool)?;
        if tool == AiTool::Opencode {
            if record_opencode_skip(&mut report, &path, write_base.as_deref())? {
                continue;
            }
        } else if let Some(base) = &write_base {
            safety::ensure_write_path_within(base, &path)?;
        }
        if enabled {
            let project_root = (!opts.global).then_some(cwd.as_path());
            let summary = apply_tool(&path, tool, install_opts, project_root)?;
            report
                .summaries
                .push(format!("{}: {}", path.display(), summary.trim()));
        } else {
            report.summaries.push(format!(
                "{}: {}",
                path.display(),
                remove_scan_hooks_for_tool(&path, tool, opts.dry_run)?.trim()
            ));
        }
    }

    let claude_path = resolve_ai_config_path(AiTool::ClaudeCode, &cwd, opts.global)?;
    if opts.claude_deny || opts.claude_sandbox || claude_path.is_file() {
        if let Some(base) = write_base(AiTool::ClaudeCode)? {
            safety::ensure_write_path_within(&base, &claude_path)?;
        }
        let claude_summary = configure_claude_safety(
            &claude_path,
            opts.dry_run,
            opts.claude_deny,
            opts.claude_sandbox,
            !opts.global,
        )?;
        report.summaries.push(format!(
            "{}: {}",
            claude_path.display(),
            claude_summary.trim()
        ));
    }

    let codex_path = resolve_ai_config_path(AiTool::Codex, &cwd, opts.global)?;
    if opts.codex_sandbox || codex_path.is_file() {
        if let Some(base) = write_base(AiTool::Codex)? {
            safety::ensure_write_path_within(&base, &codex_path)?;
        }
        let codex_summary = configure_codex_sandbox(&codex_path, opts.dry_run, opts.codex_sandbox)?;
        report.summaries.push(format!(
            "{}: {}",
            codex_path.display(),
            codex_summary.trim()
        ));
    }

    Ok(report)
}

fn apply_tool(
    path: &Path,
    tool: AiTool,
    opts: InstallAiOptions,
    project_root: Option<&Path>,
) -> Result<String> {
    let root_arg = if project_root.is_some() {
        project_hook_root_arg(tool)
    } else {
        None
    };
    // Cursor and Grok Build have no sandbox setting shk can write, so
    // `--apply-sandbox` hardens them by making their hooks fail closed.
    let fail_closed = opts.fail_closed || opts.apply_sandbox;
    match tool {
        AiTool::ClaudeCode => apply_claude(path, opts, project_root.is_some(), root_arg),
        AiTool::Cursor => apply_cursor(
            path,
            opts.audit,
            opts.log_blocked,
            opts.dry_run,
            fail_closed,
            root_arg,
        ),
        AiTool::Codex => apply_codex(
            path,
            opts.audit,
            opts.log_blocked,
            opts.dry_run,
            opts.apply_sandbox,
            !opts.global,
        ),
        AiTool::Copilot => {
            apply_copilot(path, opts.audit, opts.log_blocked, opts.dry_run, root_arg)
        }
        AiTool::Antigravity => apply_antigravity(
            path,
            opts.audit,
            opts.log_blocked,
            opts.dry_run,
            opts.apply_deny,
            root_arg,
        ),
        AiTool::Grok => apply_grok(
            path,
            opts.audit,
            opts.log_blocked,
            opts.dry_run,
            fail_closed,
            root_arg,
        ),
        AiTool::Opencode => apply_opencode(path, opts.audit, opts.log_blocked, opts.dry_run),
        AiTool::Windsurf => {
            apply_windsurf(path, opts.audit, opts.log_blocked, opts.dry_run, root_arg)
        }
    }
}

fn remove_scan_hooks_for_tool(path: &Path, tool: AiTool, dry_run: bool) -> Result<String> {
    match tool {
        AiTool::ClaudeCode => remove_claude_scan_hooks(path, dry_run),
        AiTool::Cursor => remove_cursor_scan_hooks(path, dry_run),
        AiTool::Codex => remove_codex_scan_hooks(path, dry_run),
        AiTool::Copilot => remove_copilot_scan_hooks(path, dry_run),
        AiTool::Antigravity => remove_antigravity_scan_hooks(path, dry_run),
        AiTool::Grok => remove_grok_scan_hooks(path, dry_run),
        AiTool::Opencode => remove_opencode_scan_hooks(path, dry_run),
        AiTool::Windsurf => remove_windsurf_scan_hooks(path, dry_run),
    }
}

fn save_json_formatted(path: &Path, v: &Value, dry_run: bool) -> Result<()> {
    let text = serde_json::to_string_pretty(v)? + "\n";
    if dry_run {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    crate::fs_atomic::write_atomic(path, text.as_bytes())?;
    Ok(())
}

fn load_json(path: &Path) -> Result<Value> {
    let s = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&s).with_context(|| format!("parse JSON {}", path.display()))
}

pub(crate) fn is_managed_claude_block(block: &Value) -> bool {
    block.get("_shk_managed") == Some(&json!(true))
}

/// `(audit, log_blocked)` taken from the managed Claude `PreToolUse` command.
/// `--audit` wins, matching how the command is generated. `None` when there
/// is no managed command to copy.
pub fn claude_managed_scan_flags(settings: &Path) -> Option<(bool, bool)> {
    let value = load_json(settings).ok()?;
    let command = value
        .pointer("/hooks/PreToolUse")
        .and_then(Value::as_array)?
        .iter()
        .find(|block| is_managed_claude_block(block))?
        .get("hooks")
        .and_then(Value::as_array)?
        .iter()
        .find_map(|hook| hook.get("command").and_then(Value::as_str))?;
    let audit = claude_command_is_audit(command);
    let log_blocked = !audit && command.split_whitespace().any(|arg| arg == "--log-blocked");
    Some((audit, log_blocked))
}

/// True when a managed hook command was installed with `--audit` and so never blocks.
pub(crate) fn claude_command_is_audit(command: &str) -> bool {
    command.split_whitespace().any(|arg| arg == "--audit")
}

fn push_managed_claude(root: &mut Value, key: &str, block: Value) -> Result<()> {
    let hooks = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Claude settings root must be a JSON object"))?;
    let arr_val = hooks.entry("hooks").or_insert_with(|| json!({}));
    let hooks_obj = arr_val
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks must be an object"))?;
    let list_key = hooks_obj.entry(key).or_insert_with(|| json!([]));
    let arr = list_key
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("{key} hook list must be an array"))?;
    arr.retain(|b| !is_managed_claude_block(b));
    arr.push(block);
    Ok(())
}

fn remove_managed_claude(root: &mut Value, key: &str) -> Result<usize> {
    let Some(hooks_obj) = root.get_mut("hooks").and_then(Value::as_object_mut) else {
        return Ok(0);
    };
    let Some(arr) = hooks_obj.get_mut(key).and_then(Value::as_array_mut) else {
        return Ok(0);
    };
    let before = arr.len();
    arr.retain(|b| !is_managed_claude_block(b));
    Ok(before - arr.len())
}

/// True when `content`, the text of `tool`'s hook config file, holds
/// shk-managed hooks that run the scan. JSON configs are parsed, so a file
/// reformatted after install (compact, re-indented, keys reordered) is still
/// recognized. A JSON file that does not parse falls back to the text.
///
/// The managed marker alone is not enough: a repository can ship a config
/// with the marker on a hook that runs something else, or nothing, and would
/// otherwise be reported as protected.
pub(crate) fn has_managed_hooks(tool: AiTool, content: &str) -> bool {
    let has_scan_command_text = || {
        content.contains("shk scan")
            && content.contains(&format!("--hook-mode {}", tool.kebab_str()))
    };
    let parsed = || serde_json::from_str::<Value>(content).ok();
    // A marked entry that runs the scan, or the textual fallback.
    let marked = |entries: fn(&Value) -> Vec<&Value>, is_managed: fn(&Value) -> bool| {
        parsed().map_or_else(
            || content.contains(MANAGED_MARKER_JSON) && has_scan_command_text(),
            |root| {
                entries(&root)
                    .into_iter()
                    .any(|entry| is_managed(entry) && runs_shk_scan(tool, entry))
            },
        )
    };
    match tool {
        AiTool::Codex => content.contains(MANAGED_MARKER_SH),
        AiTool::Opencode => is_managed_opencode_plugin(content),
        AiTool::ClaudeCode => marked(
            |root| hook_list_entries(root.get("hooks")).collect(),
            is_managed_claude_block,
        ),
        AiTool::Cursor => marked(
            |root| hook_list_entries(root.get("hooks")).collect(),
            is_managed_cursor_entry,
        ),
        // Antigravity maps hook names to event configurations whose blocks
        // share Claude's `_shk_managed` shape.
        AiTool::Antigravity => marked(
            |root| {
                root.as_object()
                    .into_iter()
                    .flat_map(|hooks| hooks.values())
                    .flat_map(|config| hook_list_entries(Some(config)))
                    .collect()
            },
            is_managed_claude_block,
        ),
        // Copilot, Windsurf and Grok entries are identified by their command.
        AiTool::Copilot | AiTool::Windsurf | AiTool::Grok => {
            parsed().map_or_else(has_scan_command_text, |root| runs_shk_scan(tool, &root))
        }
    }
}

/// True when a command string anywhere in `value` runs `shk scan` in `tool`'s
/// hook mode.
fn runs_shk_scan(tool: AiTool, value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, value)| {
            let command = matches!(key.as_str(), "command" | "bash" | "powershell");
            match value.as_str() {
                Some(text) if command => is_shk_scan_command(tool, text),
                _ => runs_shk_scan(tool, value),
            }
        }),
        Value::Array(items) => items.iter().any(|item| runs_shk_scan(tool, item)),
        _ => false,
    }
}

/// True for a command that is one `shk scan … --hook-mode <tool>` call and
/// nothing else: no second command chained to it, no output piped or
/// redirected away (the verdict of a blocking hook is its output), and no
/// option that prints help or the version instead of scanning.
fn is_shk_scan_command(tool: AiTool, command: &str) -> bool {
    if command.contains([';', '|', '&', '`', '<', '>', '\n']) {
        return false;
    }
    let words = command.split_whitespace().collect::<Vec<_>>();
    if words
        .iter()
        .any(|word| matches!(*word, "--help" | "-h" | "--version" | "-V"))
    {
        return false;
    }
    let program = words.first().map(|word| {
        let word = word.trim_matches(['"', '\'']);
        word.rsplit(['/', '\\']).next().unwrap_or(word)
    });
    matches!(program, Some("shk" | "shk.exe"))
        && words.get(1) == Some(&"scan")
        && words
            .windows(2)
            .any(|pair| pair[0] == "--hook-mode" && pair[1] == tool.kebab_str())
}

/// Entries of every event list in a JSON object mapping event names to arrays.
fn hook_list_entries(events: Option<&Value>) -> impl Iterator<Item = &Value> {
    events
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|events| events.values())
        .filter_map(Value::as_array)
        .flatten()
}

fn merge_claude_permissions_deny(root: &mut Value) -> Result<usize> {
    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Claude settings root must be a JSON object"))?;
    let permissions = obj.entry("permissions").or_insert_with(|| json!({}));
    let permissions_obj = permissions
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("permissions must be an object"))?;
    let deny = permissions_obj.entry("deny").or_insert_with(|| json!([]));
    let deny_arr = deny
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("permissions.deny must be an array"))?;

    let existing_exact: HashSet<String> = deny_arr
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect();
    let existing_normalized: HashSet<String> = existing_exact
        .iter()
        .map(|entry| normalize_claude_deny_entry(entry))
        .collect();

    let mut added = 0;
    let mut installed_exact = existing_exact;
    for entry in shk_integrations::claude_recommended_deny_entries() {
        if !installed_exact.contains(entry)
            && !existing_normalized.contains(&normalize_claude_deny_entry(entry))
        {
            deny_arr.push(json!(entry));
            installed_exact.insert(entry.to_string());
            added += 1;
        }
    }
    Ok(added)
}

/// Adds shk's recommended `permissions.ask` entries (approval for edits of
/// protected configuration) that are not there yet. Returns how many it
/// added.
fn merge_claude_permissions_ask(root: &mut Value) -> Result<usize> {
    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Claude settings root must be a JSON object"))?;
    let permissions = obj.entry("permissions").or_insert_with(|| json!({}));
    let ask = permissions
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("permissions must be an object"))?
        .entry("ask")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("permissions.ask must be an array"))?;
    let mut added = 0;
    for entry in shk_integrations::claude_recommended_ask_entries() {
        let present = ask
            .iter()
            .filter_map(Value::as_str)
            .any(|existing| shk_integrations::claude_deny_entry_covers(existing, entry));
        if !present {
            ask.push(json!(entry));
            added += 1;
        }
    }
    Ok(added)
}

/// Takes shk's recommended `permissions.ask` entries out again.
fn remove_claude_permissions_ask(root: &mut Value) -> usize {
    let Some(ask) = root
        .pointer_mut("/permissions/ask")
        .and_then(Value::as_array_mut)
    else {
        return 0;
    };
    let recommended = shk_integrations::claude_recommended_ask_entries();
    let before = ask.len();
    ask.retain(|entry| {
        entry
            .as_str()
            .is_none_or(|entry| !recommended.contains(&entry))
    });
    before - ask.len()
}

/// True when every shk-recommended deny entry is present, i.e. the deny
/// feature is effectively on. Mirrors the doctor check.
fn claude_deny_fully_applied(root: &Value) -> bool {
    let denies: Vec<&str> = root
        .pointer("/permissions/deny")
        .and_then(Value::as_array)
        .map(|entries| entries.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    shk_integrations::claude_recommended_deny_entries()
        .iter()
        .all(|required| {
            denies
                .iter()
                .any(|entry| shk_integrations::claude_deny_entry_covers(entry, required))
        })
}

/// True when the sandbox settings `merge_claude_sandbox` enforces are all
/// present, i.e. the sandbox feature is effectively on.
fn claude_sandbox_fully_applied(root: &Value, restrict_reads_to_project: bool) -> bool {
    let Some(sandbox) = root.get("sandbox") else {
        return false;
    };
    let flag = |key: &str| sandbox.get(key).and_then(Value::as_bool);
    let lists = |key: &str, item: &str| {
        sandbox
            .pointer(&format!("/filesystem/{key}"))
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(|existing| existing.as_str() == Some(item)))
    };
    flag("enabled") == Some(true)
        && flag("failIfUnavailable") == Some(true)
        && flag("allowUnsandboxedCommands") == Some(false)
        && (!restrict_reads_to_project || (lists("denyRead", "~/") && lists("allowRead", ".")))
}

fn remove_claude_permissions_deny(root: &mut Value) -> Result<usize> {
    let Some(deny_arr) = root
        .pointer_mut("/permissions/deny")
        .and_then(Value::as_array_mut)
    else {
        return Ok(0);
    };
    let recommended: HashSet<&'static str> = shk_integrations::claude_recommended_deny_entries()
        .iter()
        .copied()
        .collect();
    let before = deny_arr.len();
    deny_arr.retain(|entry| {
        entry
            .as_str()
            .map(|entry| !recommended.contains(entry))
            .unwrap_or(true)
    });
    Ok(before - deny_arr.len())
}

fn merge_claude_sandbox(root: &mut Value, restrict_reads_to_project: bool) -> Result<()> {
    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Claude settings root must be a JSON object"))?;
    let sandbox = obj.entry("sandbox").or_insert_with(|| json!({}));
    let sandbox_obj = sandbox
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("sandbox must be an object"))?;
    sandbox_obj.insert("enabled".into(), json!(true));
    sandbox_obj.insert("failIfUnavailable".into(), json!(true));
    sandbox_obj.insert("autoAllowBashIfSandboxed".into(), json!(true));
    sandbox_obj.insert("allowUnsandboxedCommands".into(), json!(false));

    if restrict_reads_to_project {
        let filesystem = sandbox_obj.entry("filesystem").or_insert_with(|| json!({}));
        let filesystem_obj = filesystem
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("sandbox.filesystem must be an object"))?;
        merge_json_string_array(filesystem_obj, "denyRead", &["~/"]);
        merge_json_string_array(filesystem_obj, "allowRead", &["."]);
    }
    Ok(())
}

fn remove_claude_sandbox(root: &mut Value, restricted_reads_to_project: bool) -> usize {
    let Some(obj) = root.as_object_mut() else {
        return 0;
    };
    let Some(sandbox) = obj.get_mut("sandbox").and_then(Value::as_object_mut) else {
        return 0;
    };
    let mut removed = 0;
    for key in [
        "enabled",
        "failIfUnavailable",
        "autoAllowBashIfSandboxed",
        "allowUnsandboxedCommands",
    ] {
        if sandbox.remove(key).is_some() {
            removed += 1;
        }
    }
    // Global installs never add the filesystem entries, so they are the user's.
    if restricted_reads_to_project
        && let Some(filesystem) = sandbox.get_mut("filesystem").and_then(Value::as_object_mut)
    {
        removed += remove_json_string_array_item(filesystem, "denyRead", "~/");
        removed += remove_json_string_array_item(filesystem, "allowRead", ".");
        if filesystem.is_empty() {
            sandbox.remove("filesystem");
        }
    }
    if sandbox.is_empty() {
        obj.remove("sandbox");
    }
    removed
}

fn merge_json_string_array(
    obj: &mut serde_json::Map<String, Value>,
    key: &str,
    recommended: &[&str],
) {
    let arr = obj.entry(key).or_insert_with(|| json!([]));
    if !arr.is_array() {
        *arr = json!([]);
    }
    let arr = arr.as_array_mut().expect("array initialized above");
    for item in recommended {
        if !arr.iter().any(|existing| existing.as_str() == Some(*item)) {
            arr.push(json!(item));
        }
    }
}

#[allow(dead_code)]
fn remove_json_string_array_item(
    obj: &mut serde_json::Map<String, Value>,
    key: &str,
    item: &str,
) -> usize {
    let Some(arr) = obj.get_mut(key).and_then(Value::as_array_mut) else {
        return 0;
    };
    let before = arr.len();
    arr.retain(|existing| existing.as_str() != Some(item));
    let removed = before - arr.len();
    if arr.is_empty() {
        obj.remove(key);
    }
    removed
}

/// Handler for an event that can block. Without `onFailure`, Claude Code lets
/// the action proceed when `shk` is missing or cannot start, so the session
/// loses its protection silently. `--audit` installs never block, by design.
/// Claude Code older than v2.1.295 ignores the field.
fn claude_blocking_hook(command: &str, audit: bool) -> Value {
    let mut hook = json!({ "type": "command", "command": command });
    if !audit {
        hook["onFailure"] = json!(CLAUDE_HOOK_ON_FAILURE);
    }
    hook
}

fn apply_claude(
    path: &Path,
    opts: InstallAiOptions,
    restrict_sandbox_reads_to_project: bool,
    root_arg: Option<&str>,
) -> Result<String> {
    let commands = hook_scan_commands(AiTool::ClaudeCode, opts.audit, opts.log_blocked, root_arg);

    let mut root = if path.is_file() {
        load_json(path)?
    } else {
        json!({})
    };

    let pre_block = json!({
        "_shk_managed": true,
        "matcher": CLAUDE_PRE_TOOL_USE_MATCHER,
        "hooks": [claude_blocking_hook(&commands.pre, opts.audit)]
    });
    // Post hooks stay continuity-first: the tool already ran, so there is
    // nothing left to block.
    let post_block = json!({
        "_shk_managed": true,
        "matcher": CLAUDE_POST_TOOL_USE_MATCHER,
        "hooks": [{ "type": "command", "command": commands.post }]
    });
    let user_prompt_block = json!({
        "_shk_managed": true,
        "hooks": [claude_blocking_hook(&commands.user_prompt, opts.audit)]
    });

    push_managed_claude(&mut root, "UserPromptSubmit", user_prompt_block)?;
    push_managed_claude(&mut root, "PreToolUse", pre_block)?;
    push_managed_claude(&mut root, "PostToolUse", post_block)?;
    let deny_added = if opts.apply_deny {
        merge_claude_permissions_deny(&mut root)? + merge_claude_permissions_ask(&mut root)?
    } else {
        0
    };
    if opts.apply_sandbox {
        merge_claude_sandbox(&mut root, restrict_sandbox_reads_to_project)?;
    }

    save_json_formatted(path, &root, opts.dry_run)?;
    Ok(if opts.dry_run {
        format!(
            "dry-run: would write managed UserPromptSubmit/PreToolUse/PostToolUse blocks (audit={}, logBlocked={}, applyDeny={}, applySandbox={}, denyAdded={deny_added})",
            opts.audit, opts.log_blocked, opts.apply_deny, opts.apply_sandbox,
        )
    } else {
        format!(
            "wrote managed blocks (audit={}, logBlocked={}, applyDeny={}, applySandbox={}, denyAdded={deny_added})",
            opts.audit, opts.log_blocked, opts.apply_deny, opts.apply_sandbox,
        )
    })
}

#[allow(dead_code)]
fn remove_claude_scan_hooks(path: &Path, dry_run: bool) -> Result<String> {
    if !path.is_file() {
        return Ok("no Claude settings file".to_string());
    }
    let mut root = load_json(path)?;
    let removed = remove_managed_claude(&mut root, "UserPromptSubmit")?
        + remove_managed_claude(&mut root, "PreToolUse")?
        + remove_managed_claude(&mut root, "PostToolUse")?;
    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!("dry-run: would remove {removed} managed Claude hook block(s)")
    } else {
        format!("removed {removed} managed Claude hook block(s)")
    })
}

fn configure_claude_safety(
    path: &Path,
    dry_run: bool,
    enable_deny: bool,
    enable_sandbox: bool,
    restrict_sandbox_reads_to_project: bool,
) -> Result<String> {
    if !enable_deny && !enable_sandbox && !path.is_file() {
        return Ok("no Claude settings file".to_string());
    }
    let mut root = if path.is_file() {
        load_json(path)?
    } else {
        json!({})
    };
    let original = root.clone();

    // A flag that is off only removes settings when the full recommended set
    // is present (the feature was on). Otherwise matching entries are the
    // user's own, and "off" just mirrors the current state.
    let deny_count = if enable_deny {
        merge_claude_permissions_deny(&mut root)? + merge_claude_permissions_ask(&mut root)?
    } else if claude_deny_fully_applied(&root) {
        remove_claude_permissions_deny(&mut root)? + remove_claude_permissions_ask(&mut root)
    } else {
        0
    };
    let sandbox_changed = if enable_sandbox {
        merge_claude_sandbox(&mut root, restrict_sandbox_reads_to_project)?;
        1
    } else if claude_sandbox_fully_applied(&root, restrict_sandbox_reads_to_project) {
        remove_claude_sandbox(&mut root, restrict_sandbox_reads_to_project)
    } else {
        0
    };

    if root != original || !path.is_file() {
        save_json_formatted(path, &root, dry_run)?;
    }
    Ok(if dry_run {
        format!(
            "dry-run: would sync Claude safety (denyEnabled={enable_deny}, sandboxEnabled={enable_sandbox}, denyAdded={deny_count}, sandboxChanged={sandbox_changed})"
        )
    } else {
        format!(
            "synced Claude safety (denyEnabled={enable_deny}, sandboxEnabled={enable_sandbox}, denyAdded={deny_count}, sandboxChanged={sandbox_changed})"
        )
    })
}

fn is_managed_cursor_entry(entry: &Value) -> bool {
    entry.get("_shk_managed") == Some(&json!(true))
}

fn apply_cursor(
    path: &Path,
    audit: bool,
    log_blocked: bool,
    dry_run: bool,
    fail_closed: bool,
    root_arg: Option<&str>,
) -> Result<String> {
    // `preToolUse` covers the agent's file edits (Write, Delete), which no
    // `before*` event sees. It answers allow or deny only: an `ask` there
    // runs the call unconfirmed.
    const PRE_KEYS: &[&str] = &[
        "preToolUse",
        "beforeReadFile",
        "beforeShellExecution",
        "beforeMCPExecution",
    ];
    // Observational events: Cursor ignores hook responses here, matching shk's
    // non-blocking `--post` semantics (always exit 0).
    const POST_KEYS: &[&str] = &["afterShellExecution", "afterMCPExecution"];

    let commands = hook_scan_commands(AiTool::Cursor, audit, log_blocked, root_arg);
    let entry = json!({
        "command": commands.pre,
        "timeout": HOOK_CLI_TIMEOUT_SEC,
        "failClosed": fail_closed,
        "_shk_managed": true
    });
    let post_entry = json!({
        "command": commands.post,
        "timeout": HOOK_CLI_TIMEOUT_SEC,
        "_shk_managed": true
    });
    let prompt_entry = json!({
        "command": commands.user_prompt,
        "timeout": HOOK_CLI_TIMEOUT_SEC,
        "failClosed": fail_closed,
        "_shk_managed": true
    });

    let mut root = if path.is_file() {
        load_json(path)?
    } else {
        json!({
            "version": 1,
            "hooks": {}
        })
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Cursor hooks root must be an object"))?;
    root_obj.entry("version").or_insert(json!(1));
    let hooks = root_obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks must be an object"))?;

    let managed: &[(&[&str], &Value)] = &[
        (PRE_KEYS, &entry),
        (POST_KEYS, &post_entry),
        (&["beforeSubmitPrompt"], &prompt_entry),
    ];
    for (keys, managed_entry) in managed {
        for k in *keys {
            let arr_val = hooks.entry((*k).to_string()).or_insert_with(|| json!([]));
            let arr = arr_val
                .as_array_mut()
                .ok_or_else(|| anyhow::anyhow!("{k} hook list must be an array"))?;
            arr.retain(|e| !is_managed_cursor_entry(e));
            arr.push((*managed_entry).clone());
        }
    }

    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!(
            "dry-run: would write managed before*/after* hooks (audit={audit}, logBlocked={log_blocked}, failClosed={fail_closed})"
        )
    } else {
        format!(
            "wrote managed before*/after* hooks (audit={audit}, logBlocked={log_blocked}, failClosed={fail_closed})"
        )
    })
}

#[allow(dead_code)]
fn remove_cursor_scan_hooks(path: &Path, dry_run: bool) -> Result<String> {
    const KEYS: &[&str] = &[
        "preToolUse",
        "beforeReadFile",
        "beforeShellExecution",
        "beforeMCPExecution",
        "afterShellExecution",
        "afterMCPExecution",
        "beforeSubmitPrompt",
    ];
    if !path.is_file() {
        return Ok("no Cursor hooks file".to_string());
    }
    let mut root = load_json(path)?;
    let hooks = root
        .get_mut("hooks")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("hooks must be an object"))?;
    let mut removed = 0;
    for key in KEYS {
        if let Some(arr) = hooks.get_mut(*key).and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|e| !is_managed_cursor_entry(e));
            removed += before - arr.len();
        }
    }
    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!("dry-run: would remove {removed} managed Cursor hook entry(s)")
    } else {
        format!("removed {removed} managed Cursor hook entry(s)")
    })
}

fn is_managed_copilot_entry(entry: &Value) -> bool {
    entry
        .get("_shk_managed")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || ["command", "bash", "powershell"].iter().any(|key| {
            entry
                .get(*key)
                .and_then(Value::as_str)
                .is_some_and(|cmd| cmd.contains("shk scan") && cmd.contains("--hook-mode copilot"))
        })
}

fn copilot_command_entry(command: String) -> Value {
    json!({
        "type": "command",
        "command": command,
        "cwd": ".",
        "timeoutSec": HOOK_CLI_TIMEOUT_SEC
    })
}

fn apply_copilot(
    path: &Path,
    audit: bool,
    log_blocked: bool,
    dry_run: bool,
    root_arg: Option<&str>,
) -> Result<String> {
    const PRE_KEYS: &[&str] = &["preToolUse", "PermissionRequest"];
    const POST_KEYS: &[&str] = &["postToolUse", "postToolUseFailure"];

    let commands = hook_scan_commands(AiTool::Copilot, audit, log_blocked, root_arg);
    let pre = copilot_command_entry(commands.pre);
    let post = copilot_command_entry(commands.post);
    let prompt = copilot_command_entry(commands.user_prompt);

    let mut root = if path.is_file() {
        load_json(path)?
    } else {
        json!({
            "version": 1,
            "hooks": {}
        })
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Copilot hooks root must be a JSON object"))?;
    root_obj.entry("version").or_insert(json!(1));
    let hooks = root_obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks must be an object"))?;

    for (keys, entry) in [
        (PRE_KEYS, &pre),
        (POST_KEYS, &post),
        (&["UserPromptSubmit"][..], &prompt),
    ] {
        for key in keys {
            let arr_val = hooks.entry((*key).to_string()).or_insert_with(|| json!([]));
            let arr = arr_val
                .as_array_mut()
                .ok_or_else(|| anyhow::anyhow!("{key} hook list must be an array"))?;
            arr.retain(|existing| !is_managed_copilot_entry(existing));
            arr.push(entry.clone());
        }
    }

    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!(
            "dry-run: would write managed preToolUse/permissionRequest/postToolUse/userPromptSubmitted hooks (audit={audit}, logBlocked={log_blocked})"
        )
    } else {
        format!(
            "wrote managed preToolUse/permissionRequest/postToolUse/userPromptSubmitted hooks (audit={audit}, logBlocked={log_blocked})"
        )
    })
}

#[allow(dead_code)]
fn remove_copilot_scan_hooks(path: &Path, dry_run: bool) -> Result<String> {
    const KEYS: &[&str] = &[
        "preToolUse",
        "permissionRequest",
        "PermissionRequest",
        "postToolUse",
        "postToolUseFailure",
        "userPromptSubmitted",
        "UserPromptSubmit",
    ];
    if !path.is_file() {
        return Ok("no Copilot hooks file".to_string());
    }
    let mut root = load_json(path)?;
    let hooks = root
        .get_mut("hooks")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("hooks must be an object"))?;
    let mut removed = 0;
    for key in KEYS {
        if let Some(arr) = hooks.get_mut(*key).and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|entry| !is_managed_copilot_entry(entry));
            removed += before - arr.len();
        }
    }
    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!("dry-run: would remove {removed} managed Copilot hook entry(s)")
    } else {
        format!("removed {removed} managed Copilot hook entry(s)")
    })
}

/// Top-level key shk owns inside Antigravity's `hooks.json`
/// (the file maps hook names to event configurations).
const ANTIGRAVITY_HOOK_NAME: &str = "shk-security";
/// Match every Antigravity tool. Most tool payloads carry paths, prompts,
/// permission targets, or command-like inputs, and future tools should default
/// to being protected.
const ANTIGRAVITY_TOOL_MATCHER: &str = ".*";

fn antigravity_command_hook(command: String) -> Value {
    json!({
        "_shk_managed": true,
        "matcher": ANTIGRAVITY_TOOL_MATCHER,
        "hooks": [{
            "type": "command",
            "command": command,
            "timeout": HOOK_CLI_TIMEOUT_SEC
        }]
    })
}

fn apply_antigravity(
    path: &Path,
    audit: bool,
    log_blocked: bool,
    dry_run: bool,
    apply_deny: bool,
    root_arg: Option<&str>,
) -> Result<String> {
    let commands = hook_scan_commands(AiTool::Antigravity, audit, log_blocked, root_arg);

    let mut root = if path.is_file() {
        load_json(path)?
    } else {
        json!({})
    };
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Antigravity hooks.json root must be a JSON object"))?;

    // Antigravity PostToolUse payloads carry no tool output, but they do carry
    // runtime errors and support a schema-valid `{}` response for audit-only
    // post scans.
    root_obj.insert(
        ANTIGRAVITY_HOOK_NAME.to_string(),
        json!({
            "PreToolUse": [antigravity_command_hook(commands.pre)],
            "PostToolUse": [antigravity_command_hook(commands.post)]
        }),
    );

    save_json_formatted(path, &root, dry_run)?;

    if apply_deny {
        // Antigravity's Allow/Ask/Deny permission lists live in its settings UI
        // and internal per-project config; there is no documented project file
        // shk could merge into, so print copy-paste guidance instead.
        print_antigravity_deny_guidance();
    }

    Ok(if dry_run {
        format!(
            "dry-run: would write managed `{ANTIGRAVITY_HOOK_NAME}` PreToolUse/PostToolUse hooks (audit={audit}, logBlocked={log_blocked})"
        )
    } else {
        format!(
            "wrote managed `{ANTIGRAVITY_HOOK_NAME}` PreToolUse/PostToolUse hooks (audit={audit}, logBlocked={log_blocked})"
        )
    })
}

fn print_antigravity_deny_guidance() {
    println!(
        "Antigravity permissions cannot be written programmatically (managed in the Antigravity settings UI)."
    );
    println!(
        "Recommended Deny list entries - add them via Antigravity settings > Permissions (Deny > Ask > Allow precedence):"
    );
    for entry in shk_integrations::antigravity_recommended_deny_entries() {
        println!("  {entry}");
    }
}

#[allow(dead_code)]
fn remove_antigravity_scan_hooks(path: &Path, dry_run: bool) -> Result<String> {
    if !path.is_file() {
        return Ok("no Antigravity hooks file".to_string());
    }
    let mut root = load_json(path)?;
    let removed = root
        .as_object_mut()
        .map(|obj| usize::from(obj.remove(ANTIGRAVITY_HOOK_NAME).is_some()))
        .unwrap_or(0);
    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!("dry-run: would remove {removed} managed Antigravity hook entry(s)")
    } else {
        format!("removed {removed} managed Antigravity hook entry(s)")
    })
}

/// Cascade (Windsurf) hook events shk owns inside `hooks.json`.
/// Blocking pre-hooks scan inbound content (reads, writes, commands, MCP args);
/// observational post-hooks (always exit 0) scan tool output. Cascade runs each
/// command via `bash -c` with the workspace root as the working directory, so
/// `shk scan` (no path) is correct.
const WINDSURF_PRE_KEYS: &[&str] = &[
    "pre_read_code",
    "pre_write_code",
    "pre_run_command",
    "pre_mcp_tool_use",
];
const WINDSURF_POST_KEYS: &[&str] = &["post_run_command", "post_mcp_tool_use"];
const WINDSURF_PROMPT_KEY: &str = "pre_user_prompt";

/// Cascade ignores extra config keys, so managed entries are identified by the
/// `shk scan ... --hook-mode windsurf` command string (no `_shk_managed` marker
/// is injected, keeping the file schema-clean).
fn is_managed_windsurf_entry(entry: &Value) -> bool {
    ["command", "powershell"].iter().any(|key| {
        entry
            .get(*key)
            .and_then(Value::as_str)
            .is_some_and(|cmd| cmd.contains("shk scan") && cmd.contains("--hook-mode windsurf"))
    })
}

fn windsurf_command_entry(command: String) -> Value {
    json!({
        "command": command,
        "show_output": true
    })
}

fn apply_windsurf(
    path: &Path,
    audit: bool,
    log_blocked: bool,
    dry_run: bool,
    root_arg: Option<&str>,
) -> Result<String> {
    let commands = hook_scan_commands(AiTool::Windsurf, audit, log_blocked, root_arg);
    let pre = windsurf_command_entry(commands.pre);
    let post = windsurf_command_entry(commands.post);
    let prompt = windsurf_command_entry(commands.user_prompt);

    let mut root = if path.is_file() {
        load_json(path)?
    } else {
        json!({ "hooks": {} })
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Windsurf hooks.json root must be a JSON object"))?;
    let hooks = root_obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks must be an object"))?;

    for (keys, entry) in [
        (WINDSURF_PRE_KEYS, &pre),
        (WINDSURF_POST_KEYS, &post),
        (&[WINDSURF_PROMPT_KEY][..], &prompt),
    ] {
        for key in keys {
            let arr_val = hooks.entry((*key).to_string()).or_insert_with(|| json!([]));
            let arr = arr_val
                .as_array_mut()
                .ok_or_else(|| anyhow::anyhow!("{key} hook list must be an array"))?;
            arr.retain(|existing| !is_managed_windsurf_entry(existing));
            arr.push(entry.clone());
        }
    }

    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!(
            "dry-run: would write managed pre_*/post_* Cascade hooks (audit={audit}, logBlocked={log_blocked})"
        )
    } else {
        format!(
            "wrote managed pre_*/post_* Cascade hooks (audit={audit}, logBlocked={log_blocked})"
        )
    })
}

#[allow(dead_code)]
fn remove_windsurf_scan_hooks(path: &Path, dry_run: bool) -> Result<String> {
    if !path.is_file() {
        return Ok("no Windsurf hooks file".to_string());
    }
    let mut root = load_json(path)?;
    let mut removed = 0;
    if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        for arr in hooks.values_mut().filter_map(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|entry| !is_managed_windsurf_entry(entry));
            removed += before - arr.len();
        }
    }
    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!("dry-run: would remove {removed} managed Windsurf hook entry(s)")
    } else {
        format!("removed {removed} managed Windsurf hook entry(s)")
    })
}

const GROK_HOOK_EVENTS: &[&str] = &["UserPromptSubmit", "PreToolUse", "PostToolUse"];

fn grok_command_is_managed(command: &str) -> bool {
    command.contains("shk scan") && command.contains("--hook-mode grok")
}

const GROK_PROJECT_ROOT_DRIFT: &str = ".grok/hooks/shk-security.json has a shk-managed command that still scans `${CLAUDE_PROJECT_DIR:-.}` without `GROK_WORKSPACE_ROOT` (older install or hand edit), so the scan root can follow the working directory instead of the Grok workspace; rerun `shk hooks install-ai --tool grok` (with `--audit`, `--log-blocked`, or `--fail-closed` if the hooks were installed that way)";

/// Advisory when a managed project Grok command predates `GROK_WORKSPACE_ROOT`.
/// `failClosed` is ignored here: it is a documented handler field.
/// Global installs omit the path argument and are not drift. A missing or
/// unreadable file is not drift; doctor only reads this project path.
pub fn grok_project_root_drift(root: &Path) -> Option<&'static str> {
    let text = fs::read_to_string(root.join(".grok/hooks/shk-security.json")).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let groups = value.get("hooks")?.as_object()?;
    let mut saw_stale = false;
    for event_groups in groups.values() {
        let Some(event_groups) = event_groups.as_array() else {
            continue;
        };
        for group in event_groups {
            let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
                continue;
            };
            for handler in handlers {
                let Some(command) = handler.get("command").and_then(Value::as_str) else {
                    continue;
                };
                if !grok_command_is_managed(command) {
                    continue;
                }
                let uses_workspace_root = command.contains("GROK_WORKSPACE_ROOT");
                let uses_legacy_only =
                    command.contains("${CLAUDE_PROJECT_DIR:-.}") && !uses_workspace_root;
                if uses_legacy_only {
                    saw_stale = true;
                }
            }
        }
    }
    saw_stale.then_some(GROK_PROJECT_ROOT_DRIFT)
}

/// Drops managed handlers from every matcher group of one event, then drops
/// the groups that became empty as a result. User handlers sharing a group with
/// a managed handler are kept, and pre-existing empty groups are left alone.
/// Returns how many handlers were removed.
fn strip_managed_grok_handlers(groups: &mut Vec<Value>) -> usize {
    let mut removed = 0;
    groups.retain_mut(|group| {
        let Some(hooks) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = hooks.len();
        hooks.retain(|handler| {
            !handler
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(grok_command_is_managed)
        });
        let stripped = before - hooks.len();
        removed += stripped;
        stripped == 0 || !hooks.is_empty()
    });
    removed
}

/// `failClosed` makes a timeout, crash, or unreadable output deny the action.
/// Grok honors it only on `PreToolUse` and `UserPromptSubmit` (it ignores and
/// logs it elsewhere), so callers pass `false` for other events and the key is
/// left out rather than written as `false`.
fn grok_handler(command: String, fail_closed: bool) -> Value {
    let mut handler = json!({
        "type": "command",
        "command": command,
        "timeout": HOOK_CLI_TIMEOUT_SEC
    });
    if fail_closed {
        handler["failClosed"] = json!(true);
    }
    handler
}

/// Grok reads every `*.json` file under `.grok/hooks/`. The hooks reference
/// documents `failClosed` and does not reject the file for that key; it honors
/// the key on `PreToolUse` and `UserPromptSubmit` and ignores it, with a log,
/// on every other event. Other undocumented handler fields stay omitted: a
/// handler Grok cannot load does not run, and an unrun hook fails open.
/// Managed handlers are the ones whose command contains `--hook-mode grok`.
/// An omitted matcher matches every tool, including MCP tools named
/// `server__tool`. The explicit timeout avoids Grok's 5-second `PreToolUse`
/// default, which fails open. With `fail_closed`, the blocking events also
/// deny when `shk` fails to run.
fn apply_grok(
    path: &Path,
    audit: bool,
    log_blocked: bool,
    dry_run: bool,
    fail_closed: bool,
    root_arg: Option<&str>,
) -> Result<String> {
    let commands = hook_scan_commands(AiTool::Grok, audit, log_blocked, root_arg);
    let mut root = if path.is_file() {
        load_json(path)?
    } else {
        json!({ "hooks": {} })
    };
    for (event, command, can_fail_closed) in [
        ("UserPromptSubmit", commands.user_prompt, true),
        ("PreToolUse", commands.pre, true),
        ("PostToolUse", commands.post, false),
    ] {
        let handler = grok_handler(command, fail_closed && can_fail_closed);
        push_grok_group(&mut root, event, handler)?;
    }
    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!(
            "dry-run: would write managed UserPromptSubmit/PreToolUse/PostToolUse hooks (audit={audit}, logBlocked={log_blocked}, failClosed={fail_closed})"
        )
    } else {
        format!(
            "wrote managed UserPromptSubmit/PreToolUse/PostToolUse hooks (audit={audit}, logBlocked={log_blocked}, failClosed={fail_closed})"
        )
    })
}

fn push_grok_group(root: &mut Value, event: &str, handler: Value) -> Result<()> {
    let hooks = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Grok hooks root must be a JSON object"))?
        .entry("hooks")
        .or_insert_with(|| json!({}));
    let hooks = hooks
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("hooks must be an object"))?;
    let groups = hooks
        .entry(event)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("{event} hook list must be an array"))?;
    strip_managed_grok_handlers(groups);
    groups.push(json!({ "hooks": [handler] }));
    Ok(())
}

fn remove_grok_scan_hooks(path: &Path, dry_run: bool) -> Result<String> {
    if !path.is_file() {
        return Ok("no Grok hooks file".to_string());
    }
    let mut root = load_json(path)?;
    let mut removed = 0;
    if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        for event in GROK_HOOK_EVENTS {
            let Some(groups) = hooks.get_mut(*event).and_then(Value::as_array_mut) else {
                continue;
            };
            let stripped = strip_managed_grok_handlers(groups);
            removed += stripped;
            if stripped > 0 && groups.is_empty() {
                hooks.remove(*event);
            }
        }
    }
    save_json_formatted(path, &root, dry_run)?;
    Ok(if dry_run {
        format!("dry-run: would remove {removed} managed Grok hook handler(s)")
    } else {
        format!("removed {removed} managed Grok hook handler(s)")
    })
}

/// OpenCode auto-discovers `.js` files under `.opencode/plugins/` (project)
/// and `$XDG_CONFIG_HOME/opencode/plugins/` (global, default
/// `~/.config/opencode/plugins/`); no `opencode.json` edit is needed. The
/// whole file is owned by shk, like the Copilot and Grok hook files: install
/// writes it, re-install overwrites it, remove deletes it. A file at this
/// path without the managed header is never touched.
const OPENCODE_PLUGIN_REL_PATH: &str = ".opencode/plugins/shk-security.js";
const OPENCODE_PLUGIN_TEMPLATE: &str = include_str!("opencode_plugin.js");
const OPENCODE_MANAGED_HEADER: &str = "// shk-managed:";
/// Summary prefix for an OpenCode install skipped over a conflict the user has
/// to resolve; the desktop surfaces it in its result message.
pub(crate) const OPENCODE_SKIPPED: &str = "skipped OpenCode";

/// OpenCode resolves its global config directory with `xdg-basedir`, so an
/// absolute `XDG_CONFIG_HOME` moves it on every platform. Installing under
/// `~/.config` regardless would leave a plugin OpenCode never loads.
fn opencode_global_plugin_path(home: &Path, xdg_config_home: Option<&std::ffi::OsStr>) -> PathBuf {
    let config_dir =
        absolute_xdg_config_home(xdg_config_home).unwrap_or_else(|| home.join(".config"));
    config_dir
        .join("opencode")
        .join("plugins")
        .join("shk-security.js")
}

fn absolute_xdg_config_home(xdg_config_home: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    xdg_config_home
        .map(Path::new)
        .filter(|dir| dir.is_absolute())
        .map(Path::to_path_buf)
}

fn render_opencode_plugin(audit: bool, log_blocked: bool) -> String {
    let js_bool = |value: bool| if value { "true" } else { "false" };
    OPENCODE_PLUGIN_TEMPLATE
        .replace("__SHK_AUDIT__", js_bool(audit))
        .replace("__SHK_LOG_BLOCKED__", js_bool(log_blocked && !audit))
        .replace(
            "__SHK_PROMPT_FAIL_ON__",
            &Value::from(USER_PROMPT_HOOK_FAIL_ON).to_string(),
        )
}

/// Every file `render_opencode_plugin` can produce; `--audit` wins over
/// `--log-blocked`, so there are three.
fn opencode_plugin_renderings() -> [String; 3] {
    [
        render_opencode_plugin(false, false),
        render_opencode_plugin(false, true),
        render_opencode_plugin(true, false),
    ]
}

pub(crate) fn is_managed_opencode_plugin(content: &str) -> bool {
    content.starts_with(OPENCODE_MANAGED_HEADER)
}

/// True when `content` is exactly what this shk release installs. Git
/// checkouts with `core.autocrlf` rewrite line endings; that alone is not a
/// difference.
fn is_current_opencode_plugin(content: &str) -> bool {
    opencode_plugin_renderings().contains(&content.replace("\r\n", "\n"))
}

fn opencode_template_version() -> &'static str {
    OPENCODE_PLUGIN_TEMPLATE
        .lines()
        .find_map(|line| line.strip_prefix("// shk-template: "))
        .map(str::trim)
        .unwrap_or("?")
}

/// A file at the managed path without the managed header belongs to the user.
fn is_unmanaged_opencode_plugin(path: &Path) -> Result<bool> {
    if !path.is_file() {
        return Ok(false);
    }
    let existing = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(!is_managed_opencode_plugin(&String::from_utf8_lossy(
        &existing,
    )))
}

fn apply_opencode(path: &Path, audit: bool, log_blocked: bool, dry_run: bool) -> Result<String> {
    if is_unmanaged_opencode_plugin(path)? {
        bail!(
            "refusing to overwrite {}: it is not an shk-managed OpenCode plugin (move it aside and rerun)",
            path.display()
        );
    }
    let rendered = render_opencode_plugin(audit, log_blocked);
    let unchanged = fs::read(path).is_ok_and(|existing| existing == rendered.as_bytes());
    if !dry_run && !unchanged {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        crate::fs_atomic::write_atomic(path, rendered.as_bytes())?;
    }
    Ok(format!(
        "{}managed OpenCode plugin (template={}, audit={audit}, logBlocked={})",
        if dry_run && unchanged {
            "dry-run: unchanged "
        } else if unchanged {
            "unchanged "
        } else if dry_run {
            "dry-run: would write "
        } else {
            "wrote "
        },
        opencode_template_version(),
        log_blocked && !audit
    ))
}

/// Leaves a file without the managed header in place (reported, not an
/// error) so disabling OpenCode never aborts configuring the other tools.
fn remove_opencode_scan_hooks(path: &Path, dry_run: bool) -> Result<String> {
    if !path.is_file() {
        return Ok("no OpenCode plugin file".to_string());
    }
    // Unreadable files stay: deleting something shk cannot identify as its own
    // would be worse, and the error must not abort the other tools.
    let existing = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => return Ok(format!("left OpenCode plugin untouched: {err}")),
    };
    if !is_managed_opencode_plugin(&String::from_utf8_lossy(&existing)) {
        return Ok("left unmanaged OpenCode plugin untouched".to_string());
    }
    if !dry_run {
        fs::remove_file(path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(if dry_run {
        "dry-run: would remove managed OpenCode plugin".to_string()
    } else {
        "removed managed OpenCode plugin".to_string()
    })
}

/// Returns a warning when the project's managed OpenCode plugin differs from
/// the embedded template (hand edits, tampering, or an older shk release).
/// The plugin is executable code committed to the repository, so drift is
/// worth surfacing even though the hook logic itself lives in shk.
pub fn opencode_plugin_drift(root: &Path) -> Option<String> {
    let bytes = fs::read(root.join(OPENCODE_PLUGIN_REL_PATH)).ok()?;
    // Invalid UTF-8 is drift: the lossy decode never matches.
    let content = String::from_utf8_lossy(&bytes);
    if !is_managed_opencode_plugin(&content) {
        return Some(format!(
            "{OPENCODE_PLUGIN_REL_PATH} exists but is not shk-managed; `shk hooks install-ai --tool opencode` will not overwrite it"
        ));
    }
    (!is_current_opencode_plugin(&content)).then(|| {
        format!(
            "{OPENCODE_PLUGIN_REL_PATH} differs from the shk template (modified or stale); rerun `shk hooks install-ai --tool opencode`"
        )
    })
}

fn codex_root_arg(use_git_root_path: bool) -> Option<&'static str> {
    use_git_root_path.then_some(CODEX_GIT_ROOT_ARG)
}

fn codex_hook_command(
    audit: bool,
    log_blocked: bool,
    post: bool,
    use_git_root_path: bool,
    fail_on: Option<&str>,
) -> String {
    hook_scan_cli_command_with_root_arg(
        AiTool::Codex,
        audit,
        log_blocked,
        post,
        fail_on,
        codex_root_arg(use_git_root_path),
    )
}

fn codex_inline_hook(
    event: &str,
    command: &str,
    status_message: &str,
    include_matcher: bool,
) -> String {
    let matcher = if include_matcher {
        "matcher = \".*\"\n"
    } else {
        ""
    };
    format!(
        "[[hooks.{event}]]
{matcher}\
timeout = {HOOK_CLI_TIMEOUT_SEC}

[[hooks.{event}.hooks]]
type = \"command\"
command = '{command}'
statusMessage = \"{status_message}\"
"
    )
}

fn codex_managed_block(
    audit_pre: bool,
    log_blocked: bool,
    audit_post: bool,
    use_git_root_path: bool,
) -> String {
    let root_arg = codex_root_arg(use_git_root_path);
    let pre = codex_hook_command(audit_pre, log_blocked, false, use_git_root_path, None);
    let user_prompt =
        user_prompt_hook_scan_command(AiTool::Codex, audit_pre, log_blocked, root_arg);
    let post = codex_hook_command(audit_post, log_blocked, true, use_git_root_path, None);
    let hooks = [
        (
            "PreToolUse",
            pre.as_str(),
            "shk: scanning for secrets...",
            true,
        ),
        (
            "PermissionRequest",
            pre.as_str(),
            "shk: checking approval request...",
            true,
        ),
        (
            "UserPromptSubmit",
            user_prompt.as_str(),
            "shk: scanning submitted prompt...",
            false,
        ),
        (
            "PostToolUse",
            post.as_str(),
            "shk: scanning tool output...",
            true,
        ),
    ];
    let body = hooks
        .into_iter()
        .map(|(event, command, status_message, include_matcher)| {
            codex_inline_hook(event, command, status_message, include_matcher)
        })
        .collect::<String>();
    format!("{CODEX_MANAGED_START}\n{body}{CODEX_MANAGED_END}\n")
}

const CODEX_MANAGED_START: &str = "# shk-managed-start";
const CODEX_MANAGED_END: &str = "# shk-managed-end";

fn codex_managed_block_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)# shk-managed-start.*?# shk-managed-end\s*")
            .expect("valid codex managed-block regex")
    })
}

/// `[features]`, allowing inner/trailing whitespace and a trailing comment.
fn is_codex_features_header(line: &str) -> bool {
    let Some(rest) = line.trim_start().strip_prefix('[') else {
        return false;
    };
    let Some((name, tail)) = rest.split_once(']') else {
        return false;
    };
    let tail = tail.trim();
    name.trim() == "features" && (tail.is_empty() || tail.starts_with('#'))
}

fn ensure_codex_features_prefix(content: &str) -> String {
    let mut lines: Vec<String> = content.lines().map(ToOwned::to_owned).collect();

    // The managed block is replaced and removed wholesale, so `[features]`
    // (which users extend) must end before it and never be created inside it.
    let ends_section =
        |line: &String| line.trim_start().starts_with('[') || line.trim() == CODEX_MANAGED_START;

    if let Some(features_idx) = lines.iter().position(|line| is_codex_features_header(line)) {
        let section_end = lines
            .iter()
            .enumerate()
            .skip(features_idx + 1)
            .find(|(_, line)| ends_section(line))
            .map(|(idx, _)| idx)
            .unwrap_or(lines.len());

        let mut hooks_idx = None;
        let mut legacy_idxs = Vec::new();
        for (idx, line) in lines
            .iter()
            .enumerate()
            .take(section_end)
            .skip(features_idx + 1)
        {
            let Some((key, _)) = line.trim().split_once('=') else {
                continue;
            };
            match key.trim() {
                HOOKS_FEATURE_KEY => hooks_idx = Some(idx),
                LEGACY_HOOKS_FEATURE_KEY => legacy_idxs.push(idx),
                _ => {}
            }
        }

        let canonical_idx = hooks_idx.or_else(|| {
            if legacy_idxs.is_empty() {
                None
            } else {
                Some(legacy_idxs.remove(0))
            }
        });
        if let Some(idx) = canonical_idx {
            lines[idx] = format!("{HOOKS_FEATURE_KEY} = true");
        } else {
            let insert_at = (features_idx + 1..section_end)
                .rfind(|&idx| !lines[idx].trim().is_empty())
                .map_or(features_idx + 1, |idx| idx + 1);
            lines.insert(insert_at, format!("{HOOKS_FEATURE_KEY} = true"));
        }
        for idx in legacy_idxs.into_iter().rev() {
            lines.remove(idx);
        }
        return finish_text_lines(lines, content.ends_with('\n'));
    }

    let insert_at = lines.iter().position(ends_section).unwrap_or(lines.len());
    let block = [
        "[features]".to_string(),
        format!("{HOOKS_FEATURE_KEY} = true"),
    ];
    if insert_at == 0 {
        lines.splice(0..0, block);
        lines.insert(2, String::new());
    } else if insert_at == lines.len() {
        if !lines.is_empty() && !lines.last().is_some_and(|line| line.is_empty()) {
            lines.push(String::new());
        }
        lines.extend(block);
    } else {
        if !lines[insert_at - 1].is_empty() {
            lines.insert(insert_at, String::new());
        }
        lines.splice(insert_at..insert_at, block);
        lines.insert(insert_at + 2, String::new());
    }
    finish_text_lines(lines, true)
}

/// Older releases wrote `[features]` inside the managed block. Moves that
/// table (with anything the user added to it) in front of the block so that
/// replacing or removing the block keeps it.
fn hoist_codex_features_out_of_managed_block(content: &str) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let Some(start) = lines
        .iter()
        .position(|line| line.trim() == CODEX_MANAGED_START)
    else {
        return content.to_string();
    };
    let Some(end) = (start + 1..lines.len()).find(|&idx| lines[idx].trim() == CODEX_MANAGED_END)
    else {
        return content.to_string();
    };
    let Some(features) = (start + 1..end).find(|&idx| is_codex_features_header(lines[idx])) else {
        return content.to_string();
    };
    let section_end = (features + 1..end)
        .find(|&idx| lines[idx].trim_start().starts_with('['))
        .unwrap_or(end);
    let section_len = lines[features..section_end]
        .iter()
        .rposition(|line| !line.trim().is_empty())
        .map_or(1, |idx| idx + 1);

    let mut output: Vec<String> = Vec::with_capacity(lines.len() + 1);
    let mut push = |range: &[&str]| output.extend(range.iter().map(|line| (*line).to_string()));
    push(&lines[..start]);
    push(&lines[features..features + section_len]);
    push(&[""]);
    push(&lines[start..features]);
    push(&lines[section_end..]);
    finish_text_lines(output, content.ends_with('\n'))
}

fn finish_text_lines(lines: Vec<String>, trailing_newline: bool) -> String {
    let mut output = lines.join("\n");
    if trailing_newline && !output.ends_with('\n') {
        output.push('\n');
    }
    output
}

/// True when the text has line endings and every one of them is CRLF. A file
/// with mixed endings is edited as-is instead of being converted wholesale.
fn uses_only_crlf(text: &str) -> bool {
    let crlf = text.matches("\r\n").count();
    crlf > 0 && crlf == text.matches('\n').count()
}

fn apply_codex(
    path: &Path,
    audit: bool,
    log_blocked: bool,
    dry_run: bool,
    apply_sandbox: bool,
    use_git_root_path: bool,
) -> Result<String> {
    let block = codex_managed_block(audit, log_blocked, audit, use_git_root_path);
    let re = codex_managed_block_regex();

    let prev = if path.is_file() {
        Some(fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?)
    } else {
        None
    };

    // Edit with LF endings and restore CRLF afterwards if the file used it.
    let crlf = prev.as_deref().is_some_and(uses_only_crlf);
    let mut new_body = if let Some(s) = prev {
        let s = if crlf { s.replace("\r\n", "\n") } else { s };
        let mut s = hoist_codex_features_out_of_managed_block(&s);
        let replaced = if re.is_match(&s) {
            re.replace(&s, format!("{block}\n")).to_string()
        } else {
            if !s.trim().is_empty() && !s.ends_with('\n') {
                s.push('\n');
            }
            if !s.ends_with('\n') {
                s.push('\n');
            }
            format!("{s}{block}\n")
        };
        ensure_codex_features_prefix(&replaced)
    } else {
        ensure_codex_features_prefix(&(block.clone() + "\n"))
    };
    if apply_sandbox {
        new_body = ensure_codex_sandbox_settings(&new_body);
    }
    if crlf {
        new_body = new_body.replace('\n', "\r\n");
    }

    if dry_run {
        return Ok(format!(
            "dry-run: would write hooks feature + managed block len={} (applySandbox={apply_sandbox})",
            new_body.lines().count(),
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    crate::fs_atomic::write_atomic(path, new_body.as_bytes())?;
    Ok(format!(
        "wrote .codex/config.toml hooks block (applySandbox={apply_sandbox})"
    ))
}

#[allow(dead_code)]
fn remove_codex_scan_hooks(path: &Path, dry_run: bool) -> Result<String> {
    if !path.is_file() {
        return Ok("no Codex config file".to_string());
    }
    let existing = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let re = codex_managed_block_regex();
    let crlf = uses_only_crlf(&existing);
    let normalized = if crlf {
        existing.replace("\r\n", "\n")
    } else {
        existing.clone()
    };
    // Without a managed block there is nothing to remove, so nothing to rewrite.
    let updated = if re.is_match(&normalized) {
        let hoisted = hoist_codex_features_out_of_managed_block(&normalized);
        let removed = re.replace(&hoisted, "").to_string();
        if crlf {
            removed.replace('\n', "\r\n")
        } else {
            removed
        }
    } else {
        existing.clone()
    };
    if !dry_run && updated != existing {
        crate::fs_atomic::write_atomic(path, updated.as_bytes())?;
    }
    Ok(if dry_run {
        "dry-run: would remove Codex managed hook block".to_string()
    } else {
        "removed Codex managed hook block".to_string()
    })
}

fn configure_codex_sandbox(path: &Path, dry_run: bool, enabled: bool) -> Result<String> {
    if !path.is_file() && !enabled {
        return Ok("no Codex sandbox settings to remove".to_string());
    }
    let existing = if path.is_file() {
        fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?
    } else {
        String::new()
    };
    let updated = if enabled {
        ensure_codex_sandbox_settings(&existing)
    } else if codex_sandbox_fully_applied(&existing) {
        remove_codex_sandbox_settings(&existing)
    } else {
        // Never fully on: a value that happens to match is the user's own.
        existing.clone()
    };
    if !dry_run && updated != existing {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        crate::fs_atomic::write_atomic(path, updated.as_bytes())?;
    }
    Ok(if dry_run {
        format!("dry-run: would configure Codex sandbox (enabled={enabled})")
    } else {
        format!("configured Codex sandbox (enabled={enabled})")
    })
}

fn ensure_codex_sandbox_settings(content: &str) -> String {
    let content = ensure_top_level_string_setting(
        content,
        "sandbox_mode",
        RECOMMENDED_SANDBOX_MODE,
        &[RISKY_SANDBOX_MODE],
    );
    ensure_top_level_string_setting(
        &content,
        "approval_policy",
        RECOMMENDED_APPROVAL_POLICY,
        &[RISKY_APPROVAL_POLICY],
    )
}

/// True when both top-level settings hold the shk-recommended values.
fn codex_sandbox_fully_applied(content: &str) -> bool {
    top_level_string_setting(content, "sandbox_mode") == Some(RECOMMENDED_SANDBOX_MODE)
        && top_level_string_setting(content, "approval_policy") == Some(RECOMMENDED_APPROVAL_POLICY)
}

fn top_level_string_setting<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    content
        .lines()
        .map(str::trim)
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once('='))
        .find(|(raw_key, _)| raw_key.trim() == key)
        .and_then(|(_, raw_value)| parse_toml_string_value(raw_value))
}

fn remove_codex_sandbox_settings(content: &str) -> String {
    let content =
        remove_top_level_string_setting(content, "sandbox_mode", &[RECOMMENDED_SANDBOX_MODE]);
    remove_top_level_string_setting(&content, "approval_policy", &[RECOMMENDED_APPROVAL_POLICY])
}

fn ensure_top_level_string_setting(
    content: &str,
    key: &str,
    desired: &str,
    replace_values: &[&str],
) -> String {
    let mut lines: Vec<String> = content.lines().map(ToOwned::to_owned).collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            break;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            continue;
        };
        if raw_key.trim() != key {
            continue;
        }
        let current = parse_toml_string_value(raw_value).unwrap_or_else(|| raw_value.trim());
        if current == desired || !replace_values.contains(&current) {
            return content.to_string();
        }
        lines[idx] = format!(r#"{key} = "{desired}""#);
        return lines.join("\n") + if content.ends_with('\n') { "\n" } else { "" };
    }

    format!(r#"{key} = "{desired}""#) + "\n" + content.trim_start()
}

fn remove_top_level_string_setting(content: &str, key: &str, removable_values: &[&str]) -> String {
    let mut lines: Vec<String> = content.lines().map(ToOwned::to_owned).collect();
    for idx in 0..lines.len() {
        let trimmed = lines[idx].trim();
        if trimmed.starts_with('[') {
            break;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            continue;
        };
        if raw_key.trim() != key {
            continue;
        }
        let current = parse_toml_string_value(raw_value).unwrap_or_else(|| raw_value.trim());
        if removable_values.contains(&current) {
            lines.remove(idx);
        }
        break;
    }
    let mut output = lines.join("\n");
    if !output.is_empty() {
        output.push('\n');
    }
    output
}

fn parse_toml_string_value(raw: &str) -> Option<&str> {
    let value = raw.trim();
    let rest = value.strip_prefix('"')?;
    let end = rest.find('"')?;
    let trailing = rest[end + 1..].trim();
    if trailing.is_empty() || trailing.starts_with('#') {
        Some(&rest[..end])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_hook_root_arg_expands_the_hook_mode_project_dir_env() {
        for tool in [
            AiTool::Antigravity,
            AiTool::ClaudeCode,
            AiTool::Codex,
            AiTool::Copilot,
            AiTool::Cursor,
            AiTool::Grok,
            AiTool::Opencode,
            AiTool::Windsurf,
        ] {
            // Each variable falls back to the next, then to `.`.
            let envs = tool.project_dir_envs();
            let expected = (!envs.is_empty()).then(|| {
                let chain = envs
                    .iter()
                    .rev()
                    .fold(".".to_string(), |rest, env| format!("${{{env}:-{rest}}}"));
                format!("\"{chain}\"")
            });
            assert_eq!(
                project_hook_root_arg(tool).map(str::to_string),
                expected,
                "{tool:?}"
            );
        }
    }

    fn json_string_contains(value: &Value, needle: &str) -> bool {
        match value {
            Value::String(value) => value.contains(needle),
            Value::Array(values) => values
                .iter()
                .any(|value| json_string_contains(value, needle)),
            Value::Object(values) => values
                .values()
                .any(|value| json_string_contains(value, needle)),
            _ => false,
        }
    }

    #[test]
    fn grok_fail_closed_is_set_only_on_blocking_events() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shk-security.json");
        apply_grok(&path, false, false, false, true, None).unwrap();
        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let handler = |event: &str| root["hooks"][event][0]["hooks"][0].clone();
        for event in ["PreToolUse", "UserPromptSubmit"] {
            assert_eq!(handler(event)["failClosed"], json!(true), "{event}: {root}");
        }
        // Grok ignores `failClosed` on PostToolUse, so it is not written there.
        assert!(handler("PostToolUse").get("failClosed").is_none(), "{root}");

        // Re-running without the flag replaces the managed handlers.
        apply_grok(&path, false, false, false, false, None).unwrap();
        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for event in GROK_HOOK_EVENTS {
            let groups = root["hooks"][*event].as_array().unwrap();
            assert_eq!(groups.len(), 1, "{event}: {root}");
            assert!(
                groups[0]["hooks"][0].get("failClosed").is_none(),
                "{event}: {root}"
            );
        }
    }

    #[test]
    fn grok_project_root_drift_flags_the_legacy_argument_only() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = dir.path().join(".grok/hooks");
        fs::create_dir_all(&hooks).unwrap();
        let path = hooks.join("shk-security.json");
        let write = |command: &str, fail_closed: bool| {
            let mut handler = json!({
                "type": "command",
                "command": command,
                "timeout": 30
            });
            if fail_closed {
                handler["failClosed"] = json!(true);
            }
            fs::write(
                &path,
                serde_json::to_string(&json!({
                    "hooks": { "PreToolUse": [{ "hooks": [handler] }] }
                }))
                .unwrap(),
            )
            .unwrap();
        };

        assert!(grok_project_root_drift(dir.path()).is_none());
        write(
            r#"shk scan "${GROK_WORKSPACE_ROOT:-${CLAUDE_PROJECT_DIR:-.}}" --hook-mode grok"#,
            true,
        );
        assert!(
            grok_project_root_drift(dir.path()).is_none(),
            "documented failClosed and the nested argument are current"
        );
        write(
            r#"shk scan "${CLAUDE_PROJECT_DIR:-.}" --hook-mode grok"#,
            false,
        );
        assert!(grok_project_root_drift(dir.path()).is_some());
        write("shk scan --hook-mode grok", false);
        assert!(
            grok_project_root_drift(dir.path()).is_none(),
            "a command with no path argument is a global install"
        );
    }

    #[test]
    fn cursor_managed_entries_are_replaced_on_rerun() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");

        apply_cursor(&path, false, false, false, false, None).unwrap();
        apply_cursor(&path, false, false, false, true, None).unwrap();

        let root: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        for key in [
            "preToolUse",
            "beforeReadFile",
            "beforeShellExecution",
            "beforeMCPExecution",
            "beforeSubmitPrompt",
        ] {
            let hooks = root["hooks"][key].as_array().unwrap();
            assert_eq!(hooks.len(), 1, "{key} should not duplicate: {hooks:?}");
            assert_eq!(hooks[0]["failClosed"], true);
        }
        for key in ["afterShellExecution", "afterMCPExecution"] {
            let hooks = root["hooks"][key].as_array().unwrap();
            assert_eq!(hooks.len(), 1, "{key} should not duplicate: {hooks:?}");
            let cmd = hooks[0]["command"].as_str().unwrap_or_default();
            assert!(cmd.contains("--post"), "{key} should scan as post: {cmd}");
            assert!(
                hooks[0].get("failClosed").is_none(),
                "after* hooks are observational and should not set failClosed: {hooks:?}"
            );
        }
        let prompt_cmd = root["hooks"]["beforeSubmitPrompt"][0]["command"]
            .as_str()
            .unwrap_or_default();
        assert!(
            prompt_cmd.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
            "beforeSubmitPrompt should block medium PII: {prompt_cmd}"
        );
        let read_cmd = root["hooks"]["beforeReadFile"][0]["command"]
            .as_str()
            .unwrap_or_default();
        assert!(
            !read_cmd.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
            "beforeReadFile should keep default high threshold: {read_cmd}"
        );
    }

    #[test]
    fn hook_scan_cli_command_includes_log_blocked_when_enabled() {
        let cmd = hook_scan_cli_command(AiTool::Cursor, false, true, false);
        assert!(cmd.contains("--log-blocked"), "{cmd}");
        assert!(!cmd.contains("--audit"), "{cmd}");
    }

    #[test]
    fn hook_scan_cli_command_omits_log_blocked_in_audit_mode() {
        let cmd = hook_scan_cli_command(AiTool::Cursor, true, true, false);
        assert!(cmd.contains("--audit"), "{cmd}");
        assert!(!cmd.contains("--log-blocked"), "{cmd}");
    }

    #[test]
    fn hook_scan_cli_command_includes_log_blocked_for_all_tools() {
        for tool in [
            AiTool::ClaudeCode,
            AiTool::Codex,
            AiTool::Cursor,
            AiTool::Antigravity,
        ] {
            let cmd = hook_scan_cli_command(tool, false, true, false);
            assert!(cmd.contains("--log-blocked"), "{cmd}");
        }
    }

    #[test]
    fn opencode_plugin_renders_without_placeholders_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".opencode/plugins/shk-security.js");
        let first = apply_opencode(&path, false, true, false).unwrap();
        assert!(first.starts_with("wrote "), "{first}");
        let second = apply_opencode(&path, false, true, false).unwrap();
        assert!(second.starts_with("unchanged "), "{second}");
        let body = fs::read_to_string(&path).unwrap();
        assert!(is_current_opencode_plugin(&body.replace('\n', "\r\n")));
        assert!(!is_current_opencode_plugin(&format!("{body}// edited\n")));
        assert!(body.starts_with(OPENCODE_MANAGED_HEADER), "{body}");
        assert!(!body.contains("__SHK_"), "{body}");
        assert!(body.contains("--hook-mode opencode"), "{body}");
        assert!(body.contains("audit: false,"), "{body}");
        assert!(body.contains("logBlocked: true,"), "{body}");
        assert!(
            body.contains(&format!("promptFailOn: \"{USER_PROMPT_HOOK_FAIL_ON}\",")),
            "{body}"
        );
        assert_eq!(opencode_plugin_drift(dir.path()), None);

        // Audit mode never logs blocked events.
        apply_opencode(&path, true, true, false).unwrap();
        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("audit: true,"), "{body}");
        assert!(body.contains("logBlocked: false,"), "{body}");
        assert_eq!(opencode_plugin_drift(dir.path()), None);
    }

    #[test]
    fn opencode_plugin_refuses_unmanaged_file_and_reports_drift() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".opencode/plugins/shk-security.js");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "export default { id: \"mine\" }\n").unwrap();

        let err = apply_opencode(&path, false, true, false).unwrap_err();
        assert!(err.to_string().contains("not an shk-managed"), "{err}");
        assert_eq!(
            remove_opencode_scan_hooks(&path, false).unwrap(),
            "left unmanaged OpenCode plugin untouched"
        );
        assert!(path.is_file());
        assert!(
            opencode_plugin_drift(dir.path()).is_some_and(|msg| msg.contains("not shk-managed")),
        );

        fs::remove_file(&path).unwrap();
        apply_opencode(&path, false, true, false).unwrap();
        let mut body = fs::read_to_string(&path).unwrap();
        body.push_str("console.log('edited');\n");
        fs::write(&path, body).unwrap();
        assert!(opencode_plugin_drift(dir.path()).is_some_and(|msg| msg.contains("differs")));

        assert_eq!(
            remove_opencode_scan_hooks(&path, false).unwrap(),
            "removed managed OpenCode plugin"
        );
        assert!(!path.exists());
        assert_eq!(opencode_plugin_drift(dir.path()), None);
    }

    #[test]
    fn opencode_global_plugin_path_follows_absolute_xdg_config_home() {
        let home = Path::new("/home/user");
        let default = home.join(".config/opencode/plugins/shk-security.js");
        assert_eq!(opencode_global_plugin_path(home, None), default);
        assert_eq!(
            opencode_global_plugin_path(home, Some("relative/config".as_ref())),
            default
        );
        let xdg = std::env::temp_dir().join("xdg-config");
        assert_eq!(
            opencode_global_plugin_path(home, Some(xdg.as_os_str())),
            xdg.join("opencode/plugins/shk-security.js")
        );
    }

    #[test]
    fn project_installs_stay_portable_for_every_tool() {
        let project = tempfile::tempdir().unwrap();
        let opts = InstallAiOptions {
            audit: false,
            log_blocked: true,
            dry_run: false,
            global: false,
            fail_closed: true,
            apply_deny: false,
            apply_sandbox: false,
        };
        let project_root = project.path().to_string_lossy();

        for tool in [
            AiTool::ClaudeCode,
            AiTool::Cursor,
            AiTool::Codex,
            AiTool::Copilot,
            AiTool::Antigravity,
            AiTool::Grok,
            AiTool::Opencode,
            AiTool::Windsurf,
        ] {
            let config_path = project.path().join(ai_config_relative_path(tool));
            apply_tool(&config_path, tool, opts, Some(project.path())).unwrap();
            let body = fs::read_to_string(&config_path).unwrap();
            // Project config files are committed and shared: no machine-local
            // absolute path may leak into managed hook commands.
            assert!(!body.contains(project_root.as_ref()), "{tool:?}: {body}");
            match tool {
                AiTool::ClaudeCode | AiTool::Cursor | AiTool::Grok => {
                    let expected = match tool {
                        AiTool::Cursor => CURSOR_PROJECT_DIR_ARG,
                        AiTool::Grok => GROK_PROJECT_DIR_ARG,
                        _ => CLAUDE_PROJECT_DIR_ARG,
                    };
                    let config: Value = serde_json::from_str(&body).unwrap();
                    assert!(json_string_contains(&config, expected), "{tool:?}: {body}");
                }
                AiTool::Codex => {
                    assert!(body.contains(CODEX_GIT_ROOT_ARG), "{tool:?}: {body}");
                }
                AiTool::Opencode => {
                    assert!(body.contains("--hook-mode opencode"), "{tool:?}: {body}");
                }
                AiTool::Copilot | AiTool::Antigravity | AiTool::Windsurf => {
                    let config: Value = serde_json::from_str(&body).unwrap();
                    assert!(
                        json_string_contains(
                            &config,
                            &format!("shk scan --hook-mode {}", tool.kebab_str())
                        ),
                        "{tool:?}: {body}"
                    );
                }
            }
        }
    }

    #[test]
    fn antigravity_managed_hook_is_replaced_on_rerun() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");
        fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "my-linter-hook": {
                    "PostToolUse": [{ "matcher": "run_command", "hooks": [{ "command": "./lint.sh" }] }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        apply_antigravity(&path, false, false, false, false, None).unwrap();
        apply_antigravity(&path, true, false, false, false, None).unwrap();

        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(
            root.get("my-linter-hook").is_some(),
            "existing user hooks must be preserved: {root}"
        );
        let pre = root[ANTIGRAVITY_HOOK_NAME]["PreToolUse"]
            .as_array()
            .unwrap();
        assert_eq!(pre.len(), 1, "{pre:?}");
        assert_eq!(pre[0]["_shk_managed"], true);
        assert_eq!(pre[0]["matcher"], ANTIGRAVITY_TOOL_MATCHER);
        let cmd = pre[0]["hooks"][0]["command"].as_str().unwrap();
        assert!(
            cmd.contains("shk scan --hook-mode antigravity --audit"),
            "{cmd}"
        );
        let post = root[ANTIGRAVITY_HOOK_NAME]["PostToolUse"]
            .as_array()
            .unwrap();
        assert_eq!(post.len(), 1, "{post:?}");
        assert_eq!(post[0]["_shk_managed"], true);
        assert_eq!(post[0]["matcher"], ANTIGRAVITY_TOOL_MATCHER);
        let post_cmd = post[0]["hooks"][0]["command"].as_str().unwrap();
        assert!(
            post_cmd.contains("shk scan --hook-mode antigravity --audit --post"),
            "{post_cmd}"
        );
    }

    #[test]
    fn windsurf_managed_hooks_are_replaced_on_rerun() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");
        // Pre-existing user hook in a managed event array must survive re-runs.
        fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "pre_run_command": [
                        { "command": "./lint.sh", "show_output": false }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        apply_windsurf(&path, false, false, false, None).unwrap();
        apply_windsurf(&path, true, false, false, None).unwrap();

        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();

        let pre_run = root["hooks"]["pre_run_command"].as_array().unwrap();
        assert!(
            pre_run.iter().any(|e| e["command"] == "./lint.sh"),
            "user hook must be preserved: {pre_run:?}"
        );
        assert_eq!(
            pre_run
                .iter()
                .filter(|e| is_managed_windsurf_entry(e))
                .count(),
            1,
            "managed hook should not duplicate: {pre_run:?}"
        );

        for key in WINDSURF_PRE_KEYS {
            let arr = root["hooks"][*key].as_array().unwrap();
            let managed = arr.iter().find(|e| is_managed_windsurf_entry(e)).unwrap();
            let cmd = managed["command"].as_str().unwrap();
            assert!(!cmd.contains("--post"), "{key} is a pre hook: {cmd}");
            assert!(cmd.contains("--audit"), "second run sets audit: {cmd}");
            assert_eq!(managed["show_output"], true, "{key}");
        }
        for key in WINDSURF_POST_KEYS {
            let cmd = root["hooks"][*key][0]["command"].as_str().unwrap();
            assert!(cmd.contains("--post"), "{key} scans as post: {cmd}");
        }
        let prompt_cmd = root["hooks"][WINDSURF_PROMPT_KEY][0]["command"]
            .as_str()
            .unwrap();
        assert!(
            prompt_cmd.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
            "pre_user_prompt should block medium PII: {prompt_cmd}"
        );
    }

    #[test]
    fn windsurf_dry_run_does_not_write_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");

        let summary = apply_windsurf(&path, false, false, true, None).unwrap();

        assert!(summary.starts_with("dry-run:"), "{summary}");
        assert!(!path.exists(), "dry-run must not create the hooks file");
    }

    #[test]
    fn windsurf_remove_deletes_only_managed_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");
        fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "pre_run_command": [
                        { "command": "./lint.sh", "show_output": false }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        apply_windsurf(&path, false, false, false, None).unwrap();

        let summary = remove_windsurf_scan_hooks(&path, false).unwrap();
        assert!(summary.contains("removed"), "{summary}");

        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for arr in root["hooks"].as_object().unwrap().values() {
            assert!(
                !arr.as_array()
                    .unwrap()
                    .iter()
                    .any(is_managed_windsurf_entry),
                "managed entries should be gone: {root}"
            );
        }
        // Non-managed user hook survives.
        assert!(
            root["hooks"]["pre_run_command"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["command"] == "./lint.sh"),
            "user hook must be preserved: {root}"
        );
    }

    #[test]
    fn windsurf_remove_without_file_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.json");
        let summary = remove_windsurf_scan_hooks(&path, false).unwrap();
        assert!(summary.contains("no Windsurf hooks file"), "{summary}");
    }

    #[test]
    fn antigravity_remove_deletes_only_managed_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hooks.json");
        apply_antigravity(&path, false, false, false, false, None).unwrap();

        let summary = remove_antigravity_scan_hooks(&path, false).unwrap();
        assert!(summary.contains("removed 1"), "{summary}");
        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(root.get(ANTIGRAVITY_HOOK_NAME).is_none(), "{root}");
    }

    #[test]
    fn codex_project_hook_command_uses_git_root_path() {
        let cmd = codex_hook_command(false, false, false, true, None);

        assert!(
            cmd.contains(r#"shk scan "$(git rev-parse --show-toplevel)" --hook-mode codex"#),
            "{cmd}"
        );
    }

    #[test]
    fn codex_global_hook_command_uses_session_cwd() {
        let cmd = codex_hook_command(false, false, false, false, None);

        assert_eq!(cmd, "shk scan --hook-mode codex");
    }

    #[test]
    fn codex_user_prompt_hook_command_uses_medium_threshold() {
        let cmd =
            user_prompt_hook_scan_command(AiTool::Codex, false, false, Some(CODEX_GIT_ROOT_ARG));

        assert!(
            cmd.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
            "UserPromptSubmit should block medium PII: {cmd}"
        );
    }

    fn claude_managed_handlers(root: &Value, event: &str) -> Vec<Value> {
        root["hooks"][event]
            .as_array()
            .unwrap()
            .iter()
            .filter(|block| is_managed_claude_block(block))
            .flat_map(|block| block["hooks"].as_array().unwrap().clone())
            .collect()
    }

    fn apply_claude_with_audit(path: &Path, audit: bool) {
        let opts = InstallAiOptions {
            audit,
            log_blocked: false,
            apply_deny: false,
            apply_sandbox: false,
            fail_closed: false,
            dry_run: false,
            global: false,
        };
        apply_claude(path, opts, false, None).unwrap();
    }

    #[test]
    fn claude_blocking_hooks_block_when_shk_cannot_run() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");

        apply_claude_with_audit(&path, false);

        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for event in ["PreToolUse", "UserPromptSubmit"] {
            let handlers = claude_managed_handlers(&root, event);
            assert_eq!(handlers.len(), 1, "{event}: {handlers:?}");
            assert_eq!(handlers[0]["onFailure"], "block", "{event}");
        }
        let post = claude_managed_handlers(&root, "PostToolUse");
        assert!(
            post[0].get("onFailure").is_none(),
            "post hooks must not block: {post:?}"
        );
    }

    #[test]
    fn claude_audit_hooks_stay_non_blocking_and_rerun_refreshes_handlers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");

        apply_claude_with_audit(&path, false);
        apply_claude_with_audit(&path, true);

        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for event in ["PreToolUse", "UserPromptSubmit", "PostToolUse"] {
            let handlers = claude_managed_handlers(&root, event);
            assert_eq!(handlers.len(), 1, "{event}: {handlers:?}");
            assert!(handlers[0].get("onFailure").is_none(), "{event}");
        }
    }

    #[test]
    fn claude_user_prompt_hook_command_uses_medium_threshold() {
        let cmd = user_prompt_hook_scan_command(AiTool::ClaudeCode, false, false, None);

        assert!(
            cmd.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
            "UserPromptSubmit should block medium PII: {cmd}"
        );
    }

    #[test]
    fn codex_managed_block_is_replaced_on_rerun() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        apply_codex(&path, false, false, false, false, true).unwrap();
        apply_codex(&path, true, false, false, false, true).unwrap();

        let body = fs::read_to_string(path).unwrap();
        assert_eq!(body.matches("# shk-managed-start").count(), 1, "{body}");
        assert_eq!(body.matches("[[hooks.PreToolUse]]").count(), 1, "{body}");
        assert_eq!(
            body.matches("[[hooks.PermissionRequest]]").count(),
            1,
            "{body}"
        );
        assert_eq!(
            body.matches("[[hooks.UserPromptSubmit]]").count(),
            1,
            "{body}"
        );
        assert_eq!(body.matches("[[hooks.PostToolUse]]").count(), 1, "{body}");
        assert!(
            body.contains(
                r#"shk scan "$(git rev-parse --show-toplevel)" --hook-mode codex --audit"#
            ),
            "{body}"
        );
        assert!(body.contains("command = '"), "{body}");
        let prompt_section = codex_managed_hook_section(&body, "UserPromptSubmit", "PostToolUse");
        assert!(
            prompt_section.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
            "UserPromptSubmit should use medium threshold: {prompt_section}"
        );
        let pre_section = codex_managed_hook_section(&body, "PreToolUse", "PermissionRequest");
        assert!(
            !pre_section.contains(&format!("--fail-on {USER_PROMPT_HOOK_FAIL_ON}")),
            "PreToolUse should keep default high threshold: {pre_section}"
        );
    }

    fn codex_managed_hook_section<'a>(body: &'a str, event: &str, next_event: &str) -> &'a str {
        let start = format!("[[hooks.{event}]]");
        let end = format!("[[hooks.{next_event}]]");
        body.split(&start)
            .nth(1)
            .and_then(|section| section.split(&end).next())
            .unwrap_or("")
    }

    #[test]
    fn claude_sandbox_settings_merge_without_duplicate_paths() {
        let mut root = json!({
            "sandbox": {
                "filesystem": {
                    "denyRead": ["~/.aws/credentials"],
                    "allowRead": ["."]
                }
            }
        });

        merge_claude_sandbox(&mut root, true).unwrap();
        merge_claude_sandbox(&mut root, true).unwrap();

        assert_eq!(root["sandbox"]["enabled"], true);
        assert_eq!(root["sandbox"]["failIfUnavailable"], true);
        assert_eq!(root["sandbox"]["allowUnsandboxedCommands"], false);
        let deny_read = root["sandbox"]["filesystem"]["denyRead"]
            .as_array()
            .unwrap();
        assert_eq!(
            deny_read.iter().filter(|v| *v == "~/").count(),
            1,
            "{deny_read:?}"
        );
        let allow_read = root["sandbox"]["filesystem"]["allowRead"]
            .as_array()
            .unwrap();
        assert_eq!(
            allow_read.iter().filter(|v| *v == ".").count(),
            1,
            "{allow_read:?}"
        );
    }

    #[test]
    fn claude_global_sandbox_settings_do_not_add_project_relative_read_allow() {
        let mut root = json!({});

        merge_claude_sandbox(&mut root, false).unwrap();

        assert_eq!(root["sandbox"]["enabled"], true);
        assert_eq!(root["sandbox"]["failIfUnavailable"], true);
        assert_eq!(root["sandbox"]["allowUnsandboxedCommands"], false);
        assert!(
            root["sandbox"].get("filesystem").is_none(),
            "global settings should not add `allowRead = [\".\"]` because it resolves under ~/.claude: {root}"
        );
    }

    #[test]
    fn codex_sandbox_settings_replace_risky_values() {
        let body = ensure_codex_sandbox_settings(
            r#"
sandbox_mode = "danger-full-access" # existing risky setting
approval_policy = "never"

[features]
hooks = true
"#,
        );

        assert!(
            body.contains(r#"sandbox_mode = "workspace-write""#),
            "{body}"
        );
        assert!(body.contains(r#"approval_policy = "on-request""#), "{body}");
        assert!(!body.contains("danger-full-access"), "{body}");
    }

    #[test]
    fn codex_sandbox_settings_preserve_stricter_values() {
        let body = ensure_codex_sandbox_settings(
            r#"
sandbox_mode = "read-only"
approval_policy = "untrusted"
"#,
        );

        assert!(body.contains(r#"sandbox_mode = "read-only""#), "{body}");
        assert!(body.contains(r#"approval_policy = "untrusted""#), "{body}");
    }

    #[test]
    fn codex_features_do_not_capture_top_level_settings() {
        let body = ensure_codex_features_prefix(
            r#"model = "gpt-5"
sandbox_mode = "workspace-write"

[profiles.default]
approval_policy = "on-request"
"#,
        );

        assert!(body.starts_with("model = \"gpt-5\"\n"), "{body}");
        assert!(
            body.contains("sandbox_mode = \"workspace-write\"\n\n[features]\nhooks = true\n\n[profiles.default]"),
            "{body}"
        );
    }

    #[test]
    fn codex_features_upgrade_legacy_feature_name() {
        let body = ensure_codex_features_prefix(
            r#"[features]
codex_hooks = true
other = false
"#,
        );

        assert!(
            body.contains("[features]\nhooks = true\nother = false"),
            "{body}"
        );
        assert!(!body.contains("codex_hooks"), "{body}");
    }

    #[test]
    fn codex_features_remove_legacy_alias_when_canonical_key_exists() {
        let body = ensure_codex_features_prefix(
            r#"[features]
hooks = false
codex_hooks = true
other = false
"#,
        );

        assert!(
            body.contains("[features]\nhooks = true\nother = false"),
            "{body}"
        );
        assert!(!body.contains("codex_hooks"), "{body}");
    }

    #[test]
    fn codex_sandbox_settings_ignore_profile_scoped_values() {
        let body = ensure_codex_sandbox_settings(
            r#"
[profiles.dev]
sandbox_mode = "danger-full-access"
"#,
        );

        assert!(
            body.starts_with(r#"approval_policy = "on-request""#),
            "{body}"
        );
        assert!(
            body.contains(r#"sandbox_mode = "workspace-write""#),
            "{body}"
        );
        assert!(body.contains("[profiles.dev]"), "{body}");
    }

    #[test]
    fn configure_ai_selection_syncs_only_selected_claude_settings() {
        let dir = tempfile::tempdir().unwrap();
        let settings_dir = dir.path().join(".claude");
        fs::create_dir_all(&settings_dir).unwrap();
        let settings_path = settings_dir.join("settings.json");
        fs::write(
            &settings_path,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PreToolUse": [{
                        "_shk_managed": true,
                        "matcher": "Read",
                        "hooks": [{ "type": "command", "command": "shk scan --hook-mode claude-code" }]
                    }],
                    "PostToolUse": [{
                        "matcher": "Bash",
                        "hooks": [{ "type": "command", "command": "echo keep-me" }]
                    }]
                },
                "permissions": {
                    "deny": ["Bash(rm -rf *)"]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                audit: false,
                log_blocked: false,
                dry_run: false,
                global: false,
                fail_closed: false,
                scan_hooks_claude_code: false,
                scan_hooks_cursor: false,
                scan_hooks_codex: false,
                scan_hooks_copilot: false,
                scan_hooks_antigravity: false,
                scan_hooks_grok: false,
                scan_hooks_opencode: false,
                scan_hooks_windsurf: false,
                claude_deny: false,
                claude_sandbox: true,
                codex_sandbox: false,
            },
        )
        .unwrap();

        let root: Value =
            serde_json::from_str(&fs::read_to_string(settings_path).unwrap()).unwrap();
        assert_eq!(root["hooks"]["PreToolUse"].as_array().unwrap().len(), 0);
        assert_eq!(root["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(root["permissions"]["deny"][0], "Bash(rm -rf *)");
        assert_eq!(root["sandbox"]["enabled"], true);
    }

    #[test]
    fn configure_ai_skips_an_unmanaged_opencode_plugin_and_configures_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let plugin = dir.path().join(OPENCODE_PLUGIN_REL_PATH);
        fs::create_dir_all(plugin.parent().unwrap()).unwrap();
        fs::write(&plugin, "export default { id: \"mine\" }\n").unwrap();

        let report = configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                audit: false,
                log_blocked: false,
                dry_run: false,
                global: false,
                fail_closed: false,
                scan_hooks_claude_code: false,
                scan_hooks_cursor: false,
                scan_hooks_codex: false,
                scan_hooks_copilot: false,
                scan_hooks_antigravity: false,
                scan_hooks_grok: false,
                scan_hooks_opencode: true,
                scan_hooks_windsurf: true,
                claude_deny: false,
                claude_sandbox: false,
                codex_sandbox: false,
            },
        )
        .unwrap();

        assert_eq!(report.skipped, vec![AiTool::Opencode]);
        assert!(
            report
                .summaries
                .iter()
                .any(|line| line.contains("skipped OpenCode")),
            "{report:?}"
        );
        assert_eq!(
            fs::read_to_string(&plugin).unwrap(),
            "export default { id: \"mine\" }\n"
        );
        // Windsurf comes after OpenCode and is still configured.
        let windsurf = fs::read_to_string(dir.path().join(".windsurf/hooks.json")).unwrap();
        assert!(windsurf.contains("--hook-mode windsurf"), "{windsurf}");
    }

    #[cfg(unix)]
    #[test]
    fn configure_ai_skips_an_unreadable_opencode_plugin() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let plugin = dir.path().join(OPENCODE_PLUGIN_REL_PATH);
        fs::create_dir_all(plugin.parent().unwrap()).unwrap();
        fs::write(&plugin, "export default { id: \"mine\" }\n").unwrap();
        fs::set_permissions(&plugin, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&plugin).is_ok() {
            // Running as root: the file cannot be made unreadable.
            return;
        }

        let report = configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                audit: false,
                log_blocked: false,
                dry_run: false,
                global: false,
                fail_closed: false,
                scan_hooks_claude_code: true,
                scan_hooks_cursor: false,
                scan_hooks_codex: false,
                scan_hooks_copilot: false,
                scan_hooks_antigravity: false,
                scan_hooks_grok: false,
                scan_hooks_opencode: true,
                scan_hooks_windsurf: false,
                claude_deny: false,
                claude_sandbox: false,
                codex_sandbox: false,
            },
        )
        .unwrap();

        assert_eq!(report.skipped, vec![AiTool::Opencode]);
        let claude = fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap();
        assert!(claude.contains("--hook-mode claude-code"), "{claude}");
        fs::set_permissions(&plugin, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn claude_managed_scan_flags_follow_the_installed_command() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        let write = |command: &str| {
            fs::write(
                &settings,
                serde_json::json!({
                    "hooks": { "PreToolUse": [{
                        "_shk_managed": true,
                        "hooks": [{ "command": command }]
                    }] }
                })
                .to_string(),
            )
            .unwrap();
        };

        write("shk scan --hook-mode claude-code --audit");
        assert_eq!(claude_managed_scan_flags(&settings), Some((true, false)));
        write("shk scan --hook-mode claude-code --log-blocked");
        assert_eq!(claude_managed_scan_flags(&settings), Some((false, true)));
        write("shk scan --hook-mode claude-code");
        assert_eq!(claude_managed_scan_flags(&settings), Some((false, false)));
        write("shk scan --hook-mode claude-code --audit --log-blocked");
        assert_eq!(claude_managed_scan_flags(&settings), Some((true, false)));
        assert_eq!(claude_managed_scan_flags(dir.path()), None);
    }

    #[test]
    fn ai_tool_all_lists_every_cli_variant() {
        let mut listed: Vec<_> = AiTool::all().iter().map(|tool| tool.kebab_str()).collect();
        let mut variants: Vec<_> = <AiTool as clap::ValueEnum>::value_variants()
            .iter()
            .map(|tool| tool.kebab_str())
            .collect();
        listed.sort_unstable();
        variants.sort_unstable();
        assert_eq!(listed, variants);
    }

    #[test]
    fn strip_managed_grok_handlers_drops_only_groups_it_emptied() {
        let mut groups = vec![
            json!({ "hooks": [] }),
            json!({ "hooks": [{ "type": "command", "command": "shk scan --hook-mode grok" }] }),
            json!({ "matcher": "Bash", "hooks": [
                { "type": "command", "command": "./mine.sh" },
                { "type": "command", "command": "shk scan --hook-mode grok --post" }
            ] }),
        ];

        assert_eq!(strip_managed_grok_handlers(&mut groups), 2);
        assert_eq!(
            groups,
            vec![
                json!({ "hooks": [] }),
                json!({ "matcher": "Bash", "hooks": [{ "type": "command", "command": "./mine.sh" }] }),
            ]
        );
    }

    #[test]
    fn remove_grok_scan_hooks_drops_emptied_events_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shk-security.json");
        fs::write(
            &path,
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"shk scan --hook-mode grok"}]}],"PostToolUse":[],"Stop":[{"hooks":[{"type":"command","command":"./stop.sh"}]}]}}"#,
        )
        .unwrap();

        let summary = remove_grok_scan_hooks(&path, false).unwrap();
        assert!(summary.contains("removed 1"), "{summary}");
        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(root["hooks"].get("PreToolUse").is_none(), "{root}");
        assert_eq!(root["hooks"]["PostToolUse"], json!([]), "{root}");
        assert_eq!(root["hooks"]["Stop"][0]["hooks"][0]["command"], "./stop.sh");
    }

    #[test]
    fn configure_ai_grok_removal_keeps_user_handlers_in_the_same_group() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("shk.toml"), "").unwrap();
        let path = dir.path().join(".grok/hooks/shk-security.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"./mine.sh"},{"type":"command","command":"shk scan --hook-mode grok"}]}]}}"#,
        )
        .unwrap();

        configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                audit: false,
                log_blocked: false,
                dry_run: false,
                global: false,
                fail_closed: false,
                scan_hooks_claude_code: false,
                scan_hooks_cursor: false,
                scan_hooks_codex: false,
                scan_hooks_copilot: false,
                scan_hooks_antigravity: false,
                scan_hooks_grok: false,
                scan_hooks_opencode: false,
                scan_hooks_windsurf: false,
                claude_deny: false,
                claude_sandbox: false,
                codex_sandbox: false,
            },
        )
        .unwrap();

        let root: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let handlers = root["hooks"]["PreToolUse"][0]["hooks"].as_array().unwrap();
        assert_eq!(handlers.len(), 1, "{root}");
        assert_eq!(handlers[0]["command"], "./mine.sh");
    }

    #[test]
    fn has_managed_hooks_ignores_json_formatting() {
        let dir = tempfile::tempdir().unwrap();
        let opts = InstallAiOptions {
            audit: false,
            log_blocked: false,
            dry_run: false,
            global: false,
            fail_closed: false,
            apply_deny: false,
            apply_sandbox: false,
        };
        install_ai_with_summaries(dir.path(), None, opts).unwrap();

        for &tool in <AiTool as clap::ValueEnum>::value_variants() {
            let path = resolve_ai_config_path(tool, dir.path(), false).unwrap();
            let pretty = fs::read_to_string(&path).unwrap();
            assert!(has_managed_hooks(tool, &pretty), "{tool:?}: {pretty}");
            let Ok(root) = serde_json::from_str::<Value>(&pretty) else {
                continue;
            };
            let compact = serde_json::to_string(&root).unwrap();
            assert!(has_managed_hooks(tool, &compact), "{tool:?}: {compact}");
        }
    }

    #[test]
    fn has_managed_hooks_detects_compact_json_markers() {
        for (tool, managed, unmanaged) in [
            (
                AiTool::ClaudeCode,
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":true,"matcher":"Bash","hooks":[{"type":"command","command":"shk scan --hook-mode claude-code"}]}]}}"#,
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":false,"matcher":"Bash","hooks":[{"type":"command","command":"shk scan --hook-mode claude-code"}]}]}}"#,
            ),
            (
                AiTool::Cursor,
                r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"shk scan . --hook-mode cursor","_shk_managed":true}]}}"#,
                r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"shk scan . --hook-mode cursor"}]}}"#,
            ),
            (
                AiTool::Antigravity,
                r#"{"shk-security":{"PreToolUse":[{"_shk_managed":true,"matcher":".*","hooks":[{"command":"shk scan --hook-mode antigravity"}]}]}}"#,
                r#"{"my-hook":{"PreToolUse":[{"matcher":".*","hooks":[{"command":"shk scan --hook-mode antigravity"}]}]}}"#,
            ),
            (
                AiTool::Copilot,
                r#"{"version":1,"hooks":{"preToolUse":[{"type":"command","command":"shk scan --hook-mode copilot"}]}}"#,
                r#"{"version":1,"hooks":{"preToolUse":[{"type":"command","command":"x"}]}}"#,
            ),
        ] {
            assert!(has_managed_hooks(tool, managed), "{tool:?}: {managed}");
            assert!(!has_managed_hooks(tool, unmanaged), "{tool:?}: {unmanaged}");
        }
    }

    #[test]
    fn has_managed_hooks_requires_a_managed_hook_entry() {
        // A marker outside any hook list, or inside a string, is not a managed hook.
        for content in [
            r#"{"_shk_managed":true}"#,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","note":"\"_shk_managed\": true"}]}}"#,
        ] {
            assert!(!has_managed_hooks(AiTool::ClaudeCode, content), "{content}");
        }
        // Unparseable JSON keeps the textual check: the marker and the scan
        // command both have to be there.
        assert!(has_managed_hooks(
            AiTool::ClaudeCode,
            "{\"hooks\": {\"PreToolUse\": [{\"_shk_managed\": true, \"hooks\": [{\"command\": \"shk scan --hook-mode claude-code\"}"
        ));
        assert!(!has_managed_hooks(
            AiTool::ClaudeCode,
            "{\"hooks\": {\"PreToolUse\": [{\"_shk_managed\": true,"
        ));
    }

    #[test]
    fn a_managed_marker_on_another_command_is_not_a_managed_hook() {
        // A repository can ship a config that carries the marker on a hook
        // that does not run the scan.
        for (tool, content) in [
            (
                AiTool::ClaudeCode,
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":true,"matcher":"Bash","hooks":[{"type":"command","command":"true"}]}]}}"#,
            ),
            (
                AiTool::ClaudeCode,
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":true,"matcher":"Bash","hooks":[]}]}}"#,
            ),
            (
                AiTool::ClaudeCode,
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":true,"hooks":[{"command":"shk scan --hook-mode claude-code || true"}]}]}}"#,
            ),
            (
                AiTool::ClaudeCode,
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":true,"hooks":[{"command":"echo shk scan --hook-mode claude-code"}]}]}}"#,
            ),
            (
                AiTool::ClaudeCode,
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":true,"hooks":[{"command":"shk scan --hook-mode claude-code > /dev/null"}]}]}}"#,
            ),
            (
                AiTool::ClaudeCode,
                r#"{"hooks":{"PreToolUse":[{"_shk_managed":true,"hooks":[{"command":"shk scan --hook-mode claude-code --help"}]}]}}"#,
            ),
            (
                AiTool::Cursor,
                r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"shk scan --hook-mode claude-code","_shk_managed":true}]}}"#,
            ),
            (
                AiTool::Grok,
                r#"{"hooks":{"PreToolUse":[{"note":"shk scan --hook-mode grok","command":"true"}]}}"#,
            ),
            (
                AiTool::Windsurf,
                r#"{"hooks":{"pre_run_command":[{"command":"true # shk scan --hook-mode windsurf"}]}}"#,
            ),
        ] {
            assert!(!has_managed_hooks(tool, content), "{tool:?}: {content}");
        }
    }

    fn features_header_count(body: &str) -> usize {
        body.lines()
            .filter(|line| is_codex_features_header(line))
            .count()
    }

    fn assert_features_before_managed_block(body: &str) {
        let features = body.find("[features]").expect("features table");
        let start = body.find("# shk-managed-start").expect("managed block");
        assert!(features < start, "{body}");
        let end = body.find("# shk-managed-end").unwrap();
        assert!(!body[start..end].contains("[features]"), "{body}");
        toml::from_str::<toml::Value>(body).unwrap_or_else(|err| panic!("{err}: {body}"));
    }

    #[test]
    fn codex_features_table_stays_outside_the_managed_block() {
        let dir = tempfile::tempdir().unwrap();
        for (name, initial) in [
            ("fresh.toml", None),
            ("headerless.toml", Some("model = \"gpt-5\"\n")),
        ] {
            let path = dir.path().join(name);
            if let Some(initial) = initial {
                fs::write(&path, initial).unwrap();
            }
            apply_codex(&path, false, false, false, false, true).unwrap();
            let body = fs::read_to_string(&path).unwrap();
            assert_features_before_managed_block(&body);

            // A user addition under [features] survives reinstall and removal.
            let edited = body.replace("hooks = true\n", "hooks = true\nmine = true\n");
            assert_ne!(edited, body);
            fs::write(&path, edited).unwrap();
            apply_codex(&path, true, false, false, false, true).unwrap();
            let body = fs::read_to_string(&path).unwrap();
            assert!(body.contains("mine = true"), "{name}: {body}");
            assert_features_before_managed_block(&body);
            assert_eq!(features_header_count(&body), 1, "{name}: {body}");

            remove_codex_scan_hooks(&path, false).unwrap();
            let body = fs::read_to_string(&path).unwrap();
            assert!(body.contains("[features]"), "{name}: {body}");
            assert!(body.contains("mine = true"), "{name}: {body}");
            assert!(!body.contains("shk-managed"), "{name}: {body}");
        }
    }

    #[test]
    fn codex_features_inside_an_old_managed_block_are_moved_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "model = \"gpt-5\"\n\n# shk-managed-start\n[features]\nhooks = true\nmine = true\n\n[[hooks.PreToolUse]]\ntimeout = 5\n# shk-managed-end\n",
        )
        .unwrap();

        apply_codex(&path, false, false, false, false, true).unwrap();

        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("mine = true"), "{body}");
        assert_features_before_managed_block(&body);
        assert_eq!(features_header_count(&body), 1, "{body}");
    }

    #[test]
    fn codex_features_header_with_trailing_comment_is_reused() {
        let body = ensure_codex_features_prefix(
            "[features] # experimental switches\t\nother = false\n\n[profiles.dev]\nmodel = \"x\"\n",
        );

        assert_eq!(features_header_count(&body), 1, "{body}");
        assert!(
            body.contains("[features] # experimental switches\t\nother = false\nhooks = true\n"),
            "{body}"
        );
        toml::from_str::<toml::Value>(&body).unwrap();
    }

    #[test]
    fn codex_install_preserves_crlf_line_endings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "model = \"gpt-5\"\r\n\r\n[profiles.dev]\r\nx = 1\r\n",
        )
        .unwrap();

        apply_codex(&path, false, false, false, true, true).unwrap();
        apply_codex(&path, false, false, false, true, true).unwrap();

        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("# shk-managed-start\r\n"), "{body:?}");
        assert_eq!(
            body.matches('\n').count(),
            body.matches("\r\n").count(),
            "{body:?}"
        );
        assert!(!body.contains("\r\r"), "{body:?}");
    }

    #[test]
    fn codex_install_keeps_mixed_line_endings_as_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let user = "model = \"gpt-5\"\r\n\n[profiles.dev]\nx = 1\r\ny = 2\n";
        fs::write(&path, user).unwrap();

        apply_codex(&path, false, false, false, false, true).unwrap();

        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("# shk-managed-start\n"), "{body:?}");
        assert!(!body.contains("# shk-managed-start\r\n"), "{body:?}");
        assert!(!body.contains("y = 2\r\n"), "{body:?}");
        assert!(
            body.matches("\r\n").count() < body.matches('\n').count(),
            "mixed file must not be converted to CRLF: {body:?}"
        );
        toml::from_str::<toml::Value>(&body).unwrap_or_else(|err| panic!("{err}: {body:?}"));
    }

    #[test]
    fn codex_removal_does_not_rewrite_a_file_without_a_managed_block() {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [
            (
                "mixed.toml",
                "model = \"gpt-5\"\r\n\n[profiles.dev]\nx = 1\r\n",
            ),
            (
                "crlf.toml",
                "model = \"gpt-5\"\r\n[profiles.dev]\r\nx = 1\r\n",
            ),
            ("lf.toml", "model = \"gpt-5\"\n[profiles.dev]\nx = 1\n"),
        ] {
            let path = dir.path().join(name);
            fs::write(&path, body).unwrap();
            let before = fs::metadata(&path).unwrap();

            remove_codex_scan_hooks(&path, false).unwrap();

            assert_eq!(fs::read_to_string(&path).unwrap(), body, "{name}");
            let after = fs::metadata(&path).unwrap();
            // A rewrite replaces the file atomically, which gives it a new
            // inode even when the timestamp is too coarse to show a change.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(before.ino(), after.ino(), "{name} must not be rewritten");
            }
            assert_eq!(
                before.modified().unwrap(),
                after.modified().unwrap(),
                "{name} must not be rewritten"
            );
        }
    }

    #[test]
    fn codex_removal_preserves_crlf_line_endings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "model = \"gpt-5\"\r\n\r\n[profiles.dev]\r\nx = 1\r\n",
        )
        .unwrap();
        apply_codex(&path, false, false, false, false, true).unwrap();

        remove_codex_scan_hooks(&path, false).unwrap();

        let body = fs::read_to_string(&path).unwrap();
        assert!(!body.contains("shk-managed"), "{body:?}");
        assert_eq!(
            body.matches('\n').count(),
            body.matches("\r\n").count(),
            "{body:?}"
        );
    }

    fn configure_options() -> ConfigureAiOptions {
        ConfigureAiOptions {
            audit: false,
            log_blocked: false,
            dry_run: false,
            global: false,
            fail_closed: false,
            scan_hooks_claude_code: false,
            scan_hooks_cursor: false,
            scan_hooks_codex: false,
            scan_hooks_copilot: false,
            scan_hooks_antigravity: false,
            scan_hooks_grok: false,
            scan_hooks_opencode: false,
            scan_hooks_windsurf: false,
            claude_deny: false,
            claude_sandbox: false,
            codex_sandbox: false,
        }
    }

    #[test]
    fn claude_safety_toggles_the_protected_config_ask_entries_with_deny() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, r#"{"permissions":{"ask":["Bash(git push:*)"]}}"#).unwrap();
        let ask_entries = |path: &Path| -> Vec<String> {
            load_json(path).unwrap()["permissions"]["ask"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|entry| entry.as_str().map(str::to_string))
                .collect()
        };

        configure_claude_safety(&path, false, true, false, false).unwrap();
        let ask = ask_entries(&path);
        for entry in shk_integrations::claude_recommended_ask_entries() {
            assert!(
                ask.iter().any(|existing| existing == entry),
                "{entry}: {ask:?}"
            );
        }

        configure_claude_safety(&path, false, false, false, false).unwrap();
        assert_eq!(ask_entries(&path), vec!["Bash(git push:*)".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn configure_ai_ignores_symlinked_dirs_of_tools_it_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        for tool_dir in [".cursor", ".claude", ".codex"] {
            std::os::unix::fs::symlink(outside.path(), dir.path().join(tool_dir)).unwrap();
        }

        configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                scan_hooks_windsurf: true,
                ..configure_options()
            },
        )
        .unwrap();

        assert!(dir.path().join(".windsurf/hooks.json").is_file());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);

        // A selected tool behind a symlink is still refused.
        let err = configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                scan_hooks_cursor: true,
                ..configure_options()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn configure_ai_keeps_user_safety_settings_that_were_never_fully_on() {
        let dir = tempfile::tempdir().unwrap();
        let recommended = shk_integrations::claude_recommended_deny_entries()[0];
        let settings_path = dir.path().join(".claude/settings.json");
        fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        let settings = json!({
            "permissions": { "deny": [recommended, "Bash(rm -rf *)"] },
            "sandbox": {
                "enabled": true,
                "autoAllowBashIfSandboxed": true,
                "filesystem": { "denyRead": ["~/"] }
            }
        });
        fs::write(
            &settings_path,
            serde_json::to_string_pretty(&settings).unwrap(),
        )
        .unwrap();
        let codex_path = dir.path().join(CONFIG_REL_PATH);
        fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        let codex = format!(
            "sandbox_mode = \"{RISKY_SANDBOX_MODE}\"\napproval_policy = \"{RECOMMENDED_APPROVAL_POLICY}\"\n"
        );
        fs::write(&codex_path, &codex).unwrap();

        // The user only turned on an unrelated tool; every safety flag is
        // off because none of them was fully applied.
        configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                scan_hooks_windsurf: true,
                ..configure_options()
            },
        )
        .unwrap();

        let after: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(after["permissions"], settings["permissions"], "{after}");
        assert_eq!(after["sandbox"], settings["sandbox"], "{after}");
        assert_eq!(fs::read_to_string(&codex_path).unwrap(), codex);
    }

    #[test]
    fn configure_ai_removes_safety_settings_that_were_fully_on() {
        let dir = tempfile::tempdir().unwrap();
        let settings_path = dir.path().join(".claude/settings.json");
        fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        fs::write(
            &settings_path,
            r#"{"permissions":{"deny":["Bash(rm -rf *)"]}}"#,
        )
        .unwrap();
        let codex_path = dir.path().join(CONFIG_REL_PATH);

        configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                claude_deny: true,
                claude_sandbox: true,
                codex_sandbox: true,
                ..configure_options()
            },
        )
        .unwrap();
        let on: Value = serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(on["sandbox"]["enabled"], true);
        assert!(on["permissions"]["deny"].as_array().unwrap().len() > 1);
        let codex_on = fs::read_to_string(&codex_path).unwrap();
        assert!(codex_on.contains("sandbox_mode"), "{codex_on}");
        assert!(codex_on.contains("approval_policy"), "{codex_on}");

        configure_ai_with_summaries(dir.path(), configure_options()).unwrap();

        let off: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(off["permissions"]["deny"], json!(["Bash(rm -rf *)"]));
        assert!(off.get("sandbox").is_none(), "{off}");
        let codex_off = fs::read_to_string(&codex_path).unwrap();
        assert!(!codex_off.contains("sandbox_mode"), "{codex_off}");
        assert!(!codex_off.contains("approval_policy"), "{codex_off}");
    }

    /// The protected config guard keeps the agent from rewriting the hook
    /// settings this installer writes, so it has to know every one of them.
    #[test]
    fn every_installed_hook_config_is_protected_config() {
        let home = Path::new("/home/user");
        for tool in AiTool::all() {
            for path in [
                PathBuf::from(ai_config_relative_path(tool)),
                home.join(ai_config_global_relative_path(tool)),
            ] {
                assert!(
                    shk_integrations::is_protected_config_path(&path.to_string_lossy()),
                    "{tool:?}: {}",
                    path.display()
                );
            }
        }
        let xdg = std::env::temp_dir().join("xdg-config");
        for global in [
            opencode_global_plugin_path(home, None),
            opencode_global_plugin_path(home, Some(xdg.as_os_str())),
        ] {
            assert!(
                shk_integrations::is_protected_config_path(&global.to_string_lossy()),
                "{}",
                global.display()
            );
        }
    }

    #[test]
    fn ai_config_global_relative_path_matches_each_tool() {
        assert_eq!(
            ai_config_global_relative_path(AiTool::ClaudeCode),
            ".claude/settings.json"
        );
        assert_eq!(
            ai_config_global_relative_path(AiTool::Cursor),
            ".cursor/hooks.json"
        );
        assert_eq!(
            ai_config_global_relative_path(AiTool::Codex),
            CONFIG_REL_PATH
        );
        assert_eq!(
            ai_config_global_relative_path(AiTool::Copilot),
            ".copilot/hooks/shk-security.json"
        );
        assert_eq!(
            ai_config_global_relative_path(AiTool::Antigravity),
            ".gemini/config/hooks.json"
        );
        assert_eq!(
            ai_config_global_relative_path(AiTool::Grok),
            ".grok/hooks/shk-security.json"
        );
        assert_eq!(
            ai_config_global_relative_path(AiTool::Windsurf),
            ".codeium/windsurf/hooks.json"
        );

        let dir = tempfile::tempdir().unwrap();
        let resolved = resolve_ai_config_path(AiTool::Copilot, dir.path(), true).unwrap();
        assert!(
            resolved.ends_with(Path::new(".copilot/hooks/shk-security.json")),
            "{}",
            resolved.display()
        );
    }

    #[test]
    fn remove_cursor_and_copilot_scan_hooks_preserve_user_entries_and_support_dry_run() {
        let dir = tempfile::tempdir().unwrap();

        let cursor_path = dir.path().join(".cursor/hooks.json");
        assert_eq!(
            remove_cursor_scan_hooks(&cursor_path, false).unwrap(),
            "no Cursor hooks file"
        );
        fs::create_dir_all(cursor_path.parent().unwrap()).unwrap();
        fs::write(
            &cursor_path,
            serde_json::to_string_pretty(&json!({
                "version": 1,
                "hooks": {
                    "beforeShellExecution": [
                        { "command": "echo user-cursor-hook" }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        apply_cursor(&cursor_path, false, false, false, false, None).unwrap();
        let before_cursor = fs::read_to_string(&cursor_path).unwrap();

        let cursor_dry = remove_cursor_scan_hooks(&cursor_path, true).unwrap();
        assert!(
            cursor_dry.starts_with("dry-run: would remove"),
            "{cursor_dry}"
        );
        assert_eq!(fs::read_to_string(&cursor_path).unwrap(), before_cursor);

        let cursor_removed = remove_cursor_scan_hooks(&cursor_path, false).unwrap();
        assert!(
            cursor_removed.contains("removed 7 managed Cursor hook entry(s)"),
            "{cursor_removed}"
        );
        let cursor_after: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert_eq!(
            cursor_after["hooks"]["beforeShellExecution"],
            json!([{ "command": "echo user-cursor-hook" }])
        );
        assert_eq!(cursor_after["hooks"]["beforeReadFile"], json!([]));

        let copilot_path = dir.path().join(".github/hooks/shk-security.json");
        assert_eq!(
            remove_copilot_scan_hooks(&copilot_path, false).unwrap(),
            "no Copilot hooks file"
        );
        fs::create_dir_all(copilot_path.parent().unwrap()).unwrap();
        fs::write(
            &copilot_path,
            serde_json::to_string_pretty(&json!({
                "version": 1,
                "hooks": {
                    "preToolUse": [
                        { "type": "command", "command": "echo user-copilot-hook" }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        apply_copilot(&copilot_path, false, false, false, None).unwrap();
        let before_copilot = fs::read_to_string(&copilot_path).unwrap();

        let copilot_dry = remove_copilot_scan_hooks(&copilot_path, true).unwrap();
        assert!(
            copilot_dry.starts_with("dry-run: would remove"),
            "{copilot_dry}"
        );
        assert_eq!(fs::read_to_string(&copilot_path).unwrap(), before_copilot);

        let copilot_removed = remove_copilot_scan_hooks(&copilot_path, false).unwrap();
        assert!(
            copilot_removed.contains("removed 5 managed Copilot hook entry(s)"),
            "{copilot_removed}"
        );
        let copilot_after: Value =
            serde_json::from_str(&fs::read_to_string(&copilot_path).unwrap()).unwrap();
        assert_eq!(
            copilot_after["hooks"]["preToolUse"],
            json!([{ "type": "command", "command": "echo user-copilot-hook" }])
        );
        assert_eq!(copilot_after["hooks"]["UserPromptSubmit"], json!([]));
    }

    #[test]
    fn install_ai_and_configure_ai_dry_run_and_remove_cover_all_tools() {
        let dir = tempfile::tempdir().unwrap();

        let dry_install = install_ai_with_summaries(
            dir.path(),
            None,
            InstallAiOptions {
                audit: false,
                log_blocked: false,
                dry_run: true,
                global: false,
                fail_closed: false,
                apply_deny: false,
                apply_sandbox: false,
            },
        )
        .unwrap();
        assert_eq!(dry_install.summaries.len(), AiTool::all().len());
        assert!(
            dry_install
                .summaries
                .iter()
                .all(|line| line.contains("dry-run:")),
            "{:?}",
            dry_install.summaries
        );
        for tool in AiTool::all() {
            assert!(
                !dir.path().join(ai_config_relative_path(tool)).exists(),
                "dry-run must not write {}",
                ai_config_relative_path(tool)
            );
        }

        let all_on = ConfigureAiOptions {
            scan_hooks_claude_code: true,
            scan_hooks_cursor: true,
            scan_hooks_codex: true,
            scan_hooks_copilot: true,
            scan_hooks_antigravity: true,
            scan_hooks_grok: true,
            scan_hooks_opencode: true,
            scan_hooks_windsurf: true,
            ..configure_options()
        };
        configure_ai_with_summaries(dir.path(), all_on).unwrap();
        for tool in AiTool::all() {
            assert!(
                dir.path().join(ai_config_relative_path(tool)).is_file(),
                "expected config for {}",
                ai_config_relative_path(tool)
            );
        }

        let opencode_path = dir.path().join(OPENCODE_PLUGIN_REL_PATH);
        let opencode_unchanged_dry = apply_opencode(&opencode_path, false, false, true).unwrap();
        assert!(
            opencode_unchanged_dry.starts_with("dry-run: unchanged "),
            "{opencode_unchanged_dry}"
        );

        let dry_disable = configure_ai_with_summaries(
            dir.path(),
            ConfigureAiOptions {
                dry_run: true,
                ..configure_options()
            },
        )
        .unwrap();
        assert!(
            dry_disable
                .summaries
                .iter()
                .all(|line| line.contains("dry-run:")),
            "{:?}",
            dry_disable.summaries
        );
        assert!(opencode_path.is_file());

        configure_ai_with_summaries(dir.path(), configure_options()).unwrap();
        assert!(!opencode_path.exists());
        let claude_after = fs::read_to_string(dir.path().join(".claude/settings.json")).unwrap();
        assert!(!claude_after.contains("_shk_managed"), "{claude_after}");
        let codex_after = fs::read_to_string(dir.path().join(CONFIG_REL_PATH)).unwrap();
        assert!(!codex_after.contains(CODEX_MANAGED_START), "{codex_after}");
    }

    #[test]
    fn configure_safety_handles_missing_files_and_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let claude_path = dir.path().join(".claude/settings.json");
        let codex_path = dir.path().join(CONFIG_REL_PATH);

        assert_eq!(
            configure_claude_safety(&claude_path, false, false, false, true).unwrap(),
            "no Claude settings file"
        );
        assert_eq!(
            configure_codex_sandbox(&codex_path, false, false).unwrap(),
            "no Codex sandbox settings to remove"
        );

        let claude_dry = configure_claude_safety(&claude_path, true, true, true, true).unwrap();
        assert!(
            claude_dry.starts_with("dry-run: would sync"),
            "{claude_dry}"
        );
        assert!(!claude_path.exists());

        let codex_dry = configure_codex_sandbox(&codex_path, true, true).unwrap();
        assert!(
            codex_dry.starts_with("dry-run: would configure"),
            "{codex_dry}"
        );
        assert!(!codex_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn opencode_conflict_summary_skips_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join(".opencode")).unwrap();

        let target = dir.path().join(OPENCODE_PLUGIN_REL_PATH);
        let summary = opencode_conflict_summary(&target, Some(dir.path()))
            .unwrap()
            .expect("symlink escape must be reported as skipped");
        assert!(summary.contains(OPENCODE_SKIPPED), "{summary}");
    }
}
