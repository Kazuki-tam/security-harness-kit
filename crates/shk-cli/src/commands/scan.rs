use crate::exit::CliExit;
use crate::hook_audit_log;
use crate::hook_output;
use crate::output;
use crate::safety;
use anyhow::{Context, Result, bail};
use shk_core::policy::{ColorMode, Policy, Severity};
use shk_core::scanner::{
    GitHistoryPreview, InlineIgnores, ScanOptions, ScanPart, ScanResult, preview_git_history,
    scan_parts, scan_path,
};
use shk_core::table::analyze::TableOptions;
use shk_core::table::config::TableConfigError;
use shk_integrations::{ActionGuardMatch, ProtectedConfigMode, ProtectedConfigWrite};
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::args::{AiTool, SeverityArg};

const HOOK_DENY_REASON_DEFAULT: &str =
    "shk: sensitive content detected above threshold - run `shk scan` for details";
const HOOK_DENY_REASON_REDACTION_MARKER: &str = "shk: this write puts a [REDACTED] marker where a value was. shk masked that value in tool output, and the marker is not the original value: keep the value as it is in the file, or ask the user to change it";
const HOOK_DENY_REASON_PAYLOAD_TOO_LARGE: &str =
    "shk: tool input too large to scan in full (over 2 MiB of text) - split it into smaller steps";

/// Flat `clap` flags for [`run`], grouped for readability at the CLI boundary.
#[derive(Clone, Debug)]
pub struct ScanInvocation {
    pub path: PathBuf,
    pub staged: bool,
    pub changed_since: Option<String>,
    pub git_history: bool,
    pub preview: bool,
    pub git_history_ref: Option<String>,
    pub since: Option<String>,
    pub max_commits: Option<usize>,
    pub json: bool,
    pub sarif: bool,
    pub with_value_hash: bool,
    pub verbose: bool,
    pub fail_on: Option<SeverityArg>,
    pub include_binary: bool,
    pub follow_symlinks: bool,
    pub artifacts: bool,
    pub table: Option<TableOptions>,
    pub hook_mode: Option<AiTool>,
    pub post: bool,
    pub audit: bool,
    pub log_blocked: bool,
    pub color_enabled: bool,
}

pub fn run(inv: ScanInvocation) -> Result<()> {
    let cwd = std::env::current_dir().context("current directory for policy resolution")?;

    if inv.hook_mode.is_some() && (inv.staged || inv.changed_since.is_some() || inv.git_history) {
        bail!(
            "`--hook-mode` cannot be combined with `--staged`, `--changed-since`, or `--git-history`"
        );
    }
    if inv.with_value_hash && !inv.json && !inv.sarif {
        bail!("`--with-value-hash` requires `--json` or `--sarif`");
    }

    if let Some(tool) = inv.hook_mode {
        return run_hook_mode(
            tool,
            inv.post,
            inv.audit,
            inv.log_blocked,
            inv.fail_on,
            &cwd,
            inv.path,
        );
    }

    let fail_on_override = inv.fail_on.map(Severity::from);
    let opts = ScanOptions {
        staged: inv.staged,
        changed_since: inv.changed_since.clone(),
        git_history: inv.git_history,
        git_history_ref: inv.git_history_ref.clone(),
        git_history_since: inv.since.clone(),
        git_history_max_commits: inv.max_commits,
        json: inv.json,
        fail_on_override,
        use_pre_commit_threshold: inv.staged,
        include_binary: inv.include_binary,
        follow_symlinks: inv.follow_symlinks,
        artifacts: inv.artifacts,
        table: inv.table,
        ..ScanOptions::default()
    };
    if inv.staged && shk_core::git::discover_repo_root(&inv.path).is_none() {
        return Err(CliExit::message(2, "shk scan --staged requires a Git repository").into());
    }
    if inv.changed_since.is_some() && shk_core::git::discover_repo_root(&inv.path).is_none() {
        return Err(
            CliExit::message(2, "shk scan --changed-since requires a Git repository").into(),
        );
    }
    if inv.git_history && shk_core::git::discover_repo_root(&inv.path).is_none() {
        return Err(CliExit::message(2, "shk scan --git-history requires a Git repository").into());
    }
    if !inv.staged && inv.changed_since.is_none() && !inv.git_history && !inv.path.exists() {
        return Err(CliExit::message(
            2,
            format!("scan target does not exist: {}", inv.path.display()),
        )
        .into());
    }

    if inv.preview {
        let preview = preview_git_history(&inv.path, opts).context("git history preview failed")?;
        if inv.json {
            println!("{}", serde_json::to_string_pretty(&preview)?);
        } else {
            print!("{}", format_git_history_preview(&preview));
        }
        return Ok(());
    }

    let res =
        scan_path(&inv.path, opts).map_err(|err| match err.downcast_ref::<TableConfigError>() {
            Some(config) => CliExit::message(2, config.to_string()).into(),
            None => err.context("scan failed"),
        })?;
    if inv.sarif {
        println!(
            "{}",
            serde_json::to_string_pretty(&sarif_report(&res, inv.with_value_hash))?
        );
    } else if inv.json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &res.to_json_report_with_value_hash(ColorMode::Never, inv.with_value_hash)
            )?
        );
    } else {
        print!(
            "{}",
            output::format_human_findings(
                &res.findings,
                inv.color_enabled,
                inv.verbose,
                res.deduplicated,
            )
        );
        if let Some(tables) = &res.tables {
            print!("{}", output::format_tables(tables, &res.scanned_paths));
        }
        if inv.verbose {
            print!(
                "{}",
                output::format_table_diagnostics(&res.table_diagnostics)
            );
        }
        println!(
            "{}",
            output::format_scan_summary(
                output::max_human_severity(&res.findings, inv.verbose),
                res.exit_threshold,
                inv.color_enabled,
            )
        );
        // A scan that found nothing because everything was suppressed must
        // not read like a clean one.
        if res.suppressed > 0 {
            println!(
                "{} finding(s) suppressed by allowlist entries or inline shk-ignore markers.",
                res.suppressed
            );
        }
    }
    if !inv.audit && res.should_fail() {
        return Err(CliExit::silent(1).into());
    }
    Ok(())
}

fn sarif_report(res: &ScanResult, include_value_hash: bool) -> serde_json::Value {
    crate::sarif::report(
        &res.findings,
        serde_json::json!({
            "scannedPaths": res.scanned_paths,
            "exitThreshold": res.exit_threshold.as_str(),
            "suppressed": res.suppressed,
            "deduplicated": res.deduplicated
        }),
        include_value_hash,
    )
}

fn format_git_history_preview(preview: &GitHistoryPreview) -> String {
    let mut out = String::new();
    out.push_str("Git history scan preview\n\n");
    out.push_str(&format!("scope: {}\n", preview.scope));
    if let Some(since) = &preview.since {
        out.push_str(&format!("since: {since}\n"));
    }
    if let Some(max) = preview.max_commits {
        out.push_str(&format!("max_commits: {max}\n"));
    }
    out.push_str(&format!(
        "candidate_commits: {}\n",
        preview.candidate_commits
    ));
    out.push_str(&format!("candidate_paths: {}\n", preview.candidate_paths));
    out.push_str(&format!("unique_blobs: {}\n", preview.unique_blobs));
    out.push_str(&format!(
        "policy_filtered_blobs: {}\n",
        preview.policy_filtered_blobs
    ));
    if let Some(policy_path) = &preview.policy_path {
        out.push_str(&format!("policy_path: {policy_path}\n"));
    }
    if preview.sample_paths.is_empty() {
        out.push_str("\nsample_paths: none\n");
    } else {
        out.push_str("\nsample_paths:\n");
        for path in &preview.sample_paths {
            out.push_str(&format!("  {path}\n"));
        }
    }
    out
}

fn hook_action_guard_policy_root(path: &Path) -> Option<PathBuf> {
    hook_project_root_for_path(path)
}

fn push_unique_guard_root(roots: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, path: PathBuf) {
    if let Some(root) = hook_action_guard_policy_root(&path)
        && seen.insert(root.clone())
    {
        roots.push(root);
    }
}

/// Policy root of the hook command or editor-provided project path, trusted
/// only when the process cwd is outside any project or within that project.
/// A process root nested inside it (worktree, submodule, nested clone) keeps
/// the outer project's guard policy, alongside its own when it has one; an
/// unrelated process root means the path is stale.
fn trusted_explicit_guard_root(
    cwd: &Path,
    path_arg: &Path,
    process_root: Option<&Path>,
) -> Option<PathBuf> {
    let root = hook_action_guard_policy_root(&hook_explicit_path(cwd, path_arg)?)?;
    process_root
        .is_none_or(|process_root| is_same_or_nested_root(process_root, &root))
        .then_some(root)
}

fn hook_action_guard_trusted_policy_roots(cwd: &Path, path_arg: &Path) -> HashSet<PathBuf> {
    let process_root = hook_action_guard_policy_root(cwd);
    let explicit_root = trusted_explicit_guard_root(cwd, path_arg, process_root.as_deref());
    process_root.into_iter().chain(explicit_root).collect()
}

/// Collect every policy root that may apply to a hook payload. Action guard
/// evaluates all of them so a model-controlled `cwd` cannot disable stricter
/// policies from the process cwd or concrete target paths. Repositories nested
/// in the trusted project without a `shk.toml` resolve to the project policy,
/// like plain subdirectories, so it is the floor inside the project.
fn hook_action_guard_policy_roots(cwd: &Path, path_arg: &Path, stdin: &str) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    let process_root = hook_action_guard_policy_root(cwd);
    let mut has_trusted_root = process_root.is_some();
    let explicit_root = trusted_explicit_guard_root(cwd, path_arg, process_root.as_deref());

    if let Some(root) = &explicit_root {
        has_trusted_root = true;
        if seen.insert(root.clone()) {
            roots.push(root.clone());
        }
    }

    if let Some(root) = &process_root
        && seen.insert(root.clone())
    {
        roots.push(root.clone());
    }

    let target_hints = shk_integrations::payload_path_hints(stdin);
    for hint in &target_hints {
        let hint = Path::new(hint.trim());
        let hint = if hint.is_absolute() {
            hint.to_path_buf()
        } else {
            cwd.join(hint)
        };
        push_unique_guard_root(&mut roots, &mut seen, hint);
    }

    for hint in shk_integrations::payload_repository_context_hints(stdin) {
        let hint = Path::new(hint.trim());
        let hint = if hint.is_absolute() {
            hint.to_path_buf()
        } else {
            cwd.join(hint)
        };
        push_unique_guard_root(&mut roots, &mut seen, hint);
    }

    // A payload-provided target or cwd cannot be a trust anchor for command
    // execution. If the hook process itself has no project policy, retain the
    // default guard even when the payload points at `enabled = false`.
    if roots.is_empty() || !has_trusted_root {
        let fallback = hook_root_for_path(cwd);
        if seen.insert(fallback.clone()) {
            roots.push(fallback);
        }
    }

    // Repositories without their own policy inherit the trusted project policy.
    // Do this after collecting hints so payload cwd/target paths cannot re-add
    // a default guard that overrides the project's allow/disable settings.
    // Never derive this inheritance anchor from model-controlled payload fields.
    if let Some(project_root) = explicit_root {
        roots.retain(|root| root == &project_root || !inherits_project_policy(root, &project_root));
    }

    roots
}

/// Resolve the policy, content-scan, and audit root from trusted launch
/// context only. Every payload field is model-controlled, including concrete
/// target paths, so payload hints may add stricter action-guard evaluations but
/// must never choose the scan policy or audit-log destination.
fn resolve_hook_repo_root(cwd: &Path, path_arg: &Path) -> PathBuf {
    let Some(explicit_path) = hook_explicit_path(cwd, path_arg) else {
        return hook_root_for_path(cwd);
    };
    let cwd_root = hook_project_root_for_path(cwd);
    let explicit_root = hook_project_root_for_path(&explicit_path);
    match (cwd_root, explicit_root) {
        // Project hook files are commonly committed. Prefer the trusted
        // launch cwd when the project path points at a different checkout
        // after a clone or directory move, or when cwd is a nested repository
        // with its own policy.
        (Some(cwd_root), Some(explicit_root))
            if cwd_root != explicit_root && !inherits_project_policy(&cwd_root, &explicit_root) =>
        {
            cwd_root
        }
        (_, Some(explicit_root)) => explicit_root,
        (Some(cwd_root), None) => cwd_root,
        (None, None) => hook_root_for_path(&explicit_path),
    }
}

/// Hook commands without a path argument (global installs, hand-edited
/// entries) use the editor-provided project directory, the same value that
/// project installs embed (e.g. `"${CLAUDE_PROJECT_DIR:-.}"`). The editor sets it
/// on the hook process, so it is launch context rather than model input, and
/// `resolve_hook_repo_root` still prefers cwd when it names another checkout.
fn hook_path_arg_or_project_dir(path_arg: PathBuf, project_dir: Option<OsString>) -> PathBuf {
    match project_dir {
        Some(dir) if path_arg == Path::new(".") && !dir.is_empty() => PathBuf::from(dir),
        _ => path_arg,
    }
}

/// The project path from the hook command or editor environment, or `None`
/// for the `.` default. A path that does not exist (stale install, moved
/// project, unexpanded variable) is ignored. Callers with a later candidate
/// skip that value first; otherwise resolution falls back to cwd. An existing
/// file is kept so a later variable cannot replace it.
fn hook_explicit_path(cwd: &Path, path_arg: &Path) -> Option<PathBuf> {
    if path_arg.as_os_str().is_empty() || path_arg == Path::new(".") {
        return None;
    }
    let path = resolved_hook_path(cwd, path_arg);
    path.exists().then_some(path)
}

/// `raw` is a usable editor project directory. Empty is absent. A path that
/// does not exist is absent, so the next variable can apply. `.` and any
/// existing path, including a file or a `../` traversal, are present.
fn hook_env_dir_is_present(cwd: &Path, raw: &OsString) -> bool {
    if raw.is_empty() {
        return false;
    }
    let path = Path::new(raw);
    path == Path::new(".") || resolved_hook_path(cwd, path).exists()
}

fn resolved_hook_path(cwd: &Path, path_arg: &Path) -> PathBuf {
    if path_arg.is_absolute() {
        path_arg.to_path_buf()
    } else {
        cwd.join(path_arg)
    }
}

/// Whether `root` is `ancestor` itself or a repository nested inside it.
/// Both paths come from `hook_project_root_for_path`, so they are canonical.
fn is_same_or_nested_root(root: &Path, ancestor: &Path) -> bool {
    root.starts_with(ancestor)
}

/// A repository nested inside the hook's project (worktree, submodule, nested
/// clone) without a `shk.toml` of its own is governed by the project policy.
fn inherits_project_policy(cwd_root: &Path, project_root: &Path) -> bool {
    is_same_or_nested_root(cwd_root, project_root) && !cwd_root.join("shk.toml").is_file()
}

/// Path the scan matches path-based policy against (`[[allowlist]]` path rows,
/// rule path filters). A file inside a linked worktree of the hook's
/// repository (e.g. `.claude/worktrees/<name>/`, where editors run hooks from
/// the parent checkout) is matched relative to that worktree: it is a checkout
/// of the same repository, so the project's path rules describe it at the same
/// relative paths. The policy itself still comes from `repo_root`, the trusted
/// launch context; submodules and nested clones keep the project-relative path.
/// The audit log keeps the project-relative label, so entries still say
/// which checkout was read.
pub(crate) fn hook_policy_path(repo_root: &Path, disp: &str) -> String {
    let abs = repo_root.join(disp);
    if !abs.is_file() {
        // Virtual labels such as `<claude-hook>`.
        return disp.to_string();
    }
    shk_core::git::linked_worktree_root(repo_root, &abs)
        .and_then(|worktree| {
            let abs = fs_canonical_or_same(abs);
            abs.strip_prefix(&worktree)
                .ok()
                .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        })
        .unwrap_or_else(|| disp.to_string())
}

fn resolve_hook_content_cwd(cwd: &Path, repo_root: &Path) -> PathBuf {
    let cwd = fs_canonical_or_same(cwd.to_path_buf());
    let repo_root = fs_canonical_or_same(repo_root.to_path_buf());
    if cwd.starts_with(&repo_root) {
        cwd
    } else {
        repo_root
    }
}

fn hook_root_for_path(path: &Path) -> PathBuf {
    hook_project_root_for_path(path).unwrap_or_else(|| hook_base_for_path(path))
}

fn hook_project_root_for_path(path: &Path) -> Option<PathBuf> {
    if let Some(root) = shk_core::git::discover_repo_root(path) {
        return Some(fs_canonical_or_same(root));
    }

    let base = existing_hook_base(path);
    base.ancestors()
        .find(|candidate| candidate.join("shk.toml").is_file())
        .map(|policy_root| fs_canonical_or_same(policy_root.to_path_buf()))
}

fn hook_base_for_path(path: &Path) -> PathBuf {
    fs_canonical_or_same(existing_hook_base(path))
}

fn existing_hook_base(path: &Path) -> PathBuf {
    let mut base = if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent().unwrap_or(path).to_path_buf()
    };
    while !base.exists() {
        if !base.pop() {
            return path.to_path_buf();
        }
    }
    base
}

fn run_hook_mode(
    tool: AiTool,
    post: bool,
    audit: bool,
    log_blocked: bool,
    fail_on: Option<SeverityArg>,
    cwd: &Path,
    path_arg: PathBuf,
) -> Result<()> {
    // Until the payload is parsed, a failure is reported as the default event.
    let mut hook_event = hook_event_from_stdin("", post);
    let result = run_hook_mode_inner(
        tool,
        post,
        audit,
        log_blocked,
        fail_on,
        cwd,
        path_arg,
        &mut hook_event,
    );
    match result {
        // A blocking pre-hook that cannot reach a decision must not let the
        // pending operation through: several editors treat any exit code other
        // than the tool's deny contract as non-blocking. Audit and post hooks
        // never block, so their errors keep propagating unchanged.
        Err(err) if !post && !audit && !crate::exit::is_cli_exit(&err) => {
            // Several tools feed a blocking hook's stderr to the model, so it
            // gets the same sanitised reason as stdout, never the cause chain.
            let reason = hook_internal_error_reason(&err);
            if !blocking_reason_goes_to_stderr(tool, hook_event) {
                eprintln!("{reason}");
            }
            deny_hook(tool, hook_event, &reason)
        }
        result => result,
    }
}

const HOOK_INTERNAL_ERROR_REASON_MAX_CHARS: usize = 160;

/// Deny reason for an internal error on a blocking pre-hook. Uses only the
/// outermost error message (a fixed description of the failed step), never the
/// cause chain, so payload content and paths stay out of the tool-facing JSON.
fn hook_internal_error_reason(err: &anyhow::Error) -> String {
    let message = err.to_string();
    let summary = message.lines().next().unwrap_or_default().trim();
    let mut reason = String::from("shk internal error: ");
    if summary.is_empty() {
        reason.push_str("hook could not be evaluated");
    } else if summary.chars().count() > HOOK_INTERNAL_ERROR_REASON_MAX_CHARS {
        reason.extend(summary.chars().take(HOOK_INTERNAL_ERROR_REASON_MAX_CHARS));
        reason.push_str("...");
    } else {
        reason.push_str(summary);
    }
    reason
}

#[allow(clippy::too_many_arguments)]
fn run_hook_mode_inner(
    tool: AiTool,
    post: bool,
    audit: bool,
    log_blocked: bool,
    fail_on: Option<SeverityArg>,
    cwd: &Path,
    path_arg: PathBuf,
    event: &mut hook_output::HookEvent,
) -> Result<()> {
    let mut stdin_raw = Vec::new();
    let mut stdin = std::io::stdin();
    if std::io::IsTerminal::is_terminal(&stdin) {
        bail!("`scan --hook-mode` requires hook JSON payload on stdin");
    }
    stdin
        .read_to_end(&mut stdin_raw)
        .context("read hook payload from stdin")?;
    let stdin_str = String::from_utf8_lossy(&stdin_raw);
    let stdin_trim = stdin_str.trim();
    if stdin_trim.is_empty() {
        bail!("hook-mode requires hook JSON payload on stdin");
    }

    let hook_event = hook_event_from_stdin(stdin_trim, post);
    *event = hook_event;
    // Process environment only. Payload fields such as `cwd` and
    // `workspaceRoot` are model-controlled and must not select the policy
    // root. Empty values, and values whose path does not exist, are skipped
    // so a blank or stale `GROK_WORKSPACE_ROOT` falls through to
    // `CLAUDE_PROJECT_DIR` and then to cwd. An existing path is kept,
    // including a file and a `../` traversal; `resolve_hook_repo_root` still
    // prefers cwd when that path names another checkout.
    let project_dir = tool
        .project_dir_envs()
        .iter()
        .filter_map(std::env::var_os)
        .find(|dir| hook_env_dir_is_present(cwd, dir));
    let path_arg = hook_path_arg_or_project_dir(path_arg, project_dir);
    let repo_root = resolve_hook_repo_root(cwd, path_arg.as_path());
    // File candidates are resolved from installer/process-controlled context.
    // Payload cwd fields are model-controlled and may add stricter action-guard
    // policies, but they must not redirect the content scanner away from the
    // actual project checkout.
    let content_cwd = resolve_hook_content_cwd(cwd, &repo_root);
    if let Err(err) = require_hook_log_policy(&repo_root, audit, log_blocked) {
        let reason = format!("shk hook logging policy error: {err:#}");
        if audit || post {
            eprintln!("{reason}");
            println!(
                "{}",
                hook_output::allow_stdout_for_event(tool, hook_event, Some(&reason))
            );
            return Ok(());
        }
        return deny_hook(tool, hook_event, &reason);
    }

    if hook_event == hook_output::HookEvent::UserPromptSubmit {
        return run_user_prompt_mode(tool, audit, log_blocked, fail_on, &repo_root, stdin_trim);
    }

    // Tool output is masked by post hooks only, and never in audit mode,
    // which only records. Pre hooks then keep its markers from being written
    // back. An unreadable policy fails the scan below.
    let payload: Option<crate::hook_mask::ZeroizingJson> = post
        .then(|| serde_json::from_str(stdin_trim).ok())
        .flatten()
        .map(crate::hook_mask::ZeroizingJson);
    let loaded_policy = if audit {
        None
    } else {
        Some(Policy::load_from_dir(&repo_root))
    };
    // A failed load must not look like `mask_tool_output = false`: that
    // would skip the Claude Code `Read` post hook before the scan reports
    // the policy error.
    let policy_unreadable = loaded_policy.as_ref().is_some_and(Result::is_err);
    let mask_policy = loaded_policy
        .and_then(Result::ok)
        .map(|(policy, _)| policy)
        .filter(|policy| policy.hooks.mask_tool_output);
    let mask_tool_output = post && mask_policy.is_some();
    // The pre hook already judged the file a Claude Code `Read` returns.
    // Only masking its output needs the post hook.
    if !mask_tool_output
        && !policy_unreadable
        && payload
            .as_ref()
            .is_some_and(|payload| crate::hook_mask::is_claude_read(tool, &payload.0))
    {
        println!(
            "{}",
            hook_output::allow_stdout_for_event(tool, hook_event, None)
        );
        return Ok(());
    }

    let scan = HookScan {
        tool,
        post,
        audit,
        log_blocked,
        event: hook_event,
        repo_root: &repo_root,
    };
    let pending_ask = match run_hook_action_guard(&scan, cwd, path_arg.as_path(), stdin_trim)? {
        GuardOutcome::Denied => return Ok(()),
        GuardOutcome::Ask(write) => Some(write),
        GuardOutcome::Clear => None,
    };

    let shk_integrations::HookBody {
        display: disp,
        segments,
        truncated,
        redaction_marker_writes,
    } = shk_integrations::hook_body_from_stdin(
        tool.integration_tool(),
        post,
        stdin_trim,
        &content_cwd,
        &repo_root,
    )
    .context("hook payload could not be read")?;
    let opts = hook_scan_options(fail_on, matches!(tool, AiTool::Cursor) && !post);

    // Files are matched against path-based policy at their policy path (see
    // `hook_policy_path`); the audit log keeps the project-relative label.
    let policy_labels: Vec<String> = segments
        .iter()
        .map(|segment| segment_policy_label(&repo_root, segment))
        .collect();
    if let Some(policy) = mask_policy.as_ref().filter(|_| !post) {
        let virtual_label = tool.integration_tool().virtual_path_label();
        let labels = redaction_marker_writes.iter().map(|target| match target {
            shk_integrations::RedactionMarkerWrite::Segment(index) => {
                policy_labels[*index].as_str()
            }
            shk_integrations::RedactionMarkerWrite::Path(path) => path.as_str(),
            shk_integrations::RedactionMarkerWrite::Payload => virtual_label,
        });
        if unallowed_marker_write(policy, labels)?.is_some() {
            return deny_hook_with_log(
                &repo_root,
                log_blocked,
                tool,
                hook_event,
                HOOK_DENY_REASON_REDACTION_MARKER,
                BlockLog::RedactionMarkerWrite,
            );
        }
    }
    // Only what a referenced file already holds on disk keeps its inline
    // `shk-ignore` comments. Payload text (a command, tool arguments, text to
    // be written, fetched content) comes from the agent or a remote source,
    // which must not be able to exempt itself.
    let parts: Vec<ScanPart<'_>> = policy_labels
        .iter()
        .zip(&segments)
        .map(|(label, segment)| ScanPart {
            label: label.as_str(),
            text: segment.text.as_str(),
            inline_ignores: match &segment.on_disk {
                Some(on_disk) => InlineIgnores::OnlyLinesOf(on_disk),
                None => InlineIgnores::Ignored,
            },
        })
        .collect();
    let res = scan_parts(&repo_root, &parts, opts).context("hook scan failed")?;
    let labels: Vec<(&str, &str)> = policy_labels
        .iter()
        .zip(&segments)
        .map(|(policy, segment)| (policy.as_str(), segment.label.as_str()))
        .collect();
    let disp = hook_log_path(
        &res,
        &labels,
        &disp,
        tool.integration_tool().virtual_path_label(),
    );

    let output = payload
        .as_ref()
        .filter(|_| mask_tool_output)
        .map(|payload| {
            let (label, on_disk) = output_mask_target(tool, &repo_root, &segments);
            PostOutput {
                payload: &payload.0,
                label,
                on_disk,
            }
        });

    emit_hook_scan_decision(
        &scan,
        &disp,
        &res,
        truncated,
        output.as_ref(),
        pending_ask.as_ref(),
    )
}

/// The path a hook segment is matched against path-based policy under (see
/// [`hook_policy_path`]).
pub(crate) fn segment_policy_label(
    repo_root: &Path,
    segment: &shk_integrations::HookSegment,
) -> String {
    if let Some(path) = &segment.outside_path {
        path.clone()
    } else if segment.file {
        hook_policy_path(repo_root, &segment.label)
    } else {
        segment.label.clone()
    }
}

/// The path tool output is masked under, with the on-disk text whose inline
/// `shk-ignore` markers count. The output of a call that read one file is
/// scanned under that file's path, so it is masked under it too; any other
/// output goes under the tool's virtual label and keeps no inline ignores.
pub(crate) fn output_mask_target<'a>(
    tool: AiTool,
    repo_root: &Path,
    segments: &'a [shk_integrations::HookSegment],
) -> (String, Option<&'a str>) {
    let mut files = segments.iter().filter(|segment| segment.on_disk.is_some());
    match (files.next(), files.next()) {
        (Some(segment), None) => (
            segment_policy_label(repo_root, segment),
            segment.on_disk.as_deref(),
        ),
        _ => (
            tool.integration_tool().virtual_path_label().to_string(),
            None,
        ),
    }
}

/// Rule id of a write that puts a redaction marker where a value was, for
/// `[[allowlist]]` entries that let a path hold such markers.
pub(crate) const REDACTION_MARKER_WRITE_RULE: &str = "hook.redaction_marker_write";

/// The first label of a marker write that no `[[allowlist]]` entry for
/// [`REDACTION_MARKER_WRITE_RULE`] covers.
fn unallowed_marker_write<'a>(
    policy: &Policy,
    labels: impl Iterator<Item = &'a str>,
) -> Result<Option<&'a str>> {
    let compiled = shk_core::suppression::compile_allowlist(&policy.allowlist)?;
    Ok(labels.into_iter().find(|label| {
        !shk_core::suppression::suppressed_by_allowlist(
            label,
            REDACTION_MARKER_WRITE_RULE,
            "",
            &policy.allowlist,
            &compiled,
        )
    }))
}

/// The tool output a post hook masks (`[hooks] mask_tool_output`), with the
/// path it is scanned under.
struct PostOutput<'a> {
    payload: &'a serde_json::Value,
    label: String,
    /// The file the output was read from, as it is on disk: its inline
    /// `shk-ignore` markers count for the lines it already has.
    on_disk: Option<&'a str>,
}

/// What masking did to a post hook's tool output.
enum PostMaskOutcome {
    /// The output was replaced by its masked copy.
    Masked {
        stdout: String,
        user_message: String,
        masked_count: usize,
        omitted: bool,
        unmasked_numbers: usize,
    },
    /// Findings this tool gives a hook no way to mask.
    NotSupported { message: String, unscanned: bool },
    /// Nothing to mask.
    Clean,
}

impl PostMaskOutcome {
    fn audit_fields(&self) -> serde_json::Value {
        match self {
            Self::Masked {
                masked_count,
                omitted,
                unmasked_numbers,
                ..
            } => serde_json::json!({
                "output_mask": "masked",
                "masked_count": masked_count,
                "output_omitted": omitted,
                "output_unmasked_numbers": unmasked_numbers,
            }),
            Self::NotSupported { unscanned, .. } => serde_json::json!({
                "output_mask": "not_supported",
                "output_unscanned": unscanned,
            }),
            Self::Clean => serde_json::json!({ "output_mask": "none" }),
        }
    }
}

fn mask_post_output(
    tool: AiTool,
    output: &PostOutput<'_>,
    res: &ScanResult,
    truncated: bool,
) -> PostMaskOutcome {
    let masker = match shk_core::masker::HookMasker::from_policy(&res.policy) {
        Ok(masker) => masker,
        Err(err) => {
            return PostMaskOutcome::NotSupported {
                message: format!("shk: tool output not masked: {err:#}"),
                unscanned: truncated,
            };
        }
    };
    // Findings the scan reports that masking does not take: those below
    // `[mask] min_severity`.
    let threshold = masker.min_severity();
    let (maskable, below_threshold): (Vec<_>, Vec<_>) = res
        .findings
        .iter()
        .filter(|finding| !finding.rule_id.starts_with("policy."))
        .partition(|finding| {
            Severity::parse(&finding.severity)
                .is_some_and(|severity| severity.meets_threshold(threshold))
        });
    let Some(value) = crate::hook_mask::replaceable_output(tool, output.payload) else {
        if maskable.is_empty() && !truncated {
            return PostMaskOutcome::Clean;
        }
        return PostMaskOutcome::NotSupported {
            message: crate::hook_mask::unsupported_message(&maskable, truncated),
            unscanned: truncated,
        };
    };
    let inline = output
        .on_disk
        .map_or(InlineIgnores::Ignored, InlineIgnores::OnlyLinesOf);
    let mut masked = crate::hook_mask::mask_output(value, &masker, &output.label, inline);
    if !masked.needs_notice() {
        return PostMaskOutcome::Clean;
    }
    masked.below_threshold = below_threshold.len();
    PostMaskOutcome::Masked {
        stdout: crate::hook_mask::replacement_stdout(tool, output.payload, &masked),
        user_message: crate::hook_mask::masked_user_message(&masked),
        masked_count: masked.masked_count(),
        omitted: masked.omitted,
        unmasked_numbers: masked.unmasked_numbers,
    }
}

struct HookScan<'a> {
    tool: AiTool,
    post: bool,
    audit: bool,
    log_blocked: bool,
    event: hook_output::HookEvent,
    repo_root: &'a Path,
}

/// What the action guard decided for a pre hook.
enum GuardOutcome {
    /// The call was denied and the hook response is already written.
    Denied,
    /// A protected config write the user is to approve, unless the content
    /// scan finds a reason to block it.
    Ask(ProtectedConfigWrite),
    /// Nothing for the action guard to stop.
    Clear,
}

fn run_hook_action_guard(
    scan: &HookScan<'_>,
    cwd: &Path,
    path_arg: &Path,
    stdin_trim: &str,
) -> Result<GuardOutcome> {
    if !should_run_action_guard(scan.post, scan.audit) {
        return Ok(GuardOutcome::Clear);
    }
    let content_cwd = resolve_hook_content_cwd(cwd, scan.repo_root);
    let trusted_guard_roots = hook_action_guard_trusted_policy_roots(cwd, path_arg);
    let launch_root = hook_root_for_path(cwd);
    // `[action_guard] protected_config` of each policy evaluated, with
    // whether it comes from launch context rather than from a payload path.
    let mut protected_modes = Vec::new();
    for guard_root in hook_action_guard_policy_roots(cwd, path_arg, stdin_trim) {
        let (policy, _) = match Policy::load_from_dir(&guard_root) {
            Ok(loaded) => loaded,
            Err(_) => {
                if !trusted_guard_roots.is_empty() && !trusted_guard_roots.contains(&guard_root) {
                    continue;
                }
                let reason = action_guard_policy_error_reason(&guard_root);
                deny_hook_with_log(
                    scan.repo_root,
                    scan.log_blocked,
                    scan.tool,
                    scan.event,
                    &reason,
                    BlockLog::PolicyError,
                )?;
                return Ok(GuardOutcome::Denied);
            }
        };
        let trusted = guard_root == launch_root || trusted_guard_roots.contains(&guard_root);
        protected_modes.push((
            trusted,
            ProtectedConfigMode::parse(&policy.action_guard.protected_config),
        ));
        let action_guard_config = action_guard_config_from_policy(&policy);
        if !action_guard_config.enabled {
            continue;
        }
        let guard_match = match shk_integrations::detect_dangerous_action_in(
            stdin_trim,
            &action_guard_config,
            &content_cwd,
        )? {
            None if scan.tool == AiTool::Opencode => {
                shk_integrations::detect_opencode_code_mode_egress(
                    stdin_trim,
                    &action_guard_config,
                )?
            }
            found => found,
        };
        if let Some(guard_match) = guard_match {
            let reason = action_guard_deny_reason(&guard_match);
            deny_hook_with_log(
                scan.repo_root,
                scan.log_blocked,
                scan.tool,
                scan.event,
                &reason,
                BlockLog::ActionGuard(&guard_match),
            )?;
            return Ok(GuardOutcome::Denied);
        }
    }

    let Some(write) = shk_integrations::detect_protected_config_write(stdin_trim, &content_cwd)?
    else {
        return Ok(GuardOutcome::Clear);
    };
    let mode = protected_config_mode(&protected_modes);
    if mode == ProtectedConfigMode::Allow {
        return Ok(GuardOutcome::Clear);
    }
    if mode == ProtectedConfigMode::Ask && hook_output::supports_ask(scan.tool, scan.event) {
        return Ok(GuardOutcome::Ask(write));
    }
    deny_hook_with_log(
        scan.repo_root,
        scan.log_blocked,
        scan.tool,
        scan.event,
        &write.deny_reason(mode),
        BlockLog::ActionGuard(&write.guard_match()),
    )?;
    Ok(GuardOutcome::Denied)
}

/// The `protected_config` setting a hook applies: the strictest of the
/// policies of the project it runs for (`ask` when none sets it). A policy
/// that only a payload path leads to is chosen by the agent, so it may make
/// the setting stricter (`deny`) but never loosen it.
fn protected_config_mode(modes: &[(bool, ProtectedConfigMode)]) -> ProtectedConfigMode {
    let trusted = modes
        .iter()
        .filter(|(trusted, _)| *trusted)
        .map(|(_, mode)| *mode)
        .max()
        .unwrap_or_default();
    let untrusted_deny = modes
        .iter()
        .any(|(trusted, mode)| !trusted && *mode == ProtectedConfigMode::Deny);
    if untrusted_deny {
        ProtectedConfigMode::Deny
    } else {
        trusted
    }
}

/// Puts a protected config write to the user for approval.
fn ask_hook_with_log(scan: &HookScan<'_>, write: &ProtectedConfigWrite) -> Result<()> {
    let Some(stdout) =
        hook_output::ask_stdout_for_event(scan.tool, scan.event, &write.ask_reason())
    else {
        // `run_hook_action_guard` asks only where the tool can; anywhere
        // else the write is denied.
        return deny_hook(
            scan.tool,
            scan.event,
            &write.deny_reason(ProtectedConfigMode::Ask),
        );
    };
    append_hook_audit(scan.repo_root, scan.log_blocked, "shk", || {
        hook_audit_log::append_action_guard_approval_request(
            scan.repo_root,
            scan.tool,
            scan.event,
            &write.guard_match(),
        )
    });
    println!("{stdout}");
    Ok(())
}

/// `pending_ask` is a protected config write the action guard put to the
/// user: a block the scan finds wins over it, otherwise the user is asked.
fn emit_hook_scan_decision(
    scan: &HookScan<'_>,
    disp: &str,
    res: &ScanResult,
    truncated: bool,
    output: Option<&PostOutput<'_>>,
    pending_ask: Option<&ProtectedConfigWrite>,
) -> Result<()> {
    if scan.audit {
        if scan.post {
            append_post_audit_hook(scan.repo_root, scan.tool, scan.event, disp, res, None);
        } else {
            hook_audit_log::append_audit_hook(scan.repo_root, scan.tool, scan.event, disp, res)?;
        }
        println!(
            "{}",
            hook_output::allow_stdout_for_event(
                scan.tool,
                scan.event,
                Some("shk audit: non-blocking (see .shk/audit.log)"),
            ),
        );
        return Ok(());
    }

    if scan.post {
        let outcome = output.map(|output| mask_post_output(scan.tool, output, res, truncated));
        if scan.log_blocked {
            append_post_audit_hook(
                scan.repo_root,
                scan.tool,
                scan.event,
                disp,
                res,
                outcome.as_ref().map(PostMaskOutcome::audit_fields),
            );
        }
        match outcome {
            Some(PostMaskOutcome::Masked {
                stdout,
                user_message,
                ..
            }) => {
                eprintln!("{user_message}");
                println!("{stdout}");
            }
            Some(PostMaskOutcome::NotSupported { message, .. }) => {
                eprintln!("{message}");
                println!(
                    "{}",
                    hook_output::allow_stdout_for_event(scan.tool, scan.event, Some(&message))
                );
            }
            Some(PostMaskOutcome::Clean) | None => {
                emit_post_hook_result(scan.tool, scan.event, res);
            }
        }
        return Ok(());
    }

    // `.env.schema` is readable by path, so a secret or env finding in it has
    // to block the read even when it sits below `--fail-on`. Otherwise a
    // medium passphrase would reach the model at the default high threshold.
    // `shk scan` itself still follows the threshold. Audit and post hooks
    // returned above and stay non-blocking.
    if res.should_fail() || schema_file_has_secret_finding(res) {
        return deny_hook_with_log(
            scan.repo_root,
            scan.log_blocked,
            scan.tool,
            scan.event,
            HOOK_DENY_REASON_DEFAULT,
            BlockLog::Scan {
                display_path: disp,
                result: res,
            },
        );
    }

    // Part of the payload went unscanned, so a clean result proves nothing.
    if truncated {
        return deny_hook_with_log(
            scan.repo_root,
            scan.log_blocked,
            scan.tool,
            scan.event,
            HOOK_DENY_REASON_PAYLOAD_TOO_LARGE,
            BlockLog::PayloadTooLarge,
        );
    }

    if let Some(write) = pending_ask {
        return ask_hook_with_log(scan, write);
    }

    println!(
        "{}",
        hook_output::allow_stdout_for_event(scan.tool, scan.event, None)
    );
    Ok(())
}

/// Path the audit log records for a hook scan: the label of the segment that
/// holds every finding at or above the threshold (or, below it, every
/// finding), or the tool's virtual label when they span segments, so a block
/// caused by payload text never names an unrelated file. `segments` pairs each
/// scan label (the policy path findings carry) with the label to log. Policy
/// warnings (`policy.*` rules) do not count. Without findings it is `disp`.
fn hook_log_path(
    res: &ScanResult,
    segments: &[(&str, &str)],
    disp: &str,
    virtual_label: &str,
) -> String {
    // Two segments can share a policy path (the same relative path in two
    // checkouts); their findings cannot be told apart, so log the virtual
    // label for them.
    let log_label = |file: &str| {
        let mut matches = segments
            .iter()
            .filter(|(scan_label, _)| *scan_label == file)
            .map(|(_, log_label)| *log_label);
        let first = matches.next()?;
        Some(if matches.all(|label| label == first) {
            first
        } else {
            virtual_label
        })
    };
    let in_payload: Vec<(&str, bool)> = res
        .findings
        .iter()
        .filter(|finding| !finding.rule_id.starts_with("policy."))
        .filter_map(|finding| {
            let blocking = Severity::parse(&finding.severity)
                .map(|severity| severity.meets_threshold(res.exit_threshold))
                .unwrap_or(false);
            Some((log_label(&finding.file)?, blocking))
        })
        .collect();
    let any_blocking = in_payload.iter().any(|(_, blocking)| *blocking);
    let files: Vec<&str> = in_payload
        .iter()
        .filter(|(_, blocking)| *blocking || !any_blocking)
        .map(|(label, _)| *label)
        .collect();
    match files.first() {
        None => disp.to_string(),
        Some(first) if files.iter().all(|label| label == first) => first.to_string(),
        Some(_) => virtual_label.to_string(),
    }
}

fn append_post_audit_hook(
    repo_root: &Path,
    tool: AiTool,
    hook_event: hook_output::HookEvent,
    display_path: &str,
    res: &ScanResult,
    mask_fields: Option<serde_json::Value>,
) {
    if let Err(err) = hook_audit_log::append_audit_hook_with(
        repo_root,
        tool,
        hook_event,
        display_path,
        res,
        mask_fields,
    ) {
        eprintln!("shk post audit: unable to write .shk/audit.log: {err:#}");
    }
}

fn require_hook_log_policy(repo_root: &Path, audit: bool, log_blocked: bool) -> Result<()> {
    if audit {
        safety::require_project_policy(repo_root, "scan --audit")?;
    }
    if log_blocked {
        safety::require_project_policy(repo_root, "scan --log-blocked")?;
    }
    Ok(())
}

enum BlockLog<'a> {
    Scan {
        display_path: &'a str,
        result: &'a ScanResult,
    },
    ActionGuard(&'a ActionGuardMatch),
    PolicyError,
    PayloadTooLarge,
    RedactionMarkerWrite,
}

/// Appends a hook audit-log entry when `--log-blocked` is on. A failure to
/// log is reported on stderr (prefixed with `label`) and never changes the
/// hook decision.
fn append_hook_audit(
    repo_root: &Path,
    log_blocked: bool,
    label: &str,
    append: impl FnOnce() -> Result<()>,
) {
    if !log_blocked {
        return;
    }
    match safety::require_project_policy(repo_root, "scan --log-blocked") {
        Ok(_) => {
            if let Err(err) = append() {
                eprintln!("{label}: unable to write .shk/audit.log: {err:#}");
            }
        }
        Err(err) => eprintln!("{label}: audit log not written: {err:#}"),
    }
}

fn deny_hook_with_log(
    repo_root: &Path,
    log_blocked: bool,
    tool: AiTool,
    event: hook_output::HookEvent,
    reason: &str,
    block_log: BlockLog<'_>,
) -> Result<()> {
    append_hook_audit(repo_root, log_blocked, "shk blocked", || match block_log {
        BlockLog::Scan {
            display_path,
            result,
        } => hook_audit_log::append_blocked_scan(repo_root, tool, event, display_path, result),
        BlockLog::ActionGuard(guard_match) => {
            hook_audit_log::append_blocked_action_guard(repo_root, tool, event, guard_match)
        }
        BlockLog::PolicyError => {
            hook_audit_log::append_blocked_policy_error(repo_root, tool, event)
        }
        BlockLog::PayloadTooLarge => {
            hook_audit_log::append_blocked_payload_too_large(repo_root, tool, event)
        }
        BlockLog::RedactionMarkerWrite => {
            hook_audit_log::append_blocked_redaction_marker_write(repo_root, tool, event)
        }
    });
    deny_hook(tool, event, reason)
}

fn emit_post_hook_result(tool: AiTool, hook_event: hook_output::HookEvent, res: &ScanResult) {
    if res.findings.is_empty() {
        println!(
            "{}",
            hook_output::allow_stdout_for_event(tool, hook_event, None)
        );
        return;
    }

    let hint = format!(
        "shk: {} finding(s) in tool output - review before using ({} suppressed, {} deduplicated)",
        res.findings.len(),
        res.suppressed,
        res.deduplicated,
    );
    eprintln!("{hint}");
    println!(
        "{}",
        hook_output::allow_stdout_for_event(tool, hook_event, Some(&hint))
    );
}

fn action_guard_config_from_policy(policy: &Policy) -> shk_integrations::ActionGuardConfig {
    shk_integrations::ActionGuardConfig {
        enabled: policy.action_guard.enabled,
        profile: policy.action_guard.profile.clone(),
        allow: policy.action_guard.allow.clone(),
        deny: policy.action_guard.deny.clone(),
    }
}

fn action_guard_deny_reason(guard_match: &ActionGuardMatch) -> String {
    format!("shk action guard: {} blocked", guard_match.category)
}

fn action_guard_policy_error_reason(guard_root: &Path) -> String {
    format!(
        "shk action guard: blocked because {} is invalid; fix the policy and retry",
        guard_root.join("shk.toml").display()
    )
}

fn should_run_action_guard(post: bool, audit: bool) -> bool {
    !post && !audit
}

fn run_user_prompt_mode(
    tool: AiTool,
    audit: bool,
    log_blocked: bool,
    fail_on: Option<SeverityArg>,
    repo_root: &Path,
    stdin_trim: &str,
) -> Result<()> {
    let event = hook_output::HookEvent::UserPromptSubmit;
    let prompt = shk_integrations::user_prompt_text(stdin_trim);

    if prompt.is_empty() {
        println!("{}", hook_output::allow_stdout_for_event(tool, event, None));
        return Ok(());
    }

    let opts = hook_scan_options(fail_on, false);

    let res = scan_parts(
        repo_root,
        &[ScanPart {
            label: "<user-prompt>",
            text: prompt.as_str(),
            inline_ignores: InlineIgnores::Ignored,
        }],
        opts,
    )
    .context("user-prompt scan failed")?;

    if audit {
        hook_audit_log::append_audit_hook(repo_root, tool, event, "<user-prompt>", &res)?;
        println!(
            "{}",
            hook_output::allow_stdout_for_event(
                tool,
                event,
                Some("shk audit: non-blocking (see .shk/audit.log)"),
            )
        );
        return Ok(());
    }

    if res.should_fail() {
        let reason = user_prompt_deny_reason(&res.findings);
        return deny_hook_with_log(
            repo_root,
            log_blocked,
            tool,
            event,
            &reason,
            BlockLog::Scan {
                display_path: "<user-prompt>",
                result: &res,
            },
        );
    }

    println!("{}", hook_output::allow_stdout_for_event(tool, event, None));
    Ok(())
}

/// User-facing reason for a blocked prompt: what was detected (rule id,
/// severity, prompt line) and how to fix it. Never includes raw values.
fn user_prompt_deny_reason(findings: &[shk_core::finding::Finding]) -> String {
    use std::fmt::Write as _;
    const MAX_LISTED: usize = 5;

    let mut msg = String::from("shk: prompt blocked - sensitive content detected");
    for f in findings.iter().take(MAX_LISTED) {
        let _ = write!(
            msg,
            "\n- {} ({}) at prompt line {}",
            f.rule_id, f.severity, f.line
        );
    }
    if findings.len() > MAX_LISTED {
        let _ = write!(
            msg,
            "\n- ... and {} more finding(s)",
            findings.len() - MAX_LISTED
        );
    }
    msg.push_str("\nRemove or redact the value(s) and resubmit the prompt.");
    msg
}

/// A `.env.schema` segment that still holds a secret or env finding. The
/// path exemption lets the file through the action guard; this is what keeps
/// the value out of the model at every `--fail-on` level.
fn schema_file_has_secret_finding(res: &ScanResult) -> bool {
    res.findings
        .iter()
        .any(hook_audit_log::is_schema_secret_finding)
}

fn hook_scan_options(fail_on: Option<SeverityArg>, use_pre_commit_threshold: bool) -> ScanOptions {
    ScanOptions {
        fail_on_override: fail_on.map(Severity::from),
        use_pre_commit_threshold,
        ..ScanOptions::default()
    }
}

fn deny_hook(tool: AiTool, event: hook_output::HookEvent, reason: &str) -> Result<()> {
    println!(
        "{}",
        hook_output::deny_stdout_for_event(tool, event, reason)
    );
    emit_blocking_reason_to_stderr(tool, event, reason);
    match hook_deny_exit_code(tool, event) {
        0 => Ok(()),
        code => Err(CliExit::silent(code).into()),
    }
}

/// Exit code for a denied hook, per tool/event contract.
///
/// GitHub Copilot's `preToolUse` / `permissionRequest` denies travel via the
/// stdout JSON (`permissionDecision` / `behavior`) and require exit 0 to be
/// honored; exit 2 is treated as a non-blocking warning for those events.
/// Copilot's `userPromptSubmitted` output is not processed, so exit 2 (a
/// stderr warning) is the only user-visible signal; it cannot hard-block.
/// Claude Code's `UserPromptSubmit` blocks require exit 0: the
/// `decision: "block"` stdout JSON (whose `reason` is displayed to the user)
/// is only parsed on exit 0, while exit 2 discards stdout and would show an
/// empty stderr. The prompt is still blocked and erased either way.
/// Every other tool uses exit 2 to abort the pending operation.
fn hook_deny_exit_code(tool: AiTool, event: hook_output::HookEvent) -> i32 {
    match tool {
        AiTool::Copilot => match event {
            hook_output::HookEvent::PreToolUse
            | hook_output::HookEvent::PermissionRequest
            | hook_output::HookEvent::PostToolUse => 0,
            hook_output::HookEvent::UserPromptSubmit => 2,
        },
        AiTool::ClaudeCode if event == hook_output::HookEvent::UserPromptSubmit => 0,
        _ => 2,
    }
}

fn emit_blocking_reason_to_stderr(tool: AiTool, event: hook_output::HookEvent, reason: &str) {
    if blocking_reason_goes_to_stderr(tool, event) {
        eprintln!("{reason}");
    }
}

/// Whether a deny for this tool/event also writes its reason to stderr.
fn blocking_reason_goes_to_stderr(tool: AiTool, event: hook_output::HookEvent) -> bool {
    let copilot_user_prompt =
        tool == AiTool::Copilot && event == hook_output::HookEvent::UserPromptSubmit;
    // Cascade (Windsurf) surfaces the stderr message of a
    // blocking pre-hook (exit 2) to the agent; stdout is ignored.
    // Grok surfaces stderr on exit 2, and uses it as the deny reason when
    // stdout JSON carries none. The OpenCode plugin falls back to stderr when
    // stdout is not parseable.
    tool == AiTool::Codex
        || tool == AiTool::Windsurf
        || tool == AiTool::Grok
        || tool == AiTool::Opencode
        || copilot_user_prompt
}

fn hook_event_from_stdin(stdin: &str, post: bool) -> hook_output::HookEvent {
    if post {
        return hook_output::HookEvent::PostToolUse;
    }

    let Ok(value) = serde_json::from_str::<serde_json::Value>(stdin) else {
        return hook_output::HookEvent::PreToolUse;
    };
    match hook_event_name(&value)
        .map(canonical_hook_event_name)
        .as_deref()
    {
        Some("permissionrequest") => hook_output::HookEvent::PermissionRequest,
        Some("userpromptsubmit" | "userpromptsubmitted") => {
            hook_output::HookEvent::UserPromptSubmit
        }
        // Cascade (Windsurf) uses `agent_action_name`; only
        // `pre_user_prompt` maps to the prompt event, other `pre_*` actions are
        // ordinary pre-tool guards.
        _ if cascade_action_name(&value) == Some("pre_user_prompt") => {
            hook_output::HookEvent::UserPromptSubmit
        }
        _ if looks_like_user_prompt_payload(&value) => hook_output::HookEvent::UserPromptSubmit,
        _ => hook_output::HookEvent::PreToolUse,
    }
}

/// Collapses `UserPromptSubmit`, `user_prompt_submit`, and `user-prompt-submit`
/// to the same token. Grok Build sends snake_case `hookEventName` values.
fn canonical_hook_event_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn hook_event_name(value: &serde_json::Value) -> Option<&str> {
    value
        .get("hook_event_name")
        .or_else(|| value.get("hookEventName"))
        .and_then(serde_json::Value::as_str)
}

fn cascade_action_name(value: &serde_json::Value) -> Option<&str> {
    value
        .get("agent_action_name")
        .and_then(serde_json::Value::as_str)
}

fn looks_like_user_prompt_payload(value: &serde_json::Value) -> bool {
    value
        .get("prompt")
        .and_then(serde_json::Value::as_str)
        .is_some()
        && value.get("toolName").is_none()
        && value.get("tool_name").is_none()
}

fn fs_canonical_or_same(p: PathBuf) -> PathBuf {
    std::fs::canonicalize(&p).unwrap_or(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hook_output::HookEvent;
    use shk_core::scanner::scan_strings;

    fn init_test_repo(path: &Path) {
        std::fs::create_dir(path.join(".git")).unwrap();
    }

    #[test]
    fn hook_internal_error_reason_uses_only_the_outermost_message() {
        let err = anyhow::anyhow!("read scanned file /work/private/notes.txt")
            .context("hook payload could not be read");
        assert_eq!(
            hook_internal_error_reason(&err),
            "shk internal error: hook payload could not be read"
        );

        let multiline = anyhow::anyhow!("first line\nsecond line with detail");
        assert_eq!(
            hook_internal_error_reason(&multiline),
            "shk internal error: first line"
        );

        let long = anyhow::anyhow!("x".repeat(500));
        let reason = hook_internal_error_reason(&long);
        assert!(reason.ends_with("..."), "{reason}");
        assert!(reason.chars().count() < 200, "{reason}");

        let empty = anyhow::anyhow!("");
        assert_eq!(
            hook_internal_error_reason(&empty),
            "shk internal error: hook could not be evaluated"
        );
    }

    #[test]
    fn hook_repo_root_prefers_process_project() {
        let cwd_repo = tempfile::tempdir().unwrap();
        init_test_repo(cwd_repo.path());

        assert_eq!(
            resolve_hook_repo_root(cwd_repo.path(), Path::new(".")),
            fs_canonical_or_same(cwd_repo.path().to_path_buf())
        );
    }

    #[test]
    fn hook_repo_root_uses_cwd_default_outside_project() {
        let process_cwd = tempfile::tempdir().unwrap();

        assert_eq!(
            resolve_hook_repo_root(process_cwd.path(), Path::new(".")),
            fs_canonical_or_same(process_cwd.path().to_path_buf())
        );
    }

    #[test]
    fn hook_content_cwd_uses_trusted_project_when_process_is_outside() {
        let process_cwd = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        assert_eq!(
            resolve_hook_content_cwd(process_cwd.path(), project.path()),
            fs_canonical_or_same(project.path().to_path_buf())
        );
    }

    #[test]
    fn hook_content_cwd_preserves_trusted_project_subdirectory() {
        let project = tempfile::tempdir().unwrap();
        let subdirectory = project.path().join("services/api");
        std::fs::create_dir_all(&subdirectory).unwrap();

        assert_eq!(
            resolve_hook_content_cwd(&subdirectory, project.path()),
            fs_canonical_or_same(subdirectory)
        );
    }

    #[test]
    fn hook_repo_root_prefers_explicit_project() {
        let cwd = tempfile::tempdir().unwrap();
        let explicit_repo = tempfile::tempdir().unwrap();
        init_test_repo(explicit_repo.path());

        assert_eq!(
            resolve_hook_repo_root(cwd.path(), explicit_repo.path()),
            fs_canonical_or_same(explicit_repo.path().to_path_buf())
        );
    }

    #[test]
    fn hook_repo_root_falls_back_to_checkout_when_embedded_path_is_stale() {
        let checkout = tempfile::tempdir().unwrap();
        init_test_repo(checkout.path());
        let stale_path = checkout.path().join("../missing-old-checkout");

        assert_eq!(
            resolve_hook_repo_root(checkout.path(), &stale_path),
            fs_canonical_or_same(checkout.path().to_path_buf())
        );
    }

    #[test]
    fn hook_repo_root_prefers_checkout_over_a_different_embedded_repo() {
        let checkout = tempfile::tempdir().unwrap();
        let old_checkout = tempfile::tempdir().unwrap();
        init_test_repo(checkout.path());
        init_test_repo(old_checkout.path());

        assert_eq!(
            resolve_hook_repo_root(checkout.path(), old_checkout.path()),
            fs_canonical_or_same(checkout.path().to_path_buf())
        );
    }

    #[test]
    fn hook_repo_root_prefers_explicit_project_over_a_nested_cwd_repo() {
        let project = tempfile::tempdir().unwrap();
        init_test_repo(project.path());
        let worktree = project.path().join(".claude/worktrees/wt");
        std::fs::create_dir_all(&worktree).unwrap();
        init_test_repo(&worktree);

        assert_eq!(
            resolve_hook_repo_root(&worktree, project.path()),
            fs_canonical_or_same(project.path().to_path_buf())
        );
        assert_eq!(
            resolve_hook_content_cwd(&worktree, project.path()),
            fs_canonical_or_same(worktree)
        );
    }

    #[test]
    fn hook_repo_root_keeps_a_nested_repo_with_its_own_policy() {
        let project = tempfile::tempdir().unwrap();
        init_test_repo(project.path());
        let worktree = project.path().join(".claude/worktrees/wt");
        std::fs::create_dir_all(&worktree).unwrap();
        init_test_repo(&worktree);
        std::fs::write(worktree.join("shk.toml"), "").unwrap();

        assert_eq!(
            resolve_hook_repo_root(&worktree, project.path()),
            fs_canonical_or_same(worktree)
        );
    }

    #[test]
    fn hook_repo_root_does_not_treat_a_prefix_sibling_as_nested() {
        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("proj");
        let sibling = parent.path().join("proj-2");
        for repo in [&project, &sibling] {
            std::fs::create_dir(repo).unwrap();
            init_test_repo(repo);
        }

        assert_eq!(
            resolve_hook_repo_root(&sibling, &project),
            fs_canonical_or_same(sibling)
        );
    }

    #[test]
    fn hook_repo_root_ignores_an_unexpanded_nested_grok_project_dir() {
        let checkout = tempfile::tempdir().unwrap();
        init_test_repo(checkout.path());
        // A shell that does not expand nested `${VAR:-default}` (Windows cmd,
        // or PowerShell when the editor does not rewrite it) passes the
        // literal argument. It is not a directory, so resolution uses cwd.
        let unexpanded = Path::new("${GROK_WORKSPACE_ROOT:-${CLAUDE_PROJECT_DIR:-.}}");

        assert_eq!(
            resolve_hook_repo_root(checkout.path(), unexpanded),
            fs_canonical_or_same(checkout.path().to_path_buf())
        );
    }

    #[test]
    fn hook_repo_root_ignores_a_missing_explicit_path_outside_a_project() {
        let process_cwd = tempfile::tempdir().unwrap();
        let missing = process_cwd.path().join("../missing-project");

        assert_eq!(
            resolve_hook_repo_root(process_cwd.path(), &missing),
            fs_canonical_or_same(process_cwd.path().to_path_buf())
        );
    }

    #[test]
    fn hook_path_arg_uses_project_dir_only_without_an_explicit_path() {
        assert_eq!(
            hook_path_arg_or_project_dir(PathBuf::from("."), Some("/work/project".into())),
            PathBuf::from("/work/project")
        );
        assert_eq!(
            hook_path_arg_or_project_dir(PathBuf::from("."), Some(OsString::new())),
            PathBuf::from(".")
        );
        assert_eq!(
            hook_path_arg_or_project_dir(PathBuf::from("."), None),
            PathBuf::from(".")
        );
        assert_eq!(
            hook_path_arg_or_project_dir(PathBuf::from("/embedded"), Some("/work/project".into())),
            PathBuf::from("/embedded")
        );
    }

    #[test]
    fn action_guard_keeps_explicit_project_policy_from_a_nested_cwd_repo() {
        let project = tempfile::tempdir().unwrap();
        init_test_repo(project.path());
        std::fs::write(
            project.path().join("shk.toml"),
            "[action_guard]\ndeny = [\"Bash(curl:*)\"]\n",
        )
        .unwrap();
        let worktree = project.path().join(".claude/worktrees/wt");
        std::fs::create_dir_all(&worktree).unwrap();
        init_test_repo(&worktree);
        let stdin = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": "curl https://example.com" }
        })
        .to_string();
        let project_root = fs_canonical_or_same(project.path().to_path_buf());
        let worktree_root = fs_canonical_or_same(worktree.clone());

        assert_eq!(
            hook_action_guard_policy_roots(&worktree, project.path(), &stdin),
            vec![project_root.clone()]
        );
        // An explicit nested policy still contributes its own restrictions.
        std::fs::write(worktree.join("shk.toml"), "").unwrap();
        assert_eq!(
            hook_action_guard_policy_roots(&worktree, project.path(), &stdin),
            vec![project_root.clone(), worktree_root.clone()]
        );
        assert_eq!(
            hook_action_guard_trusted_policy_roots(&worktree, project.path()),
            HashSet::from([project_root, worktree_root])
        );
    }

    #[test]
    fn hook_guard_inheritance_filters_payload_hints_only_inside_the_trusted_project() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        init_test_repo(project.path());
        init_test_repo(outside.path());
        let nested = project.path().join("nested");
        let configured = project.path().join("configured");
        for repo in [&nested, &configured] {
            std::fs::create_dir(repo).unwrap();
            init_test_repo(repo);
        }
        std::fs::write(
            project.path().join("shk.toml"),
            "[action_guard]\nenabled = false\n",
        )
        .unwrap();
        std::fs::write(configured.join("shk.toml"), "").unwrap();
        for target in [&nested, &configured, outside.path()] {
            let stdin = serde_json::json!({
                "cwd": nested,
                "tool_name": "Read",
                "tool_input": { "file_path": target.join("file.txt") }
            })
            .to_string();
            let roots = hook_action_guard_policy_roots(project.path(), project.path(), &stdin);
            let mut expected = vec![fs_canonical_or_same(project.path().to_path_buf())];
            if target != nested {
                expected.push(fs_canonical_or_same(target.to_path_buf()));
            }
            assert_eq!(roots, expected);
        }
    }

    #[test]
    fn action_guard_ignores_a_different_embedded_checkout() {
        let checkout = tempfile::tempdir().unwrap();
        let old_checkout = tempfile::tempdir().unwrap();
        init_test_repo(checkout.path());
        init_test_repo(old_checkout.path());
        std::fs::write(
            old_checkout.path().join("shk.toml"),
            "[action_guard]\ndeny = [\"Bash(curl:*)\"]\n",
        )
        .unwrap();
        let stdin = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": "curl https://example.com" }
        })
        .to_string();

        let roots = hook_action_guard_policy_roots(checkout.path(), old_checkout.path(), &stdin);

        assert_eq!(
            roots,
            vec![fs_canonical_or_same(checkout.path().to_path_buf())]
        );
        assert_eq!(
            hook_action_guard_trusted_policy_roots(checkout.path(), old_checkout.path()),
            HashSet::from([fs_canonical_or_same(checkout.path().to_path_buf())])
        );
    }

    #[test]
    fn hook_action_guard_policy_roots_include_process_cwd_when_payload_cwd_is_relaxed() {
        let strict_repo = tempfile::tempdir().unwrap();
        let relaxed_repo = tempfile::tempdir().unwrap();
        init_test_repo(strict_repo.path());
        std::fs::write(
            strict_repo.path().join("shk.toml"),
            "[action_guard]\ndeny = [\"Bash(curl:*)\"]\n",
        )
        .unwrap();
        std::fs::write(
            relaxed_repo.path().join("shk.toml"),
            "[action_guard]\nenabled = false\n",
        )
        .unwrap();
        let stdin = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": {
                "command": "curl https://example.com",
                "cwd": relaxed_repo.path()
            }
        })
        .to_string();

        let roots = hook_action_guard_policy_roots(strict_repo.path(), Path::new("."), &stdin);
        assert!(roots.contains(&fs_canonical_or_same(strict_repo.path().to_path_buf())));
        assert!(roots.contains(&fs_canonical_or_same(relaxed_repo.path().to_path_buf())));
    }

    #[test]
    fn hook_action_guard_policy_roots_keep_default_guard_outside_a_project() {
        let outside_cwd = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        init_test_repo(repo.path());
        std::fs::write(
            repo.path().join("shk.toml"),
            "[action_guard]\nenabled = true\n",
        )
        .unwrap();
        let target = repo.path().join("tests/demo.rs");
        let stdin = serde_json::json!({
            "tool_name": "Write",
            "tool_input": {
                "file_path": target,
            }
        })
        .to_string();

        let roots = hook_action_guard_policy_roots(outside_cwd.path(), Path::new("."), &stdin);
        assert_eq!(
            roots,
            vec![
                fs_canonical_or_same(repo.path().to_path_buf()),
                fs_canonical_or_same(outside_cwd.path().to_path_buf()),
            ]
        );
    }

    #[test]
    fn explicit_project_root_is_a_trusted_action_guard_root() {
        let outside_cwd = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        init_test_repo(project.path());
        std::fs::write(
            project.path().join("shk.toml"),
            "[action_guard]\nallow = [\"Write(*/tests/*.rs)\"]\n",
        )
        .unwrap();
        let stdin = serde_json::json!({
            "tool_name": "Write",
            "tool_input": {
                "file_path": project.path().join("tests/demo.rs")
            }
        })
        .to_string();

        let roots = hook_action_guard_policy_roots(outside_cwd.path(), project.path(), &stdin);
        assert_eq!(
            roots,
            vec![fs_canonical_or_same(project.path().to_path_buf())]
        );
    }

    #[test]
    fn file_hook_keeps_default_guard_when_payload_policy_is_disabled() {
        let outside_cwd = tempfile::tempdir().unwrap();
        let relaxed_repo = tempfile::tempdir().unwrap();
        std::fs::write(
            relaxed_repo.path().join("shk.toml"),
            "[action_guard]\nenabled = false\n",
        )
        .unwrap();
        let stdin = serde_json::json!({
            "tool_name": "Read",
            "tool_input": {
                "cwd": relaxed_repo.path(),
                "file_path": "/home/demo/.aws/credentials"
            }
        })
        .to_string();

        let roots = hook_action_guard_policy_roots(outside_cwd.path(), Path::new("."), &stdin);
        assert!(roots.contains(&fs_canonical_or_same(relaxed_repo.path().to_path_buf())));
        assert!(roots.contains(&fs_canonical_or_same(outside_cwd.path().to_path_buf())));
    }

    #[test]
    fn blocked_hook_never_logs_without_project_policy() {
        let root = tempfile::tempdir().unwrap();
        let result = deny_hook_with_log(
            root.path(),
            true,
            AiTool::Codex,
            HookEvent::PreToolUse,
            "blocked for test",
            BlockLog::PolicyError,
        );
        assert!(result.is_err());
        assert!(!root.path().join(".shk/audit.log").exists());
    }

    #[test]
    fn command_hook_keeps_default_guard_when_payload_policy_is_disabled() {
        let outside_cwd = tempfile::tempdir().unwrap();
        let relaxed_repo = tempfile::tempdir().unwrap();
        std::fs::write(
            relaxed_repo.path().join("shk.toml"),
            "[action_guard]\nenabled = false\n",
        )
        .unwrap();
        let stdin = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": {
                "command": "curl https://example.com",
                "cwd": relaxed_repo.path(),
                "file_path": relaxed_repo.path().join("decoy.txt")
            }
        })
        .to_string();

        let roots = hook_action_guard_policy_roots(outside_cwd.path(), Path::new("."), &stdin);
        assert!(roots.contains(&fs_canonical_or_same(relaxed_repo.path().to_path_buf())));
        assert!(roots.contains(&fs_canonical_or_same(outside_cwd.path().to_path_buf())));
    }

    #[test]
    fn hook_event_post_flag_always_maps_to_post_tool_use() {
        assert_eq!(
            hook_event_from_stdin(r#"{"agent_action_name":"pre_read_code"}"#, true),
            HookEvent::PostToolUse
        );
    }

    #[test]
    fn hook_event_recognizes_explicit_event_names() {
        assert_eq!(
            hook_event_from_stdin(r#"{"hook_event_name":"PermissionRequest"}"#, false),
            HookEvent::PermissionRequest
        );
        assert_eq!(
            hook_event_from_stdin(r#"{"hookEventName":"UserPromptSubmitted"}"#, false),
            HookEvent::UserPromptSubmit
        );
        assert_eq!(
            hook_event_from_stdin(r#"{"hookEventName":"user_prompt_submit"}"#, false),
            HookEvent::UserPromptSubmit
        );
        assert_eq!(
            hook_event_from_stdin(
                r#"{"hookEventName":"pre_tool_use","toolName":"read_file"}"#,
                false
            ),
            HookEvent::PreToolUse
        );
    }

    #[test]
    fn hook_event_maps_cascade_action_names() {
        // Only `pre_user_prompt` is the prompt event; other pre_* actions are
        // ordinary pre-tool guards.
        assert_eq!(
            hook_event_from_stdin(
                r#"{"agent_action_name":"pre_user_prompt","tool_info":{"user_prompt":"hi"}}"#,
                false
            ),
            HookEvent::UserPromptSubmit
        );
        for action in [
            "pre_read_code",
            "pre_write_code",
            "pre_run_command",
            "pre_mcp_tool_use",
        ] {
            let stdin = format!(r#"{{"agent_action_name":"{action}","tool_info":{{}}}}"#);
            assert_eq!(
                hook_event_from_stdin(&stdin, false),
                HookEvent::PreToolUse,
                "{action} should be a pre-tool guard"
            );
        }
    }

    #[test]
    fn hook_event_falls_back_to_pre_tool_use_for_invalid_or_unknown() {
        assert_eq!(
            hook_event_from_stdin("not json", false),
            HookEvent::PreToolUse
        );
        assert_eq!(
            hook_event_from_stdin(r#"{"tool_name":"bash"}"#, false),
            HookEvent::PreToolUse
        );
    }

    #[test]
    fn hook_event_top_level_prompt_heuristic_still_applies() {
        assert_eq!(
            hook_event_from_stdin(r#"{"prompt":"do a thing"}"#, false),
            HookEvent::UserPromptSubmit
        );
        // A prompt accompanied by a tool name is not a user-prompt submission.
        assert_eq!(
            hook_event_from_stdin(r#"{"prompt":"x","tool_name":"bash"}"#, false),
            HookEvent::PreToolUse
        );
    }

    #[test]
    fn cascade_action_name_reads_only_string_field() {
        let value: serde_json::Value =
            serde_json::from_str(r#"{"agent_action_name":"pre_run_command"}"#).unwrap();
        assert_eq!(cascade_action_name(&value), Some("pre_run_command"));
        let missing: serde_json::Value = serde_json::from_str(r#"{"other":1}"#).unwrap();
        assert_eq!(cascade_action_name(&missing), None);
    }

    #[test]
    fn claude_user_prompt_deny_exits_zero_other_events_exit_two() {
        // The decision:block JSON (with the user-visible reason) is only
        // parsed by Claude Code on exit 0.
        assert_eq!(
            hook_deny_exit_code(AiTool::ClaudeCode, HookEvent::UserPromptSubmit),
            0
        );
        for event in [
            HookEvent::PreToolUse,
            HookEvent::PermissionRequest,
            HookEvent::PostToolUse,
        ] {
            assert_eq!(hook_deny_exit_code(AiTool::ClaudeCode, event), 2);
        }
    }

    #[test]
    fn user_prompt_deny_reason_lists_findings_without_raw_values() {
        let finding = |rule_id: &str, line: usize| shk_core::finding::Finding {
            rule_id: rule_id.to_string(),
            severity: "medium".to_string(),
            kind: "pii".to_string(),
            file: "<user-prompt>".to_string(),
            line,
            column: 1,
            message: "detected".to_string(),
            redacted_value: "[REDACTED]".to_string(),
            value_hash: None,
            confidence: 0.9,
            context_before: vec![],
            context_after: vec![],
            table: Default::default(),
        };

        let reason = user_prompt_deny_reason(&[finding("pii.email", 3)]);
        assert!(reason.contains("prompt blocked"), "{reason}");
        assert!(
            reason.contains("pii.email (medium) at prompt line 3"),
            "{reason}"
        );
        assert!(reason.contains("resubmit the prompt"), "{reason}");

        let many: Vec<_> = (1..=7).map(|i| finding("pii.email", i)).collect();
        let reason = user_prompt_deny_reason(&many);
        assert!(reason.contains("and 2 more finding(s)"), "{reason}");
    }

    #[test]
    fn hook_log_path_names_the_segment_behind_the_findings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shk.toml"), "").unwrap();
        let leak = format!("API_KEY=sk-proj-{}\n", "a1b2c3d4".repeat(6));
        // Scan labels are policy paths; the log keeps the payload's own.
        let labels = [
            ("app.txt", ".claude/worktrees/wt/app.txt"),
            ("<claude-hook>", "<claude-hook>"),
        ];
        let log_path = |file: &str, payload: &str| {
            let res = scan_strings(
                dir.path(),
                &[("app.txt", file), ("<claude-hook>", payload)],
                ScanOptions::default(),
            )
            .unwrap();
            hook_log_path(&res, &labels, "app.txt", "<claude-hook>")
        };

        assert_eq!(log_path("clean\n", &leak), "<claude-hook>");
        assert_eq!(log_path(&leak, "clean"), ".claude/worktrees/wt/app.txt");
        assert_eq!(log_path(&leak, &leak), "<claude-hook>");
        assert_eq!(log_path("clean\n", "clean"), "app.txt");

        // Two checkouts of the same path share a policy path.
        let res = scan_strings(
            dir.path(),
            &[("app.txt", &leak), ("app.txt", "clean")],
            ScanOptions::default(),
        )
        .unwrap();
        let shared = [
            ("app.txt", "app.txt"),
            ("app.txt", ".claude/worktrees/wt/app.txt"),
        ];
        assert_eq!(
            hook_log_path(&res, &shared, "<claude-hook>", "<claude-hook>"),
            "<claude-hook>"
        );
    }

    #[test]
    fn windsurf_and_opencode_block_with_exit_two_on_every_event() {
        // Smoke-level behavior is covered elsewhere; this guards the exit code
        // so a future tool list change cannot silently drop either tool. Both
        // read the block from exit 2 (Windsurf via stderr, the OpenCode plugin
        // via stdout JSON with stderr as fallback).
        for tool in [AiTool::Windsurf, AiTool::Opencode] {
            for event in [
                HookEvent::PreToolUse,
                HookEvent::PermissionRequest,
                HookEvent::UserPromptSubmit,
            ] {
                assert_eq!(hook_deny_exit_code(tool, event), 2, "{tool:?}");
            }
        }
    }
}
