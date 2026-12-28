use clap::{ArgGroup, Args, Parser, Subcommand};
use clap_complete::Shell;
use shk_core::policy::{SecretStoreBackend, Severity};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "shk",
    version,
    about = "Local-first security harness for AI-assisted development",
    propagate_version = true
)]
pub struct Cli {
    /// Disable colored human-readable output.
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Resolve `shk.toml` and project-relative paths from this directory
    /// instead of the current working directory.
    #[arg(long, global = true, value_name = "DIR")]
    pub project_root: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Interactive first-run setup for policy, hooks, and agent skills
    Init {
        /// Use the strict starter policy profile.
        #[arg(long)]
        strict: bool,
        /// Overwrite existing managed files where supported.
        #[arg(long)]
        force: bool,
        /// Accept recommended defaults without prompting.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Install AI hooks in audit-only mode.
        #[arg(long, conflicts_with = "log_blocked")]
        audit: bool,
        /// Install blocking AI hooks that append metadata-only block entries to `.shk/audit.log`.
        #[arg(long, conflicts_with = "audit")]
        log_blocked: bool,
        /// AI tools to configure. Repeat the flag or separate values with commas.
        #[arg(long, value_enum, value_delimiter = ',')]
        tool: Vec<AiTool>,
        /// Skip Git pre-commit hook setup.
        #[arg(long)]
        no_git_hook: bool,
        /// Skip AI editor hook setup.
        #[arg(long)]
        no_ai_hooks: bool,
        /// Skip bundled agent skill setup.
        #[arg(long)]
        no_skills: bool,
        /// Skip npm/package-manager supply-chain hardening setup.
        #[arg(long)]
        no_npm_hardening: bool,
        /// Write AI hooks and skills to user-level config directories.
        #[arg(long)]
        global: bool,
        /// Apply supported AI-tool sandbox hardening while installing hooks.
        #[arg(long)]
        apply_sandbox: bool,
    },
    /// Scan repository or path for secrets and PII
    Scan {
        /// Hook commands may pass an env-var or command-substitution path that
        /// expands to an empty string; treat that like the `.` default instead
        /// of failing the hook process on argument parsing.
        #[arg(value_name = "PATH", default_value = ".", value_parser = scan_path_parser())]
        path: PathBuf,
        #[arg(long)]
        staged: bool,
        /// Scan files changed on this branch since the merge base with REV, e.g. origin/main.
        #[arg(long, value_name = "REV", conflicts_with_all = ["staged", "git_history"])]
        changed_since: Option<String>,
        /// Scan committed Git history reachable from refs.
        #[arg(long, conflicts_with = "staged")]
        git_history: bool,
        /// Show the Git history scan scope and candidate counts without scanning blob contents.
        #[arg(long, requires = "git_history")]
        preview: bool,
        /// Limit --git-history to a Git revision or revision range, e.g. main or HEAD~50..HEAD.
        #[arg(long = "ref", value_name = "REV", requires = "git_history")]
        git_history_ref: Option<String>,
        /// Limit --git-history to commits newer than this Git date expression, e.g. 30.days.ago.
        #[arg(long, value_name = "DATE", requires = "git_history")]
        since: Option<String>,
        /// Limit --git-history to the most recent N commits in the selected scope.
        #[arg(long, value_name = "N", requires = "git_history")]
        max_commits: Option<usize>,
        #[arg(long)]
        json: bool,
        /// Emit SARIF 2.1.0 for GitHub code scanning and compatible tools.
        #[arg(long, conflicts_with = "json")]
        sarif: bool,
        /// Include deterministic value hashes in JSON/SARIF output. Review before sharing reports.
        #[arg(long)]
        with_value_hash: bool,
        /// Show informational skip findings in human-readable output.
        #[arg(long)]
        verbose: bool,
        #[arg(long, value_enum, value_name = "SEVERITY")]
        fail_on: Option<SeverityArg>,
        /// Include binary files instead of emitting scan.binary_skipped info findings.
        #[arg(long)]
        include_binary: bool,
        /// Follow symlinks during repository traversal.
        #[arg(long)]
        follow_symlinks: bool,
        /// Scan build output (bundles, source maps) for embedded secrets.
        ///
        /// Ignores .gitignore and matches [scan] artifact_exclude relative to
        /// PATH instead of include/exclude. The per-file size limit is the
        /// larger of [scan] max_file_size_bytes and [scan]
        /// artifact_max_file_size_bytes (32 MiB by default), capped at 128 MiB.
        /// 0 or a value above 128 MiB in artifact_max_file_size_bytes is clamped
        /// and adds a low policy.artifact_max_file_size_bytes finding.
        #[arg(long, conflicts_with_all = [
            "staged",
            "changed_since",
            "git_history",
            "preview",
            "git_history_ref",
            "since",
            "max_commits",
            "hook_mode",
        ])]
        artifacts: bool,
        /// Also report which columns of CSV, TSV and Excel (.xlsx) files look sensitive.
        ///
        /// Columns are classified by [table.columns] in shk.toml, by their
        /// name, or by their values; names are never printed. The per-file
        /// size limit of these files is the larger of [scan] and [table]
        /// max_file_size_bytes (16 MiB by default).
        #[arg(long, conflicts_with_all = NOT_WITH_TABLE)]
        table: bool,
        /// With --table: treat the first row as data, not as a header.
        #[arg(long, requires = "table", conflicts_with_all = NOT_WITH_TABLE)]
        no_header: bool,
        /// With --table: the delimiter of every CSV and TSV file, as one ASCII
        /// character or `tab`. By default a comma, or a tab in .tsv files.
        #[arg(long, value_name = "CHAR", requires = "table", conflicts_with_all = NOT_WITH_TABLE, value_parser = parse_delimiter)]
        delimiter: Option<u8>,
        /// Interpret stdin as AI tool hook JSON and emit tool-specific hook output.
        #[arg(long, value_enum)]
        hook_mode: Option<AiTool>,
        /// Post-tool hook inbound scan — never blocks (always exits 0).
        #[arg(long, requires = "hook_mode")]
        post: bool,
        /// Audit-only scan: report findings but always exit 0.
        ///
        /// In hook mode this also appends metadata-only entries to `.shk/audit.log`.
        #[arg(long, conflicts_with = "log_blocked")]
        audit: bool,
        /// Blocking hook mode: append metadata-only block entries to `.shk/audit.log`.
        #[arg(long, conflicts_with = "audit", requires = "hook_mode")]
        log_blocked: bool,
    },
    /// Mask stdin or file (streaming-friendly line redaction)
    Mask {
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, value_enum)]
        redaction: Option<RedactionMode>,
        /// Minimum finding severity to mask.
        #[arg(long, value_enum, value_name = "SEVERITY")]
        min_severity: Option<SeverityArg>,
        /// Interpret stdin as AI tool hook JSON and return masked hook output.
        #[arg(long, value_enum)]
        hook_mode: Option<AiTool>,
        /// Post-tool hook inbound masking mode.
        #[arg(long)]
        post: bool,
        /// Replace selected PII with deterministic tokens instead of [REDACTED].
        #[arg(long)]
        pseudonymize: bool,
        /// Accept inferred columns / key creation without prompting.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Show the column plan without writing files or creating a key.
        #[arg(long)]
        dry_run: bool,
        /// Override [pseudonymize.columns], e.g. Email:email,Tel:phone.
        #[arg(long, value_name = "SPEC")]
        columns: Option<String>,
        /// Treat the first row as data, not a header.
        #[arg(long)]
        no_header: bool,
        /// Fail if this project has no pseudonymize key yet.
        #[arg(long)]
        no_create_key: bool,
        /// Force table or text handling.
        #[arg(long, value_enum)]
        mode: Option<PseudonymizeModeArg>,
        /// Force CSV/TSV table parsing (useful for stdin).
        #[arg(long, value_enum)]
        format: Option<PseudonymizeFormatArg>,
        /// Sheet name or 1-based index for xlsx table mode.
        #[arg(long)]
        sheet: Option<String>,
        /// Encrypted restore map path. Must end with `.shk-map`.
        #[arg(long, value_name = "PATH")]
        map: Option<PathBuf>,
        /// Scan the written output and exit 1 if PII or secrets remain.
        /// This is a leftover check, not a sufficiency guarantee.
        #[arg(long)]
        check_remaining: bool,
    },
    /// Manage deterministic pseudonymization keys and restore maps
    Pseudonymize {
        #[command(subcommand)]
        cmd: PseudonymizeCmd,
    },
    /// Scan or mask the OS clipboard text
    Clipboard {
        #[command(subcommand)]
        cmd: ClipboardCmd,
    },
    /// Generate shell completion scripts
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Show project health and CLI status
    Status,
    /// Preview metadata-only `.shk/audit.log` entries
    Audit {
        #[arg(value_name = "PATH", default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
        /// Limit to entries newer than this duration, e.g. 7d, 24h, 30m.
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,
        #[arg(long, value_enum)]
        tool: Option<AiTool>,
        #[arg(long, value_enum, value_name = "REASON")]
        reason: Option<AuditReasonArg>,
        /// Maximum recent events to show in human output and JSON.
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Omit display paths from recent event rows.
        #[arg(long)]
        no_paths: bool,
    },
    /// Audit MCP server configurations without starting any servers
    Mcp {
        #[command(subcommand)]
        cmd: McpCmd,
    },
    /// (experimental) Check dependencies against known vulnerabilities and malicious packages. Rule ids and settings may still change.
    Deps {
        #[command(subcommand)]
        cmd: DepsCmd,
    },
    /// Project diagnostics
    Doctor {
        #[command(subcommand)]
        cmd: Option<DoctorCmd>,
        #[arg(long)]
        json: bool,
        /// Return exit code 1 when the full doctor suite reports advisory warnings.
        #[arg(long)]
        strict: bool,
    },
    /// Hook installation (Git pre-commit and AI editor hooks)
    Hooks {
        #[command(subcommand)]
        cmd: HooksCmd,
    },
    /// Policy file helpers
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Generate allowlist entries from scan reports
    Allowlist {
        #[command(subcommand)]
        cmd: AllowlistCmd,
    },
    /// Generate CI configuration
    Ci {
        #[command(subcommand)]
        cmd: CiCmd,
    },
    /// Manage AI tool skills bundled with shk
    Skills {
        #[command(subcommand)]
        cmd: SkillsCmd,
    },
    /// Secure local environment helpers
    Env {
        #[command(subcommand)]
        cmd: EnvCmd,
    },
    /// Push dotenv payloads into external secret managers
    Secrets {
        #[command(subcommand)]
        cmd: SecretsCmd,
    },
}

#[derive(Subcommand)]
pub enum McpCmd {
    /// Statically audit MCP server configurations (no server execution)
    Audit {
        /// Project root to scan for client configs
        #[arg(value_name = "PATH", default_value = ".")]
        path: PathBuf,
        /// Also scan user-level (home directory) client configs
        #[arg(long)]
        global: bool,
        #[arg(long, conflicts_with = "sarif")]
        json: bool,
        /// Emit SARIF 2.1.0 for GitHub code scanning and compatible tools.
        #[arg(long, conflicts_with = "json")]
        sarif: bool,
        /// Minimum severity that causes exit code 1 (default: high)
        #[arg(long, value_enum, value_name = "SEVERITY")]
        fail_on: Option<SeverityArg>,
        /// Show informational findings in human output
        #[arg(long)]
        verbose: bool,
    },
}

#[derive(Subcommand)]
pub enum DepsCmd {
    /// (experimental) Check the Cargo.lock files below PATH against the local advisory index. Rule ids and settings may still change.
    Audit {
        /// Directory to look for Cargo.lock files in
        #[arg(value_name = "PATH", default_value = ".")]
        path: PathBuf,
        #[arg(long, conflicts_with = "sarif")]
        json: bool,
        /// Emit SARIF 2.1.0 for GitHub code scanning and compatible tools.
        #[arg(long, conflicts_with = "json")]
        sarif: bool,
        /// Minimum severity that causes exit code 1 (default: [thresholds].deps_fail_on, then default_fail_on)
        #[arg(long, value_enum, value_name = "SEVERITY")]
        fail_on: Option<SeverityArg>,
        /// Download the advisory data first; if that fails, audit with the existing index
        #[arg(long)]
        update: bool,
        /// Show informational findings in human output
        #[arg(long)]
        verbose: bool,
    },
    /// (experimental) Download the OSV crates.io advisory data and rebuild the local index. Rule ids and settings may still change.
    Update,
}

#[derive(Subcommand)]
pub enum ClipboardCmd {
    /// Scan clipboard text for secrets and PII
    Scan {
        #[arg(long)]
        json: bool,
        /// Show informational skip findings in human-readable output.
        #[arg(long)]
        verbose: bool,
        #[arg(long, value_enum, value_name = "SEVERITY")]
        fail_on: Option<SeverityArg>,
    },
    /// Internal: hold clipboard contents alive on Linux (reads text from stdin)
    #[command(hide = true)]
    Hold,
    /// Mask clipboard text and print the redacted result
    Mask {
        #[arg(long)]
        json: bool,
        /// Replace the clipboard contents with the masked text.
        #[arg(long)]
        write: bool,
        #[arg(long, value_enum)]
        redaction: Option<RedactionMode>,
        /// Minimum finding severity to mask.
        #[arg(long, value_enum, value_name = "SEVERITY")]
        min_severity: Option<SeverityArg>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum PseudonymizeModeArg {
    Table,
    Text,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum PseudonymizeFormatArg {
    Csv,
    Tsv,
}

#[derive(Subcommand)]
pub enum PseudonymizeCmd {
    /// Show, rotate, delete, or hand off the project pseudonymize key
    Key {
        #[command(subcommand)]
        cmd: PseudonymizeKeyCmd,
    },
    /// Restore originals from an encrypted `.shk-map`
    Restore {
        #[arg(long, value_name = "PATH")]
        file: PathBuf,
        #[arg(long, value_name = "PATH")]
        map: PathBuf,
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum PseudonymizeKeyCmd {
    /// Show the key fingerprint and store backend (never the raw material)
    Show,
    /// Replace the project key. Existing tokens become unlinkable.
    Rotate {
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Delete the project key
    Delete {
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Print team handoff instructions without printing raw material
    Export {
        /// Show safe handoff instructions without printing the key material.
        #[arg(long, required = true)]
        instructions: bool,
    },
    /// Import material from stdin into the configured store
    Import {
        #[arg(long)]
        stdin: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum AuditReasonArg {
    /// Any entry with `"event": "blocked"`.
    Blocked,
    /// Blocked because findings met the fail threshold.
    FindingThreshold,
    /// Blocked by action guard.
    ActionGuard,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum AiTool {
    Antigravity,
    ClaudeCode,
    Codex,
    Copilot,
    Cursor,
    /// Grok Build (`.grok/hooks/*.json` + `~/.grok/hooks/*.json`).
    Grok,
    /// OpenCode (managed plugin; `.opencode/plugins/` + `~/.config/opencode/plugins/`).
    Opencode,
    /// Windsurf (Cascade hooks; `.windsurf/` + `~/.codeium/windsurf/`).
    Windsurf,
}

impl AiTool {
    /// Every tool, in install and desktop display order. A test checks this
    /// against the CLI variants, so adding a tool cannot stop at the enum.
    pub const fn all() -> [Self; 8] {
        [
            Self::ClaudeCode,
            Self::Codex,
            Self::Cursor,
            Self::Copilot,
            Self::Antigravity,
            Self::Grok,
            Self::Opencode,
            Self::Windsurf,
        ]
    }

    pub fn kebab_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Copilot => "copilot",
            Self::Cursor => "cursor",
            Self::Grok => "grok",
            Self::Opencode => "opencode",
            Self::Windsurf => "windsurf",
        }
    }

    /// Environment variables the editor sets on every hook process to the
    /// project directory, in order of preference. Empty when it provides none.
    pub fn project_dir_envs(self) -> &'static [&'static str] {
        match self {
            Self::ClaudeCode => &["CLAUDE_PROJECT_DIR"],
            // Grok Build's Terminal UI documents `GROK_WORKSPACE_ROOT`; older
            // builds set `CLAUDE_PROJECT_DIR` instead. A value whose path does
            // not exist is skipped, in this order, before cwd.
            Self::Grok => &["GROK_WORKSPACE_ROOT", "CLAUDE_PROJECT_DIR"],
            Self::Cursor => &["CURSOR_PROJECT_DIR"],
            // The OpenCode plugin passes the project directory as the scan path.
            Self::Antigravity | Self::Codex | Self::Copilot | Self::Opencode | Self::Windsurf => {
                &[]
            }
        }
    }

    pub fn integration_tool(self) -> shk_integrations::AiHookTool {
        match self {
            Self::Antigravity => shk_integrations::AiHookTool::Antigravity,
            Self::ClaudeCode => shk_integrations::AiHookTool::ClaudeCode,
            Self::Codex => shk_integrations::AiHookTool::Codex,
            Self::Copilot => shk_integrations::AiHookTool::Copilot,
            Self::Cursor => shk_integrations::AiHookTool::Cursor,
            Self::Grok => shk_integrations::AiHookTool::Grok,
            Self::Opencode => shk_integrations::AiHookTool::Opencode,
            Self::Windsurf => shk_integrations::AiHookTool::Windsurf,
        }
    }
}
#[derive(Subcommand)]
pub enum DoctorCmd {
    /// Check the latest released version
    Version,
    /// Check ignore coverage for Git and AI tools
    Ignore {
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
        #[arg(long)]
        fix: bool,
    },
    /// Check .env-style files at project root
    Env {
        #[arg(long)]
        dotenvx: bool,
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
    },
    /// Check GitHub Actions workflows for `persist-credentials: false` on checkout
    Workflows {
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
        /// Add `persist-credentials: false` to checkout steps that are missing it.
        #[arg(long)]
        fix: bool,
    },
}

#[derive(Subcommand)]
pub enum HooksCmd {
    /// Install Git pre-commit hook (runs `shk scan --staged`)
    Install {
        #[arg(long, help = "Explicit alias for the default pre-commit hook.")]
        pre_commit: bool,
    },
    /// Configure hooks for supported AI editors
    InstallAi {
        #[arg(
            long,
            help = "Append `--audit` to hook commands (non-blocking adoption).",
            conflicts_with = "log_blocked"
        )]
        audit: bool,
        #[arg(
            long,
            help = "Append `--log-blocked` to hook commands (blocked pre events plus post audit entries in `.shk/audit.log`).",
            conflicts_with = "audit"
        )]
        log_blocked: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(
            long,
            help = "Write user-level configs (~/.cursor, ~/.codex, ~/.claude, ~/.grok, ~/.gemini/config, ~/.copilot, ~/.codeium/windsurf, ~/.config/opencode)."
        )]
        global: bool,
        #[arg(long, value_enum)]
        tool: Option<AiTool>,
        /// Cursor and Grok Build hooks: sets `failClosed` on blocking entries, so a
        /// hook that crashes or times out denies the action.
        #[arg(long)]
        fail_closed: bool,
        /// Claude Code: merge recommended permissions.deny action guard entries.
        /// Antigravity: print recommended permission Deny list entries to add
        /// manually (Antigravity permissions are managed in its settings UI).
        #[arg(long)]
        apply_deny: bool,
        /// Apply supported sandbox hardening for Claude Code and Codex.
        ///
        /// Cursor and Grok Build have no sandbox setting shk can write; for them this
        /// enables fail-closed managed hooks instead.
        #[arg(long)]
        apply_sandbox: bool,
    },
}

#[derive(Subcommand)]
pub enum PolicyCmd {
    /// Create starter `shk.toml`
    Init {
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum AllowlistCmd {
    /// Print TOML [[allowlist]] suggestions from `shk scan --json` output.
    Suggest {
        /// JSON report file produced by `shk scan --json`; use `-` for stdin.
        #[arg(long = "from", value_name = "FILE")]
        from: PathBuf,
        /// Prefer value_hash suggestions when the report contains value_hash metadata.
        #[arg(long)]
        value_hash: bool,
        /// Reason to include in each suggested entry.
        #[arg(long)]
        reason: Option<String>,
        /// Expiration date to include, formatted as YYYY-MM-DD.
        #[arg(long)]
        expires: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum CiCmd {
    /// Create CI workflow files
    Init {
        #[command(subcommand)]
        provider: CiInitProvider,
    },
}

#[derive(Subcommand)]
pub enum CiInitProvider {
    /// Create a GitHub Actions workflow
    Github(GithubCiArgs),
}

/// Default release tag embedded in generated CI workflows (`v` + crate version).
const DEFAULT_SHK_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

#[derive(Args)]
pub struct GithubCiArgs {
    /// Scan mode: blocking fails CI at or above --fail-on; audit always exits 0.
    #[arg(long, value_enum, default_value_t = CiModeArg::Blocking)]
    pub mode: CiModeArg,
    /// Severity threshold for blocking mode (info | low | medium | high | critical).
    /// Optional so the CLI can detect explicit overrides — useful for warning when
    /// `--mode audit` is combined with an explicit `--fail-on`. Defaults to `high`
    /// when unset; the help text below documents the effective default.
    #[arg(
        long,
        value_enum,
        value_name = "SEVERITY",
        help = "Severity threshold for blocking mode [default: high]"
    )]
    pub fail_on: Option<SeverityArg>,
    /// Path passed to `shk scan`.
    #[arg(long, default_value = ".")]
    pub path: String,
    /// GitHub owner/repository that hosts shk releases.
    #[arg(long, default_value = "Kazuki-tam/security-harness-kit")]
    pub repo: String,
    /// shk release version to install, or `latest` (e.g. `v0.2.3`).
    #[arg(long = "shk-version", default_value = DEFAULT_SHK_VERSION)]
    pub shk_version: String,
    /// Emit SARIF and upload it to GitHub code scanning.
    ///
    /// The generated workflow grants `security-events: write`. Private repositories
    /// require GitHub Code Security to be enabled.
    #[arg(long)]
    pub upload_sarif: bool,
    /// Workflow destination path.
    #[arg(long, default_value = ".github/workflows/shk.yml")]
    pub output: PathBuf,
    /// Print the workflow without writing it.
    #[arg(long)]
    pub dry_run: bool,
    /// Overwrite an existing workflow file.
    #[arg(long)]
    pub force: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum CiModeArg {
    Blocking,
    Audit,
}

/// clap-validated severity shared by every subcommand that synthesises a scan threshold.
/// Unknown values are rejected at the CLI parsing layer with the standard clap error.
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum RedactionMode {
    Full,
    Match,
    Partial,
}

#[derive(Subcommand)]
pub enum SkillsCmd {
    /// List built-in skills available for installation
    List,
    /// Show installation status for all supported tools
    Status,
    /// Install the shk skill for supported AI tools
    Install {
        /// Target tool (default: all)
        #[arg(long, value_enum)]
        tool: Option<SkillToolArg>,
        /// Write to the tool's user-level skills directory instead of the project (`--dry-run` shows the paths)
        #[arg(long)]
        global: bool,
        /// Print planned changes without writing
        #[arg(long)]
        dry_run: bool,
        /// Overwrite an existing skill file
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum EnvCmd {
    /// Encrypt a dotenv-style file with shk native encryption
    Encrypt(EnvEncryptArgs),
    /// Decrypt an encrypted dotenv file with shk native keys
    Decrypt(EnvDecryptArgs),
    /// Run a command with encrypted dotenv files decrypted in-memory
    Run(EnvRunArgs),
    /// Import local decryption keys and show safe handoff instructions
    Key {
        #[command(subcommand)]
        cmd: EnvKeyCmd,
    },
    /// Store and inject dotenvx private keys with the configured secret store
    Dotenvx {
        #[command(subcommand)]
        cmd: DotenvxCmd,
    },
}

#[derive(Args)]
pub struct EnvEncryptArgs {
    /// Source file.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Destination file. Required so plaintext is never printed accidentally.
    #[arg(
        short = 'o',
        long = "output",
        value_name = "FILE",
        required_unless_present = "in_place"
    )]
    pub output: Option<PathBuf>,
    /// Encrypt only: replace the source file contents with encrypted data.
    #[arg(long, conflicts_with = "output")]
    pub in_place: bool,
    /// Key environment label. Use default for the project default key.
    #[arg(long = "env", default_value = "default")]
    pub env: String,
    /// Use this exact DOTENV_PRIVATE_KEY* variable name.
    #[arg(long = "key")]
    pub key: Option<String>,
    /// Overwrite an existing output file.
    #[arg(long)]
    pub force: bool,
    /// Encrypt only: delete the source file after the encrypted output is written.
    #[arg(long)]
    pub remove_source: bool,
}

#[derive(Args)]
pub struct EnvDecryptArgs {
    /// Source file.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Destination file. Required so plaintext is never printed accidentally.
    #[arg(short = 'o', long = "output", value_name = "FILE", required = true)]
    pub output: PathBuf,
    /// Key environment label. Use default for the project default key.
    #[arg(long = "env", default_value = "default")]
    pub env: String,
    /// Use this exact DOTENV_PRIVATE_KEY* variable name.
    #[arg(long = "key")]
    pub key: Option<String>,
    /// Overwrite an existing output file.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct EnvRunArgs {
    /// Encrypted dotenv file to load. Repeat as needed. Defaults to .env when omitted.
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub files: Vec<PathBuf>,
    /// Only use this exact DOTENV_PRIVATE_KEY* variable. Repeat as needed.
    #[arg(long = "key")]
    pub keys: Vec<String>,
    /// Only use DOTENV_PRIVATE_KEY_<ENV>. Use `default` for DOTENV_PRIVATE_KEY.
    #[arg(long = "env")]
    pub envs: Vec<String>,
    /// Redact decrypted values in the command's stdout and stderr, even on a terminal.
    #[arg(long, conflicts_with = "no_redact")]
    pub redact: bool,
    /// Do not redact decrypted values in the command's output (prints a warning).
    #[arg(long)]
    pub no_redact: bool,
    /// Command to run after env values are decrypted.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Subcommand)]
pub enum EnvKeyCmd {
    /// Import a DOTENV_PRIVATE_KEY* value into the configured secret store
    Import(EnvKeyImportArgs),
    /// List stored native shk private key names for this project
    List,
    /// Delete stored native shk private keys for this project
    Delete(EnvKeyDeleteArgs),
    /// Show safe local handoff instructions without printing key material
    Export(EnvKeyExportArgs),
    /// Migrate stored keys between secret store backends
    Migrate(EnvKeyMigrateArgs),
}

#[derive(Args)]
pub struct EnvKeyImportArgs {
    /// Key environment label. Use default for DOTENV_PRIVATE_KEY.
    #[arg(long = "env", default_value = "default")]
    pub env: String,
    /// Use this exact DOTENV_PRIVATE_KEY* variable name.
    #[arg(long = "key")]
    pub key: Option<String>,
    /// Read the private key from stdin instead of prompting.
    #[arg(long)]
    pub stdin: bool,
    /// Replace an existing stored key.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("target")
        .required(true)
        .multiple(false)
        .args(["all", "key", "env"])
))]
pub struct EnvKeyDeleteArgs {
    /// Delete every indexed native shk private key for this project.
    #[arg(long)]
    pub all: bool,
    /// Delete this exact DOTENV_PRIVATE_KEY* variable.
    #[arg(long)]
    pub key: Option<String>,
    /// Delete DOTENV_PRIVATE_KEY_<ENV>. Use `default` for DOTENV_PRIVATE_KEY.
    #[arg(long)]
    pub env: Option<String>,
}

#[derive(Args)]
pub struct EnvKeyExportArgs {
    /// Key environment label. Use default for DOTENV_PRIVATE_KEY.
    #[arg(long = "env", default_value = "default")]
    pub env: String,
    /// Use this exact DOTENV_PRIVATE_KEY* variable name.
    #[arg(long = "key")]
    pub key: Option<String>,
    /// Show safe handoff instructions without printing the private key.
    #[arg(long, required = true)]
    pub instructions: bool,
}

#[derive(Args)]
pub struct EnvKeyMigrateArgs {
    /// Destination secret store backend.
    #[arg(long = "to")]
    pub to: SecretStoreBackend,
}

#[derive(Subcommand)]
pub enum DotenvxCmd {
    /// Import DOTENV_PRIVATE_KEY* entries from a .env.keys file
    ImportKeys {
        #[arg(value_name = "FILE", default_value = ".env.keys")]
        file: PathBuf,
    },
    /// List stored dotenvx private key names for this project
    List,
    /// Delete stored dotenvx private keys for this project
    Delete(DotenvxDeleteArgs),
    /// Run dotenvx with private keys injected from the configured secret store
    Run(DotenvxRunArgs),
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("target")
        .required(true)
        .multiple(false)
        .args(["all", "key", "env"])
))]
pub struct DotenvxDeleteArgs {
    /// Delete every stored dotenvx private key for this project.
    #[arg(long)]
    pub all: bool,
    /// Delete this exact DOTENV_PRIVATE_KEY* variable.
    #[arg(long)]
    pub key: Option<String>,
    /// Delete DOTENV_PRIVATE_KEY_<ENV>. Use `default` for DOTENV_PRIVATE_KEY.
    #[arg(long)]
    pub env: Option<String>,
}

#[derive(Args)]
pub struct DotenvxRunArgs {
    /// dotenvx executable to invoke.
    #[arg(long, default_value = "dotenvx")]
    pub dotenvx_bin: String,
    /// Pass one or more dotenvx env files, e.g. `-f .env.production`.
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub files: Vec<PathBuf>,
    /// Only inject this exact DOTENV_PRIVATE_KEY* variable. Repeat as needed.
    #[arg(long = "key")]
    pub keys: Vec<String>,
    /// Only inject DOTENV_PRIVATE_KEY_<ENV>. Use `default` for DOTENV_PRIVATE_KEY.
    #[arg(long = "env")]
    pub envs: Vec<String>,
    /// Command to run after `dotenvx run --`.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Subcommand)]
pub enum SecretsCmd {
    /// Push a dotenv file to AWS Secrets Manager or GCP Secret Manager
    Push(SecretsPushArgs),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum SecretProviderArg {
    Aws,
    Gcp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum SecretsPushModeArg {
    Blob,
    PerKey,
}

#[derive(Args)]
pub struct SecretsPushArgs {
    /// Read provider settings from [secrets.profiles.<name>] in shk.toml.
    #[arg(long)]
    pub profile: Option<String>,
    /// Secret manager provider.
    #[arg(long, value_enum)]
    pub provider: Option<SecretProviderArg>,
    /// Blob mode target secret name.
    #[arg(long, conflicts_with = "target_prefix")]
    pub target: Option<String>,
    /// Per-key mode target prefix.
    #[arg(long, conflicts_with = "target")]
    pub target_prefix: Option<String>,
    /// Source dotenv file.
    #[arg(long = "from", value_name = "FILE")]
    pub source: Option<PathBuf>,
    /// Push mode: blob stores the whole file; per-key stores each dotenv key separately.
    #[arg(long, value_enum)]
    pub mode: Option<SecretsPushModeArg>,
    /// Backward-compatible shorthand for --mode per-key.
    #[arg(long, hide = true, conflicts_with = "mode")]
    pub per_key: bool,
    /// Print planned writes without invoking provider CLIs.
    #[arg(long)]
    pub dry_run: bool,
    /// Append metadata-only audit entries.
    #[arg(long)]
    pub audit: bool,
    /// Prompt before writing.
    #[arg(long)]
    pub confirm: bool,
    /// Skip confirmation prompts.
    #[arg(long)]
    pub yes: bool,
    /// Create provider secrets when they are missing.
    #[arg(long)]
    pub create_if_missing: bool,
    /// Treat lint warnings as failures.
    #[arg(long)]
    pub strict: bool,
    /// Skip the pre-push PII scan.
    #[arg(long)]
    pub no_scan: bool,
    /// AWS region. Otherwise delegated to AWS CLI environment/config.
    #[arg(long)]
    pub region: Option<String>,
    /// GCP project. Otherwise delegated to gcloud environment/config.
    #[arg(long)]
    pub project: Option<String>,
    /// GCP location, defaulting to global.
    #[arg(long)]
    pub location: Option<String>,
    /// Expected environment name used by dotenv lint checks.
    #[arg(long)]
    pub expected_env: Option<String>,
}

fn scan_path_parser() -> impl clap::builder::TypedValueParser<Value = PathBuf> {
    use clap::builder::TypedValueParser;

    clap::builder::OsStringValueParser::new().map(|raw| {
        if raw.is_empty() {
            PathBuf::from(".")
        } else {
            PathBuf::from(raw)
        }
    })
}

/// Options of `shk scan` that `--table` and its own options reject. The
/// history options only `require` --git-history, and clap waives a requirement
/// when the required flag conflicts, so each one is listed.
const NOT_WITH_TABLE: [&str; 8] = [
    "git_history",
    "preview",
    "git_history_ref",
    "since",
    "max_commits",
    "artifacts",
    "sarif",
    "hook_mode",
];

fn parse_delimiter(value: &str) -> Result<u8, String> {
    match value.as_bytes() {
        b"tab" | b"\\t" => Ok(b'\t'),
        [byte]
            if *byte == b'\t'
                || *byte == b' '
                || (byte.is_ascii_punctuation() && *byte != b'"') =>
        {
            Ok(*byte)
        }
        _ => Err("expected `tab` or one ASCII punctuation character other than `\"`".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Parser, error::ErrorKind};

    #[test]
    fn secrets_push_accepts_per_key_shorthand() {
        let cli = Cli::try_parse_from(["shk", "secrets", "push", "--per-key"])
            .expect("--per-key should remain available as a compatibility shorthand");

        let Commands::Secrets {
            cmd: SecretsCmd::Push(args),
        } = cli.command
        else {
            panic!("expected secrets push command");
        };

        assert!(args.per_key);
        assert_eq!(args.mode, None);
    }

    #[test]
    fn secrets_push_rejects_per_key_shorthand_with_mode() {
        let err =
            match Cli::try_parse_from(["shk", "secrets", "push", "--mode", "per-key", "--per-key"])
            {
                Ok(_) => panic!("--mode and --per-key should not both be accepted"),
                Err(err) => err,
            };

        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn secrets_push_rejects_target_and_target_prefix_together() {
        let err = match Cli::try_parse_from([
            "shk",
            "secrets",
            "push",
            "--target",
            "app/prod",
            "--target-prefix",
            "app/prod/",
        ]) {
            Ok(_) => panic!("--target and --target-prefix should not both be accepted"),
            Err(err) => err,
        };

        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn scan_rejects_audit_with_log_blocked() {
        let err = match Cli::try_parse_from([
            "shk",
            "scan",
            ".",
            "--hook-mode",
            "cursor",
            "--audit",
            "--log-blocked",
        ]) {
            Ok(_) => panic!("--audit and --log-blocked should not both be accepted"),
            Err(err) => err,
        };

        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn scan_treats_empty_path_arg_as_default() {
        let cli = Cli::try_parse_from(["shk", "scan", ""])
            .expect("empty PATH from an unexpanded hook variable must parse");
        let Commands::Scan { path, .. } = cli.command else {
            panic!("expected scan command");
        };
        assert_eq!(path, PathBuf::from("."));
    }

    #[cfg(unix)]
    #[test]
    fn scan_accepts_non_utf8_path() {
        use std::os::unix::ffi::OsStringExt;

        let path = std::ffi::OsString::from_vec(vec![b'p', b'a', b't', b'h', 0xff]);
        let cli = Cli::try_parse_from([
            std::ffi::OsString::from("shk"),
            std::ffi::OsString::from("scan"),
            path.clone(),
        ])
        .expect("scan paths must not be restricted to UTF-8");
        let Commands::Scan {
            path: parsed_path, ..
        } = cli.command
        else {
            panic!("expected scan command");
        };
        assert_eq!(parsed_path, PathBuf::from(path));
    }

    #[test]
    fn scan_accepts_audit_without_hook_mode() {
        let cli = Cli::try_parse_from(["shk", "scan", ".", "--sarif", "--audit"])
            .expect("CI audit scans should parse without hook mode");

        let Commands::Scan {
            sarif,
            audit,
            hook_mode,
            ..
        } = cli.command
        else {
            panic!("expected scan command");
        };

        assert!(sarif);
        assert!(audit);
        assert!(hook_mode.is_none());
    }

    #[test]
    fn clipboard_mask_accepts_write_and_json() {
        let cli = Cli::try_parse_from(["shk", "clipboard", "mask", "--write", "--json"])
            .expect("clipboard mask flags should parse");

        let Commands::Clipboard {
            cmd: ClipboardCmd::Mask { json, write, .. },
        } = cli.command
        else {
            panic!("expected clipboard mask command");
        };

        assert!(json);
        assert!(write);
    }

    #[test]
    fn clipboard_scan_accepts_fail_on() {
        let cli = Cli::try_parse_from(["shk", "clipboard", "scan", "--fail-on", "critical"])
            .expect("clipboard scan flags should parse");

        let Commands::Clipboard {
            cmd: ClipboardCmd::Scan { fail_on, .. },
        } = cli.command
        else {
            panic!("expected clipboard scan command");
        };

        assert_eq!(fail_on, Some(SeverityArg::Critical));
    }

    #[test]
    fn mcp_audit_parses_flags_and_rejects_conflicting_output() {
        let cli = Cli::try_parse_from([
            "shk",
            "mcp",
            "audit",
            "project",
            "--global",
            "--fail-on",
            "medium",
        ])
        .expect("MCP audit flags should parse");
        let Commands::Mcp {
            cmd:
                McpCmd::Audit {
                    path,
                    global,
                    fail_on,
                    ..
                },
        } = cli.command
        else {
            panic!("expected MCP audit command");
        };
        assert_eq!(path, PathBuf::from("project"));
        assert!(global);
        assert_eq!(fail_on, Some(SeverityArg::Medium));

        let err = match Cli::try_parse_from(["shk", "mcp", "audit", "--json", "--sarif"]) {
            Ok(_) => panic!("machine output flags should conflict"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn hooks_install_ai_rejects_audit_with_log_blocked() {
        let err =
            match Cli::try_parse_from(["shk", "hooks", "install-ai", "--audit", "--log-blocked"]) {
                Ok(_) => panic!("--audit and --log-blocked should not both be accepted"),
                Err(err) => err,
            };

        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn scan_rejects_log_blocked_without_hook_mode() {
        let err = match Cli::try_parse_from(["shk", "scan", ".", "--log-blocked"]) {
            Ok(_) => panic!("--log-blocked should require --hook-mode"),
            Err(err) => err,
        };

        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn scan_rejects_post_without_hook_mode() {
        let err = match Cli::try_parse_from(["shk", "scan", ".", "--post"]) {
            Ok(_) => panic!("--post should require --hook-mode"),
            Err(err) => err,
        };

        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn mask_pseudonymize_flags_parse() {
        let cli = Cli::try_parse_from([
            "shk",
            "mask",
            "orders.csv",
            "--pseudonymize",
            "--yes",
            "--dry-run",
            "--columns",
            "Email:email",
            "--no-header",
            "--no-create-key",
            "--mode",
            "table",
            "--sheet",
            "1",
            "--map",
            "out.shk-map",
            "--check-remaining",
            "--format",
            "csv",
        ])
        .expect("pseudonymize flags should parse");
        let Commands::Mask {
            pseudonymize,
            yes,
            dry_run,
            columns,
            no_header,
            no_create_key,
            mode,
            format,
            sheet,
            map,
            check_remaining,
            ..
        } = cli.command
        else {
            panic!("expected mask command");
        };
        assert!(pseudonymize);
        assert!(yes);
        assert!(dry_run);
        assert_eq!(columns.as_deref(), Some("Email:email"));
        assert!(no_header);
        assert!(no_create_key);
        assert_eq!(mode, Some(PseudonymizeModeArg::Table));
        assert_eq!(format, Some(PseudonymizeFormatArg::Csv));
        assert_eq!(sheet.as_deref(), Some("1"));
        assert_eq!(map.as_deref(), Some(PathBuf::from("out.shk-map").as_path()));
        assert!(check_remaining);
    }

    #[test]
    fn pseudonymize_key_show_parses() {
        let cli = Cli::try_parse_from(["shk", "pseudonymize", "key", "show"])
            .expect("key show should parse");
        assert!(matches!(
            cli.command,
            Commands::Pseudonymize {
                cmd: PseudonymizeCmd::Key {
                    cmd: PseudonymizeKeyCmd::Show
                }
            }
        ));
    }

    #[test]
    fn pseudonymize_restore_parses() {
        let cli = Cli::try_parse_from([
            "shk",
            "pseudonymize",
            "restore",
            "--file",
            "in.csv",
            "--map",
            "out.shk-map",
            "--output",
            "restored.csv",
        ])
        .expect("restore should parse");
        assert!(matches!(
            cli.command,
            Commands::Pseudonymize {
                cmd: PseudonymizeCmd::Restore { .. }
            }
        ));
    }

    #[test]
    fn cli_help_omits_internal_spec_references() {
        use clap::CommandFactory;

        fn check_command(cmd: &mut clap::Command, path: &str) {
            let help = cmd.render_long_help().to_string();
            assert!(
                !help.contains("_llm-docs"),
                "internal doc path leaked into `{path} --help`:\n{help}"
            );
            assert!(
                !help.contains("spec §"),
                "internal spec reference leaked into `{path} --help`:\n{help}"
            );
            for sub in cmd.get_subcommands_mut() {
                let sub_path = format!("{path} {}", sub.get_name());
                check_command(sub, &sub_path);
            }
        }

        let mut root = Cli::command();
        check_command(&mut root, "shk");
    }

    #[test]
    fn artifacts_help_uses_the_larger_size_limit() {
        use clap::CommandFactory;

        let mut root = Cli::command();
        let scan = root.find_subcommand_mut("scan").expect("scan subcommand");
        let artifacts = scan
            .get_arguments()
            .find(|arg| arg.get_id() == "artifacts")
            .expect("artifacts flag");
        let mut help = artifacts
            .get_help()
            .map(|text| text.to_string())
            .unwrap_or_default();
        if let Some(long) = artifacts.get_long_help() {
            help.push('\n');
            help.push_str(&long.to_string());
        }
        assert!(
            help.contains("larger of")
                && help.contains("max_file_size_bytes")
                && help.contains("artifact_max_file_size_bytes")
                && help.contains("capped at 128 MiB")
                && help.contains("policy.artifact_max_file_size_bytes"),
            "{help}"
        );
        assert!(
            !help.contains("replaces") && !help.contains("raises the per-file size limit to"),
            "{help}"
        );
    }
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum SkillToolArg {
    Antigravity,
    ClaudeCode,
    Codex,
    Copilot,
    Cursor,
    Grok,
    Opencode,
    Windsurf,
    All,
}
