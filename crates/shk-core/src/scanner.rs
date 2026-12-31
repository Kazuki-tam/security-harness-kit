use crate::custom_rules;
use crate::document_masker::{self, DocumentText, DocumentTextEntry};
use crate::finding::{ContextGuard, Finding, ScanJsonReport, ScanSummary};
use crate::git;
use crate::policy::{ColorMode, Policy, Severity, normalize_artifact_max_file_size};
use crate::suppression;
use crate::table::analyze::{
    TableOptions, TableReport, analyze, analyze_sheet, diagnostic_finding,
};
use crate::table::config::TableConfig;
use crate::table::decode::{self, TextEncoding, utf16_bom_encoding};
use crate::table::index::TableIndex;
use crate::table::location::{
    Engine, MatchCells, OffsetWalker, TableDiagnostic, TableText, table_diagnostics,
    workbook_diagnostics,
};
use crate::table::reader::delimiter_for_path;
use crate::table::workbook::Workbook;
use crate::table::xlsx::is_workbook_path;
use anyhow::{Context, Result, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use rayon::prelude::*;
use shk_rules::RuleEngineConfig;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroize;

/// All fields default to the plain `shk scan <path>` behavior (no git modes,
/// no overrides). Construct with struct-update syntax so new options do not
/// ripple through every call site: `ScanOptions { json: true, ..Default::default() }`.
#[derive(Default)]
pub struct ScanOptions {
    pub staged: bool,
    pub changed_since: Option<String>,
    pub git_history: bool,
    pub git_history_ref: Option<String>,
    pub git_history_since: Option<String>,
    pub git_history_max_commits: Option<usize>,
    pub json: bool,
    pub fail_on_override: Option<Severity>,
    pub use_pre_commit_threshold: bool,
    pub include_context: bool,
    pub include_binary: bool,
    pub follow_symlinks: bool,
    /// Force secret/PII rules on and bypass allowlist/inline suppression.
    /// Intended for post-transform leftover checks, not normal scans.
    pub sensitive_check: bool,
    /// Explicit policy root for filesystem scans (where `shk.toml` lives).
    /// Git scan modes resolve policy from the repository root. When `None`,
    /// filesystem scans resolve policy relative to the process working
    /// directory (CLI behavior).
    /// GUI callers whose working directory is unrelated to the scanned
    /// project (e.g. the desktop app launched from Finder with cwd `/`) must
    /// set this to the project root, otherwise allowlist/exclude entries in
    /// the project `shk.toml` are silently ignored.
    pub policy_root: Option<PathBuf>,
    /// Build-output scan (`shk scan --artifacts`): `.gitignore` is not
    /// honoured, `[scan] artifact_exclude` (matched relative to the scan
    /// target) replaces `include` / `exclude`, and the per-file size limit
    /// is the larger of `max_file_size_bytes` and
    /// `artifact_max_file_size_bytes`, capped at 128 MiB. A value of 0 or
    /// above 128 MiB in `artifact_max_file_size_bytes` is clamped and emits
    /// a low `policy.artifact_max_file_size_bytes` finding.
    /// Filesystem scans only.
    pub artifacts: bool,
    /// Classify the columns of CSV, TSV and Excel files (`shk scan --table`).
    /// Filesystem, staged and changed-since scans only. A mistake in
    /// `[table]` fails the scan with a
    /// [`TableConfigError`](crate::table::config::TableConfigError).
    pub table: Option<TableOptions>,
}

pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub scanned_paths: Vec<String>,
    pub policy: Policy,
    pub policy_path: Option<PathBuf>,
    pub exit_threshold: Severity,
    pub suppressed: u64,
    pub deduplicated: u64,
    /// What limits the cell positions given in tables. Does not affect
    /// [`ScanResult::should_fail`]. Empty with [`ScanOptions::table`], which
    /// makes them findings.
    pub table_diagnostics: Vec<TableDiagnostic>,
    /// One entry per CSV or TSV file and per sheet of an Excel file, if
    /// [`ScanOptions::table`] was set.
    pub tables: Option<Vec<TableReport>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct GitHistoryPreview {
    pub version: u32,
    pub mode: String,
    pub scope: String,
    pub since: Option<String>,
    pub max_commits: Option<usize>,
    pub candidate_commits: usize,
    pub candidate_paths: usize,
    pub unique_blobs: usize,
    pub policy_filtered_blobs: usize,
    pub sample_paths: Vec<String>,
    pub policy_path: Option<String>,
}

impl ScanResult {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings
            .iter()
            .filter_map(|f| Severity::parse(&f.severity))
            .max()
    }

    pub fn should_fail(&self) -> bool {
        let threshold = self.exit_threshold;
        self.findings.iter().any(|f| {
            Severity::parse(&f.severity)
                .map(|s| s.meets_threshold(threshold))
                .unwrap_or(false)
        })
    }

    pub fn to_json_report(&self, color_mode: ColorMode) -> ScanJsonReport {
        self.to_json_report_with_value_hash(color_mode, false)
    }

    pub fn to_json_report_with_value_hash(
        &self,
        color_mode: ColorMode,
        include_value_hash: bool,
    ) -> ScanJsonReport {
        let mut by_sev: BTreeMap<String, usize> = BTreeMap::new();
        for f in &self.findings {
            *by_sev.entry(f.severity.clone()).or_insert(0) += 1;
        }
        let mut findings = self.findings.clone();
        if !include_value_hash {
            for finding in &mut findings {
                finding.value_hash = None;
            }
        }
        ScanJsonReport {
            version: 1,
            scanned_paths: self.scanned_paths.clone(),
            findings,
            summary: ScanSummary {
                total: self.findings.len(),
                by_severity: by_sev,
            },
            exit_threshold: self.exit_threshold.as_str().to_string(),
            policy_path: self.policy_path.as_ref().map(|p| p.display().to_string()),
            suppressed: self.suppressed,
            deduplicated: self.deduplicated,
            color_mode: match color_mode {
                ColorMode::Auto => "auto".into(),
                ColorMode::Always => "always".into(),
                ColorMode::Never => "never".into(),
            },
            table_diagnostics: self.table_diagnostics.clone(),
            tables: self.tables.clone(),
        }
    }
}

fn git_history_options(opts: &ScanOptions) -> git::GitHistoryOptions {
    git::GitHistoryOptions {
        rev: opts.git_history_ref.clone(),
        since: opts.git_history_since.clone(),
        max_commits: opts.git_history_max_commits,
    }
}

struct GitHistorySelection {
    repo: PathBuf,
    policy: Policy,
    policy_path: Option<PathBuf>,
    history_opts: git::GitHistoryOptions,
    candidate_commits: usize,
    candidate_paths: usize,
    unique_blobs: usize,
    filtered_blobs: Vec<git::GitHistoryBlob>,
}

fn is_probably_binary(head: &[u8]) -> bool {
    head.contains(&0)
}

fn build_exclude_set(patterns: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let g = Glob::new(p).with_context(|| format!("invalid exclude glob {p}"))?;
        b.add(g);
    }
    b.build().context("build exclude globset")
}

/// `None` = no extra restriction (same as explicit `**/*`).
fn build_include_set(includes: &[String]) -> Result<Option<GlobSet>> {
    if includes.iter().any(|g| g == "**/*") {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for p in includes {
        let g = Glob::new(p).with_context(|| format!("invalid include glob {p}"))?;
        b.add(g);
    }
    Ok(Some(b.build().context("build include globset")?))
}

struct PathFilters {
    exclude: GlobSet,
    include: Option<GlobSet>,
}

/// Whether the policy's `[scan]` include / exclude patterns would skip `rel`,
/// a policy-root-relative path using `/` separators. For an excluded
/// single-file target, `scan_path` leaves `scanned_paths` empty and reports
/// only an info `scan.target_excluded` finding; callers that need to know up
/// front whether a file will be inspected can ask here.
pub fn path_is_excluded(policy: &Policy, rel: &str) -> Result<bool> {
    Ok(!PathFilters::from_policy(policy)?.allows(rel))
}

/// Whether the policy's `[scan].exclude` patterns alone match `rel`, a
/// policy-root-relative path using `/` separators. Unlike
/// [`path_is_excluded`], `[scan].include` is not consulted: callers that look
/// for one specific file (a lockfile, say) must not lose it to an include
/// list written for source files.
pub fn path_matches_exclude(policy: &Policy, rel: &str) -> Result<bool> {
    Ok(build_exclude_set(policy.scan.effective_exclude())?.is_match(rel))
}

impl PathFilters {
    fn from_policy(policy: &Policy) -> Result<Self> {
        Ok(Self {
            exclude: build_exclude_set(policy.scan.effective_exclude())?,
            include: build_include_set(policy.scan.effective_include())?,
        })
    }

    fn for_artifacts(policy: &Policy) -> Result<Self> {
        Ok(Self {
            exclude: build_exclude_set(policy.scan.effective_artifact_exclude())?,
            include: None,
        })
    }

    fn excludes(&self, rel: &str) -> bool {
        self.exclude.is_match(rel)
    }

    fn allows(&self, rel: &str) -> bool {
        if self.exclude.is_match(rel) {
            return false;
        }
        match &self.include {
            None => true,
            Some(set) => set.is_match(rel),
        }
    }
}

fn rel_normalized(full: &Path, root: &Path) -> String {
    full.strip_prefix(root)
        .unwrap_or(full)
        .to_string_lossy()
        .replace('\\', "/")
}

fn canonical_or_same(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn skipped_finding(rule_id: &str, rel: String, message: String) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        severity: "info".into(),
        kind: "ignore".into(),
        file: rel,
        line: 1,
        column: 1,
        message,
        redacted_value: "[REDACTED]".into(),
        value_hash: None,
        confidence: 1.0,
        context_before: vec![],
        context_after: vec![],
        table: Default::default(),
    }
}

fn scan_root_for_target(target: &Path) -> PathBuf {
    if target.is_dir() {
        target.to_path_buf()
    } else {
        // A bare file name has the empty path as its parent, which neither
        // canonicalizes nor contains anything; it means the current directory.
        target
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

/// The directory whose `shk.toml` applies to a filesystem scan of
/// `target_root`: the working directory when the target lies inside it,
/// otherwise the target itself, so a local policy never applies to a project
/// outside the working directory.
pub fn policy_root_for_scan(target_root: &Path) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let cwd = canonical_or_same(&cwd);
    let target_root = canonical_or_same(target_root);
    if target_root.starts_with(&cwd) {
        cwd
    } else {
        target_root
    }
}

fn prepend_policy_warnings(head: Vec<Finding>, tail: Vec<Finding>) -> Vec<Finding> {
    let mut v = head;
    v.extend(tail);
    v
}

/// Allowlist warnings plus `[rules] trusted_resolvers` entries that were
/// dropped. Low, like the other policy warnings, and below the default
/// `high` threshold. Loading the policy still succeeds.
fn policy_config_warnings(policy: &Policy) -> Vec<Finding> {
    let mut warnings = suppression::expired_allowlist_warnings(&policy.allowlist);
    warnings.extend(trusted_resolver_warning_findings(
        &policy.rules.trusted_resolvers,
    ));
    warnings
}

fn trusted_resolver_warning_findings(entries: &[String]) -> Vec<Finding> {
    crate::policy::normalize_trusted_resolvers(entries)
        .warnings
        .into_iter()
        .map(|message| Finding {
            rule_id: "policy.trusted_resolver".into(),
            severity: "low".into(),
            kind: "ignore".into(),
            file: "shk.toml".into(),
            line: 1,
            column: 1,
            message,
            redacted_value: "[REDACTED]".into(),
            value_hash: None,
            confidence: 1.0,
            context_before: vec![],
            context_after: vec![],
            table: Default::default(),
        })
        .collect()
}

fn apply_scan_flag_overrides(policy: &mut Policy, opts: &ScanOptions) {
    if opts.include_binary {
        policy.scan.include_binary = true;
    }
    if opts.follow_symlinks {
        policy.scan.follow_symlinks = true;
    }
}

/// Brings `[scan] artifact_max_file_size_bytes` into its usable range for an
/// artifacts scan and returns the warning to report when it was not.
/// `--artifacts` only applies to directory and file targets, so `scan_path`
/// is the one caller: the staged, changed-since, history and string scans
/// never read the artifact settings.
fn normalize_artifact_limit(policy: &mut Policy) -> Vec<Finding> {
    let (limit, warning) =
        normalize_artifact_max_file_size(policy.scan.artifact_max_file_size_bytes);
    policy.scan.artifact_max_file_size_bytes = limit;
    warning
        .map(|message| {
            let mut finding = skipped_finding(
                "policy.artifact_max_file_size_bytes",
                "shk.toml".into(),
                message,
            );
            // Low, like other policy warnings: visible, and below the default
            // high threshold. Loading the policy still succeeds.
            finding.severity = "low".into();
            finding
        })
        .into_iter()
        .collect()
}

/// Why a scan target was left entirely unscanned. Several causes can
/// combine: some files excluded by patterns, the rest ignored by Git.
#[derive(Clone, Copy, Default)]
struct TargetExclusion {
    /// `[scan]` include/exclude (or, with `artifacts`, `artifact_exclude`)
    /// matched files.
    patterns: bool,
    /// The scan ran with `--artifacts`.
    artifacts: bool,
    /// The built-in default exclude list is in effect and matched a file.
    default_patterns: bool,
    /// `--artifacts` would scan at least one of the files left out.
    artifacts_would_scan: bool,
    /// Git ignore rules hid files (directory targets only).
    gitignore: bool,
    /// Symlinks were skipped because `follow_symlinks` is off.
    symlinks: bool,
}

impl TargetExclusion {
    fn any(self) -> bool {
        self.patterns || self.gitignore || self.symlinks
    }
}

/// Whether the exclude list in effect (`exclude`, or `artifact_exclude` for
/// artifacts scans) is the built-in default.
fn uses_default_excludes(policy: &Policy, artifacts: bool) -> bool {
    if artifacts {
        policy.scan.artifact_exclude.is_none()
    } else {
        policy.scan.exclude.is_none()
    }
}

/// Info finding for a scan target that was left entirely unscanned, so
/// "No findings." is not mistaken for a clean result.
fn target_excluded_finding(rel: String, why: TargetExclusion) -> Finding {
    let mut causes = Vec::new();
    if why.patterns {
        causes.push(if why.artifacts {
            "matches [scan] artifact_exclude patterns"
        } else {
            "matches [scan] include/exclude patterns"
        });
    }
    if why.gitignore {
        causes.push("is ignored by Git");
    }
    if why.symlinks {
        causes.push("is a symlink that is not followed");
    }
    let mut message = format!(
        "Not scanned: every file in the target {}.",
        causes.join(" or ")
    );
    if why.patterns && why.default_patterns {
        message.push_str(if why.artifacts {
            " The defaults exclude .git/, node_modules/, and media and font files."
        } else {
            " The defaults exclude dist/, build/, coverage/ and node_modules/ at \
             the project root, and media and font files."
        });
    }
    if why.gitignore {
        message.push_str(" Pass a file explicitly to scan it.");
    }
    if why.symlinks {
        message.push_str(" Use --follow-symlinks to follow them.");
    }
    if !why.artifacts && why.artifacts_would_scan {
        message.push_str(" If this is build output, run `shk scan --artifacts <dir>`.");
    }
    skipped_finding("scan.target_excluded", rel, message)
}

/// Directory names that an exclude list drops at every depth: patterns of
/// the exact form `**/<name>/**`. Pruning them keeps the walker out of trees
/// such as `node_modules/` that `.gitignore` no longer prunes in artifacts
/// mode. Any other pattern shape is only applied file by file.
fn prunable_dir_names(patterns: &[String]) -> Vec<String> {
    patterns
        .iter()
        .filter_map(|p| p.strip_prefix("**/")?.strip_suffix("/**"))
        .filter(|name| {
            !name.is_empty()
                && !name
                    .chars()
                    .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\' | '/' | '!'))
        })
        .map(str::to_string)
        .collect()
}

struct TableSettings {
    config: TableConfig,
    options: TableOptions,
}

struct PreparedScan<'a> {
    policy: &'a Policy,
    allowlist: Vec<suppression::CompiledAllowlist>,
    custom: Vec<custom_rules::CompiledCustomRule>,
    cfg: shk_rules::RuleEngineConfig,
    apply_suppressions: bool,
    /// Files larger than this are skipped as `scan.file_too_large`.
    file_size_limit: u64,
    /// The `[scan]` key that set `file_size_limit`, named in
    /// `scan.file_too_large` so users raise the setting that applies.
    size_limit_key: &'static str,
    table: Option<TableSettings>,
    /// Bounds the bytes of files being read and scanned at once.
    read_budget: ReadBudget,
}

/// Bytes of file content that parallel directory scans hold at once. With
/// `--artifacts` a single file may be 128 MiB, and one file per thread would
/// otherwise multiply that by the core count.
const READ_BUDGET_BYTES: u64 = 256 * 1024 * 1024;

/// A counting semaphore over bytes: a file waits until its size (capped at
/// the whole budget) is free, so large files are scanned a few at a time.
/// Small files wait only while large ones hold the budget. Permits use the
/// size seen before the read: a file that grows meanwhile (or reports size
/// 0, like `/proc` files) can read up to the size limit beyond its permit.
struct ReadBudget {
    capacity: u64,
    available: std::sync::Mutex<u64>,
    released: std::sync::Condvar,
}

struct ReadPermit<'b> {
    budget: &'b ReadBudget,
    bytes: u64,
}

impl ReadBudget {
    fn new(bytes: u64) -> Self {
        Self {
            capacity: bytes,
            available: std::sync::Mutex::new(bytes),
            released: std::sync::Condvar::new(),
        }
    }

    fn acquire(&self, size: u64) -> ReadPermit<'_> {
        let bytes = size.min(self.capacity);
        let mut available = self
            .available
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *available < bytes {
            available = self
                .released
                .wait(available)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *available -= bytes;
        ReadPermit {
            budget: self,
            bytes,
        }
    }
}

impl Drop for ReadPermit<'_> {
    fn drop(&mut self) {
        let mut available = self
            .budget
            .available
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *available += self.bytes;
        self.budget.released.notify_all();
    }
}

impl<'a> PreparedScan<'a> {
    fn new(policy: &'a Policy) -> Result<Self> {
        Self::with_suppressions(policy, true)
    }

    fn with_suppressions(policy: &'a Policy, apply_suppressions: bool) -> Result<Self> {
        let cfg = policy.rule_engine_config();
        let custom = custom_rules::compile_for_policy(&policy.custom_rules, cfg.internal_terms)?;
        Ok(Self {
            policy,
            allowlist: suppression::compile_allowlist(&policy.allowlist)?,
            custom,
            cfg,
            apply_suppressions,
            file_size_limit: policy.scan.max_file_size_bytes,
            size_limit_key: "max_file_size_bytes",
            table: None,
            read_budget: ReadBudget::new(READ_BUDGET_BYTES),
        })
    }

    /// Reads `[table]` for `--table`, and returns its warnings too.
    fn with_tables(mut self, opts: &ScanOptions) -> Result<(Self, Vec<Finding>)> {
        let Some(options) = opts.table else {
            return Ok((self, Vec::new()));
        };
        let config = TableConfig::from_raw(self.policy.table.as_ref())?;
        let warnings = config
            .unknown_keys
            .iter()
            .map(|key| {
                let mut finding = skipped_finding(
                    "policy.table_unknown_key",
                    "shk.toml".into(),
                    format!("Unknown key `{key}` in [table] is ignored"),
                );
                finding.severity = "low".into();
                finding
            })
            .collect();
        self.table = Some(TableSettings { config, options });
        Ok((self, warnings))
    }

    /// In artifacts mode, uses the larger of `max_file_size_bytes` and
    /// `artifact_max_file_size_bytes`, capped at
    /// [`ARTIFACT_MAX_FILE_SIZE_CAP_BYTES`](crate::policy::ARTIFACT_MAX_FILE_SIZE_CAP_BYTES)
    /// so a typo in `max_file_size_bytes` cannot make it read a huge file.
    /// Documents keep the regular limit (see `scan_document_bytes`).
    fn for_mode(mut self, opts: &ScanOptions) -> Self {
        let scan = &self.policy.scan;
        if opts.artifacts {
            let cap = crate::policy::ARTIFACT_MAX_FILE_SIZE_CAP_BYTES;
            let wanted = scan
                .max_file_size_bytes
                .max(scan.artifact_max_file_size_bytes);
            self.file_size_limit = wanted.min(cap);
            self.size_limit_key = if wanted > cap {
                "the --artifacts size cap"
            } else if scan.artifact_max_file_size_bytes >= scan.max_file_size_bytes {
                "artifact_max_file_size_bytes"
            } else {
                "max_file_size_bytes"
            };
        }
        self
    }

    fn is_allowlisted(&self, rel: &str, rule_id: &str, matched_text: &str) -> bool {
        self.apply_suppressions
            && suppression::suppressed_by_allowlist(
                rel,
                rule_id,
                matched_text,
                &self.policy.allowlist,
                &self.allowlist,
            )
    }

    /// Whether `--table` reads the file at `rel`.
    fn reads_table(&self, rel: &str) -> bool {
        let path = Path::new(rel);
        self.table.is_some() && (decode::is_delimited_text_path(path) || is_workbook_path(path))
    }

    /// The size limit of the file at `rel`, and the setting it comes from.
    fn size_limit(&self, rel: &str) -> (u64, &'static str) {
        match &self.table {
            Some(table)
                if table.config.max_file_size_bytes > self.file_size_limit
                    && self.reads_table(rel) =>
            {
                (
                    table.config.max_file_size_bytes,
                    "[table] max_file_size_bytes",
                )
            }
            _ => (self.file_size_limit, self.size_limit_key),
        }
    }

    /// What a file of `size` bytes counts for in the read budget. With
    /// `--table`, workbooks can be as large as text, and are compressed.
    fn memory_weight(&self, rel: &str, size: u64) -> u64 {
        if self.table.is_some() && is_workbook_path(Path::new(rel)) {
            size.saturating_mul(16)
        } else {
            size
        }
    }

    fn exceeds_size_limit(&self, rel: &str, size: u64) -> bool {
        size > self.size_limit(rel).0
    }

    /// The result for the file at `rel`, shown as `label`, which is too large.
    fn file_too_large(&self, rel: &str, label: String) -> ScanChunk {
        let (limit, key) = self.size_limit(rel);
        let message = format!("Skipped: file exceeds {key} ({limit})");
        self.unread(
            rel,
            vec![skipped_finding("scan.file_too_large", label, message)],
        )
    }

    /// The result for a file whose content was not scanned. The last of
    /// `findings` says why.
    fn unread(&self, rel: &str, findings: Vec<Finding>) -> ScanChunk {
        let mut chunk = ScanChunk::skipped(findings);
        if self.reads_table(rel)
            && let Some(reason) = chunk.findings.last()
        {
            chunk
                .tables
                .push(TableReport::not_classified(&reason.file, &reason.rule_id));
        }
        chunk
    }
}

struct FindingDeduper {
    /// Rule-scoped digests, never raw matched values, and the index of the
    /// finding that reports the value.
    seen: HashMap<(String, String), usize>,
}

impl FindingDeduper {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
        }
    }

    /// The index of the finding that already reports the value. Otherwise the
    /// value is taken to be reported by the one at `next`.
    fn reported_by(&mut self, rule_id: &str, matched_text: &str, next: usize) -> Option<usize> {
        let digest = suppression::compute_value_hmac(rule_id, matched_text);
        match self.seen.entry((rule_id.to_string(), digest)) {
            Entry::Occupied(entry) => Some(*entry.get()),
            Entry::Vacant(entry) => {
                entry.insert(next);
                None
            }
        }
    }
}

struct ScanChunk {
    findings: Vec<Finding>,
    suppressed: u64,
    deduplicated: u64,
    scanned: bool,
    table_diagnostics: Vec<TableDiagnostic>,
    tables: Vec<TableReport>,
}

impl ScanChunk {
    fn empty() -> Self {
        Self {
            findings: vec![],
            suppressed: 0,
            deduplicated: 0,
            scanned: false,
            table_diagnostics: Vec::new(),
            tables: Vec::new(),
        }
    }

    fn skipped(findings: Vec<Finding>) -> Self {
        Self {
            findings,
            suppressed: 0,
            deduplicated: 0,
            scanned: true,
            table_diagnostics: Vec::new(),
            tables: Vec::new(),
        }
    }

    /// Adds what `--table` found out about a table.
    fn add_table(
        &mut self,
        scan_rel: &str,
        report: TableReport,
        findings: impl IntoIterator<Item = Finding>,
        prepared: &PreparedScan<'_>,
    ) {
        for finding in findings {
            // There is no value, so entries with a hash do not apply.
            if prepared.is_allowlisted(scan_rel, &finding.rule_id, "") {
                self.suppressed += 1;
            } else {
                self.findings.push(finding);
            }
        }
        self.tables.push(report);
    }

    fn append(&mut self, mut other: Self) {
        self.findings.append(&mut other.findings);
        self.suppressed += other.suppressed;
        self.deduplicated += other.deduplicated;
        self.scanned |= other.scanned;
        self.table_diagnostics.append(&mut other.table_diagnostics);
        self.tables.append(&mut other.tables);
    }
}

#[cfg(test)]
fn scan_text_content(
    rel: &str,
    content: &str,
    policy: &Policy,
    include_context: bool,
) -> Result<ScanChunk> {
    let prepared = PreparedScan::new(policy)?;
    scan_text_prepared(rel, content, &prepared, include_context)
}

fn scan_text_prepared(
    rel: &str,
    content: &str,
    prepared: &PreparedScan<'_>,
    include_context: bool,
) -> Result<ScanChunk> {
    scan_text_with_inline(
        rel,
        content,
        prepared,
        include_context,
        InlineIgnores::Honored,
        &MatchPlaces::new(),
        None,
    )
}

/// Rule ID, line and column of matches.
type MatchPlaces = HashSet<(String, usize, usize)>;

/// Whether findings in `path` must not carry context lines: it names a table
/// (delimited text or an Excel workbook) or a document that can hold one. The
/// lines around a match there can be other records, whose names or free text
/// no rule may match, so redacting them line by line cannot make them safe to
/// report. Any extension in the name counts, whatever follows it, so that
/// copies (`rows.csv.bak`, `rows.csv-old`) are covered too; the cost is only
/// a missing context line.
fn omits_context(path: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        "csv", "tsv", "tab", "psv", "xlsx", "xlsm", "xls", "docx", "pptx", "pdf",
    ];
    let name = path.rsplit('/').next().unwrap_or(path);
    name.split('.')
        .skip(1)
        .filter_map(|part| part.split(|c: char| !c.is_ascii_alphanumeric()).next())
        .any(|ext| EXTENSIONS.iter().any(|t| ext.eq_ignore_ascii_case(t)))
}

/// With `table`, which `content` is, findings say which cells they are in.
fn scan_text_with_inline(
    rel: &str,
    content: &str,
    prepared: &PreparedScan<'_>,
    include_context: bool,
    inline_ignores: InlineIgnores<'_>,
    allowlisted: &MatchPlaces,
    table: Option<TableText<'_>>,
) -> Result<ScanChunk> {
    // A leading byte order mark is not part of the first line: left in place
    // it hides that line from line-anchored rules and shifts its columns.
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    // Applied here because every scan route (paths, Git blobs, strings) ends
    // up in this function.
    let include_context = include_context && !omits_context(rel);
    let inline = match inline_ignores {
        InlineIgnores::Honored => suppression::parse_inline_suppressions(content),
        InlineIgnores::Ignored => suppression::InlineSuppressions::default(),
        InlineIgnores::OnlyLinesOf(on_disk) => {
            let on_disk = on_disk.strip_prefix('\u{feff}').unwrap_or(on_disk);
            suppression::parse_inline_suppressions_trusting(content, on_disk)
        }
    };
    let mut suppressed = 0u64;
    let mut deduplicated = 0u64;
    let mut findings: Vec<Finding> = Vec::new();
    let mut deduper = FindingDeduper::new();

    let rule_matches = shk_rules::scan_content(content, rel, &prepared.cfg);
    let custom_matches = custom_rules::scan_content(content, &prepared.custom);
    // Context lines are redacted line by line, so anything that only matches
    // across lines (suppressed matches included) is registered up front.
    let context_guard = include_context.then(|| {
        let mut guard = ContextGuard::for_content(content);
        for m in &rule_matches {
            guard.add_match(content, m.line, m.column, &m.matched_text);
        }
        for m in &custom_matches {
            guard.add_match(content, m.line, m.column, &m.matched_text);
        }
        guard
    });
    let context_guard = context_guard.as_ref();
    let mut cells = table.map(|table| {
        let rules = rule_matches
            .iter()
            .map(|m| (m.line, m.column, m.matched_text.as_str()));
        let custom = custom_matches
            .iter()
            .map(|m| (m.line, m.column, m.matched_text.as_str()));
        MatchCells::find(table, rules.chain(custom))
    });

    let rule_match_count = rule_matches.len();
    for (index, mut m) in rule_matches.into_iter().enumerate() {
        if prepared.apply_suppressions && inline.is_suppressed(m.line, m.rule_id) {
            m.matched_text.zeroize();
            suppressed += 1;
            continue;
        }
        if prepared.is_allowlisted(rel, m.rule_id, &m.matched_text)
            || allowlisted.contains(&(m.rule_id.to_string(), m.line, m.column))
        {
            m.matched_text.zeroize();
            suppressed += 1;
            continue;
        }
        if let Some(first) = deduper.reported_by(m.rule_id, &m.matched_text, findings.len()) {
            m.matched_text.zeroize();
            if let Some(cells) = &mut cells {
                cells.add(index, &mut findings, first);
            }
            deduplicated += 1;
            continue;
        }
        findings.push(Finding::from_rule_match_with_custom_context(
            rel,
            &m,
            context_guard,
            content,
            &prepared.cfg,
            &prepared.custom,
        ));
        if let Some(cells) = &mut cells {
            let last = findings.len() - 1;
            cells.add(index, &mut findings, last);
        }
        m.matched_text.zeroize();
    }
    for (index, mut m) in (rule_match_count..).zip(custom_matches) {
        if prepared.apply_suppressions && inline.is_suppressed(m.line, &m.rule_id) {
            m.matched_text.zeroize();
            suppressed += 1;
            continue;
        }
        if prepared.is_allowlisted(rel, &m.rule_id, &m.matched_text)
            || allowlisted.contains(&(m.rule_id.clone(), m.line, m.column))
        {
            m.matched_text.zeroize();
            suppressed += 1;
            continue;
        }
        if let Some(first) = deduper.reported_by(&m.rule_id, &m.matched_text, findings.len()) {
            m.matched_text.zeroize();
            if let Some(cells) = &mut cells {
                cells.add(index, &mut findings, first);
            }
            deduplicated += 1;
            continue;
        }
        findings.push(Finding::from_custom_match(
            rel,
            &m,
            context_guard,
            content,
            &prepared.cfg,
            &prepared.custom,
        ));
        if let Some(cells) = &mut cells {
            let last = findings.len() - 1;
            cells.add(index, &mut findings, last);
        }
        m.matched_text.zeroize();
    }
    if let Some(cells) = cells {
        cells.finish(&mut findings);
    }
    Ok(ScanChunk {
        findings,
        suppressed,
        deduplicated,
        scanned: true,
        table_diagnostics: Vec::new(),
        tables: Vec::new(),
    })
}

fn scan_one_path(
    root: &Path,
    rel_path: &Path,
    label_root: &Path,
    prepared: &PreparedScan<'_>,
    include_context: bool,
) -> Result<ScanChunk> {
    let full = root.join(rel_path);
    let meta = match fs::metadata(&full) {
        Ok(m) => m,
        Err(_) => return Ok(ScanChunk::empty()),
    };
    if meta.is_dir() {
        return Ok(ScanChunk::empty());
    }
    let rel = rel_normalized(&full, label_root);
    if prepared.exceeds_size_limit(&rel, meta.len()) {
        return Ok(prepared.file_too_large(&rel, rel.clone()));
    }
    let _permit = prepared
        .read_budget
        .acquire(prepared.memory_weight(&rel, meta.len()));
    // Never read more than one byte past the size limit: a file still being
    // written (or a pseudo file that reports size 0) must not be loaded
    // whole after it passed the size check above. `scan_bytes` reports one
    // that went past the limit as `scan.file_too_large`.
    let read = fs::File::open(&full).and_then(|file| {
        use std::io::Read;
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(prepared.size_limit(&rel).0.saturating_add(1))
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    });
    let bytes = match read {
        Ok(bytes) => bytes,
        Err(err) => {
            let f = vec![skipped_finding(
                "scan.file_read_error",
                rel.clone(),
                format!("Skipped: could not read file ({err})"),
            )];
            return Ok(prepared.unread(&rel, f));
        }
    };
    scan_bytes(&rel, bytes, prepared, include_context)
}

fn scan_staged_blob(
    repo: &Path,
    rel_path: &Path,
    oid: &str,
    size: u64,
    prepared: &PreparedScan<'_>,
    include_context: bool,
) -> Result<ScanChunk> {
    let rel = rel_path.to_string_lossy().replace('\\', "/");
    if prepared.exceeds_size_limit(&rel, size) {
        return Ok(prepared.file_too_large(&rel, rel.clone()));
    }
    let bytes = git::staged_blob_bytes(repo, oid)?;
    scan_bytes(&rel, bytes, prepared, include_context)
}

fn scan_history_blob(
    repo: &Path,
    blob: &git::GitHistoryBlob,
    prepared: &PreparedScan<'_>,
    include_context: bool,
) -> Result<ScanChunk> {
    let rel = blob.path.to_string_lossy().replace('\\', "/");
    let label = history_display_label(blob);
    if prepared.exceeds_size_limit(&rel, blob.size) {
        return Ok(prepared.file_too_large(&rel, label));
    }
    let bytes = git::history_blob_bytes(repo, &blob.oid)?;
    scan_bytes_with_display(&rel, &label, bytes, prepared, include_context)
}

fn history_display_label(blob: &git::GitHistoryBlob) -> String {
    format!(
        "{}:{}",
        blob.short_commit(),
        blob.path.to_string_lossy().replace('\\', "/")
    )
}

fn scan_bytes(
    rel: &str,
    bytes: Vec<u8>,
    prepared: &PreparedScan<'_>,
    include_context: bool,
) -> Result<ScanChunk> {
    scan_bytes_with_display(rel, rel, bytes, prepared, include_context)
}

fn scan_bytes_with_display(
    scan_rel: &str,
    display_rel: &str,
    mut bytes: Vec<u8>,
    prepared: &PreparedScan<'_>,
    include_context: bool,
) -> Result<ScanChunk> {
    if prepared.exceeds_size_limit(scan_rel, bytes.len() as u64) {
        bytes.zeroize();
        return Ok(prepared.file_too_large(scan_rel, display_rel.to_string()));
    }
    let mut notes = Vec::new();
    match scan_document_bytes(scan_rel, display_rel, &bytes, prepared) {
        Ok(Some(chunk)) => {
            bytes.zeroize();
            return Ok(chunk);
        }
        Ok(None) => {}
        Err(err) => {
            // A document extension does not make the content a document: a
            // renamed text file or a damaged archive is still scanned as raw
            // bytes below, and the note records why extraction was skipped.
            notes.push(skipped_finding(
                "scan.file_read_error",
                display_rel.to_string(),
                format!(
                    "Could not read document text ({err}); scanned the raw file content instead"
                ),
            ));
        }
    }
    // UTF-16 text is full of NUL bytes, so a byte order mark is checked
    // before the binary heuristic.
    let utf16 = utf16_bom_encoding(&bytes).is_some();
    let take = prepared.policy.scan.binary_detection_bytes.min(bytes.len());
    let binary = !utf16 && is_probably_binary(&bytes[..take]);
    if binary && !prepared.policy.scan.include_binary {
        notes.push(skipped_finding(
            "scan.binary_skipped",
            display_rel.to_string(),
            "Skipped: binary file (null byte in head)".into(),
        ));
        bytes.zeroize();
        return Ok(prepared.unread(scan_rel, notes));
    }
    // Japanese spreadsheets commonly save CSV as CP932. For other files the
    // guess is not made, so what they report does not change.
    let is_table = !binary && decode::is_delimited_text_path(Path::new(scan_rel));
    // Valid UTF-8 (nearly every bundle) becomes the text without a copy,
    // which halves the memory a large artifact holds while it is scanned.
    let mut cp932_source = None;
    let mut decoded_exactly = true;
    let mut text = match decode::decode_text(bytes, is_table) {
        Ok(decoded) => {
            if decoded.encoding == TextEncoding::Cp932 {
                notes.push(cp932_guess_finding(display_rel));
                cp932_source = decoded.source;
            }
            decoded.text
        }
        Err(undecodable) => {
            let damaged_cp932 = undecodable.to_damaged_cp932();
            // Lossy decoding garbles legacy encodings, so pattern detection
            // on this file may be incomplete. Surface that instead of
            // silently reporting the file as clean.
            let message = if damaged_cp932.is_some() {
                "Some bytes are not valid CP932 (Shift_JIS), such as a character that was cut in half; scanned without them — detection may be incomplete"
            } else if undecodable.encoding.is_utf16() {
                "File has a UTF-16 byte order mark but is not valid UTF-16; scanned with lossy decoding — detection may be incomplete"
            } else {
                "File is not valid UTF-8; scanned with lossy decoding — detection may be incomplete"
            };
            notes.push(skipped_finding(
                "scan.non_utf8_lossy",
                display_rel.to_string(),
                message.into(),
            ));
            match damaged_cp932 {
                // Delimiters and line breaks are intact, so cells are too.
                Some(text) => {
                    notes.push(cp932_guess_finding(display_rel));
                    cp932_source = Some(undecodable.bytes);
                    text
                }
                None => {
                    decoded_exactly = false;
                    undecodable.to_lossy()
                }
            }
        }
    };
    let allowlisted = match &cp932_source {
        Some(source) => allowlisted_before_cp932(scan_rel, source, &text, prepared),
        None => MatchPlaces::new(),
    };
    // The byte order mark the scan leaves out must not shift the cells.
    let delimiter = prepared.table.as_ref().and_then(|t| t.options.delimiter);
    let mut table = (is_table && decoded_exactly).then(|| {
        TableIndex::build(
            text.strip_prefix('\u{feff}').unwrap_or(&text),
            delimiter.unwrap_or_else(|| delimiter_for_path(Some(Path::new(scan_rel)))),
        )
    });
    let mut columns = None;
    if let Some(settings) = &prepared.table {
        if let Some(index) = &mut table {
            columns = Some(analyze(
                display_rel,
                index,
                &settings.config,
                settings.options,
            ));
        } else if is_table {
            let report = TableReport::not_classified(display_rel, "scan.non_utf8_lossy");
            columns = Some((report, Vec::new()));
        }
    }
    let mut result = scan_text_with_inline(
        scan_rel,
        &text,
        prepared,
        include_context,
        InlineIgnores::Honored,
        &allowlisted,
        table.as_ref().map(TableText::Delimited),
    );
    if let (Some(index), Ok(chunk)) = (&table, &mut result) {
        chunk.table_diagnostics = table_diagnostics(display_rel, index);
    }
    drop(table);
    if let (Some((report, findings)), Ok(chunk)) = (columns, &mut result) {
        let structure = std::mem::take(&mut chunk.table_diagnostics);
        let structure = structure.into_iter().map(diagnostic_finding);
        chunk.add_table(
            scan_rel,
            report,
            findings.into_iter().chain(structure),
            prepared,
        );
    }
    if let Some(source) = cp932_source
        && let Ok(chunk) = &mut result
    {
        add_matches_hidden_by_cp932(chunk, scan_rel, &source, &text, prepared, include_context)?;
    }
    if scan_rel != display_rel
        && let Ok(chunk) = &mut result
    {
        rewrite_finding_paths(&mut chunk.findings, display_rel);
    }
    if let Ok(chunk) = &mut result {
        chunk.findings.append(&mut notes);
        if prepared.table.is_some() && is_workbook_path(Path::new(scan_rel)) {
            // Not the workbook its name says.
            chunk.tables.push(TableReport::not_classified(
                display_rel,
                "scan.file_read_error",
            ));
        }
    }
    text.zeroize();
    result
}

/// The encoding is inferred, and a wrong guess garbles the text, so the guess
/// is always reported.
fn cp932_guess_finding(display_rel: &str) -> Finding {
    skipped_finding(
        "scan.decoded_legacy_encoding",
        display_rel.to_string(),
        "File is not valid UTF-8; scanned as CP932 (Shift_JIS), which is a guess — if it uses another encoding, convert it to UTF-8 and scan again"
            .into(),
    )
}

/// Matches in `decoded` that are the rest of an allowlisted value. If the CP932
/// guess is wrong, the character in front of a value can take its first letter
/// (GBK `电user@…` becomes `…ser@…`), and the rest no longer has the allowlisted
/// hash. Only a match that ends where the allowlisted one ends and lies within
/// it counts, so no other value is silenced.
fn allowlisted_before_cp932(
    scan_rel: &str,
    source: &[u8],
    decoded: &str,
    prepared: &PreparedScan<'_>,
) -> MatchPlaces {
    // An entry without a hash covers both readings alike.
    if !prepared.apply_suppressions || prepared.allowlist.iter().all(|e| e.value_hash.is_none()) {
        return MatchPlaces::new();
    }
    let mut view = decode::utf8_view(source);
    let (cfg, custom) = (&prepared.cfg, &prepared.custom);
    let allowlisted: HashMap<(String, usize), usize> =
        match_ranges(&view, scan_rel, cfg, custom, decode::utf8_view_len)
            .into_iter()
            .filter(|m| {
                let mut value = decode::utf8_view(&source[m.bytes.clone()]);
                let allowlisted = prepared.is_allowlisted(scan_rel, &m.rule_id, &value);
                value.zeroize();
                allowlisted
            })
            .map(|m| ((m.rule_id, m.bytes.end), m.bytes.start))
            .collect();
    view.zeroize();
    if allowlisted.is_empty() {
        return MatchPlaces::new();
    }
    match_ranges(decoded, scan_rel, cfg, custom, decode::cp932_len)
        .into_iter()
        .map(|m| ((m.rule_id, m.bytes.end), m.bytes.start, m.line, m.column))
        .filter(|(key, start, ..)| allowlisted.get(key).is_some_and(|s| s < start))
        .map(|((rule_id, _), _, line, column)| (rule_id, line, column))
        .collect()
}

/// Adds the matches that only the text read as broken UTF-8 shows, so that
/// guessing CP932 never loses one. A stray byte in front of a key takes the
/// key's first letter with it, and the file may use another encoding after
/// all. Places are compared, not values, because half-read Japanese characters
/// around a value can become part of it. The price is a rare match made of
/// such a half (`ト@` ends in the bytes `g@`), as in any file read this way.
fn add_matches_hidden_by_cp932(
    chunk: &mut ScanChunk,
    scan_rel: &str,
    source: &[u8],
    decoded: &str,
    prepared: &PreparedScan<'_>,
    include_context: bool,
) -> Result<()> {
    let mut view = decode::utf8_view(source);
    let scanned = scan_text_prepared(scan_rel, &view, prepared, include_context);
    let mut candidates = match scanned {
        Ok(scanned) => scanned.findings,
        Err(err) => {
            view.zeroize();
            return Err(err);
        }
    };
    if !candidates.is_empty() {
        let hidden: MatchPlaces =
            matches_hidden_by_cp932(&view, decoded, scan_rel, &prepared.cfg, &prepared.custom)
                .into_iter()
                .map(|m| (m.rule_id, m.line, m.column))
                .collect();
        candidates.retain(|f| hidden.contains(&(f.rule_id.clone(), f.line, f.column)));
        chunk.findings.append(&mut candidates);
    }
    view.zeroize();
    Ok(())
}

/// The matches in `view`, the [`decode::utf8_view`] of a file, that do not
/// overlap a match of the same rule in `decoded`, the same file read as CP932.
/// They are taken from before suppression and deduplication: an allowlisted
/// value is not hidden.
pub(crate) fn matches_hidden_by_cp932(
    view: &str,
    decoded: &str,
    scan_rel: &str,
    cfg: &RuleEngineConfig,
    custom: &[custom_rules::CompiledCustomRule],
) -> Vec<MatchRange> {
    let mut hidden = match_ranges(view, scan_rel, cfg, custom, decode::utf8_view_len);
    let mut decoded_ranges: HashMap<String, Vec<Range<usize>>> = HashMap::new();
    for m in match_ranges(decoded, scan_rel, cfg, custom, decode::cp932_len) {
        decoded_ranges.entry(m.rule_id).or_default().push(m.bytes);
    }
    hidden.retain(|m| {
        // Matches of one rule do not overlap and are in order here.
        !decoded_ranges.get(&m.rule_id).is_some_and(|ranges| {
            let next = ranges.partition_point(|r| r.end <= m.bytes.start);
            ranges.get(next).is_some_and(|r| r.start < m.bytes.end)
        })
    });
    hidden
}

pub(crate) struct MatchRange {
    pub(crate) rule_id: String,
    pub(crate) line: usize,
    pub(crate) column: usize,
    /// Where the match lies in the bytes the text was read from.
    pub(crate) bytes: Range<usize>,
}

/// Every rule match in `text`, in order of position. `source_len` is the
/// number of bytes a character was read from.
fn match_ranges(
    text: &str,
    scan_rel: &str,
    cfg: &RuleEngineConfig,
    custom: &[custom_rules::CompiledCustomRule],
    source_len: impl Fn(char) -> usize,
) -> Vec<MatchRange> {
    let mut matches = Vec::new();
    let mut add = |rule_id: String, line, column, mut matched_text: String| {
        let len = matched_text.chars().map(&source_len).sum();
        matched_text.zeroize();
        matches.push(MatchRange {
            rule_id,
            line,
            column,
            bytes: 0..len,
        });
    };
    for m in shk_rules::scan_content(text, scan_rel, cfg) {
        add(m.rule_id.to_string(), m.line, m.column, m.matched_text);
    }
    for m in custom_rules::scan_content(text, custom) {
        add(m.rule_id, m.line, m.column, m.matched_text);
    }
    matches.sort_by_key(|m| (m.line, m.column));

    let mut walker = OffsetWalker::new(text, source_len);
    for m in &mut matches {
        let start = walker.offset_of(m.line, m.column);
        m.bytes = start..start + m.bytes.end;
    }
    matches
}

fn scan_document_bytes(
    scan_rel: &str,
    display_rel: &str,
    bytes: &[u8],
    prepared: &PreparedScan<'_>,
) -> Result<Option<ScanChunk>> {
    // Text extraction (zip expansion, PDF parsing) can use far more memory
    // than the file's size, so documents keep the regular limit even when
    // `--artifacts` raised the limit for other files.
    // Above that limit, a file without a document header is not handed to
    // extraction at all and is scanned as raw bytes instead.
    let (limit, limit_key) = if prepared.reads_table(scan_rel) {
        prepared.size_limit(scan_rel)
    } else {
        (
            prepared.policy.scan.max_file_size_bytes,
            "max_file_size_bytes",
        )
    };
    if bytes.len() as u64 > limit {
        if !document_masker::looks_like_document(scan_rel, bytes) {
            return Ok(None);
        }
        return Ok(Some(ScanChunk::skipped(vec![skipped_finding(
            "scan.file_too_large",
            display_rel.to_string(),
            format!(
                "Skipped: document exceeds {limit_key} ({limit}), which \
                 limits text extraction"
            ),
        )])));
    }
    let Some(DocumentText { entries, workbook }) =
        document_masker::extract_document_text(scan_rel, bytes, limit)?
    else {
        return Ok(None);
    };
    if entries.is_empty() {
        let f = vec![skipped_finding(
            "scan.document_text_empty",
            display_rel.to_string(),
            "Skipped: document contains no extractable text".into(),
        )];
        return Ok(Some(prepared.unread(scan_rel, f)));
    }

    let mut combined = ScanChunk::empty();
    let mut tables = ScanChunk::empty();
    let mut workbook = workbook.map(|text| Workbook::new(&entries, text.sheets.as_deref()));
    if let Some(workbook) = &mut workbook {
        read_workbook_tables(
            &mut tables,
            scan_rel,
            display_rel,
            &entries,
            workbook,
            prepared,
        );
    }
    for (i, entry) in entries.iter().enumerate() {
        let scan_label = document_entry_label(scan_rel, &entry.entry_path);
        let display_label = document_entry_label(display_rel, &entry.entry_path);
        // Decided here because the entry's label ends in its part name, which
        // `omits_context` does not recognize. Extraction puts every table
        // cell on a line of its own (or, for PDF, loses the table).
        let mut chunk = scan_text_with_inline(
            &scan_label,
            &entry.text,
            prepared,
            false,
            InlineIgnores::Honored,
            &MatchPlaces::new(),
            workbook
                .as_ref()
                .map(|workbook| TableText::Workbook(workbook.part(i))),
        )?;
        if scan_label != display_label {
            rewrite_finding_paths(&mut chunk.findings, &display_label);
        }
        combined.append(chunk);
    }
    combined.append(tables);

    Ok(Some(combined))
}

/// Says which sheets of `workbook` have no certain cells and, for `--table`,
/// classifies the columns of the others.
fn read_workbook_tables(
    chunk: &mut ScanChunk,
    scan_rel: &str,
    display_rel: &str,
    entries: &[DocumentTextEntry],
    workbook: &mut Workbook<'_>,
    prepared: &PreparedScan<'_>,
) {
    let label = |base: &str, entry: Option<usize>| {
        document_entry_label(base, entry.map_or("", |i| &entries[i].entry_path))
    };
    let diagnostics = workbook_diagnostics(workbook, |entry| label(display_rel, entry));
    let Some(settings) = &prepared.table else {
        chunk.table_diagnostics = diagnostics;
        return;
    };
    for sheet in workbook.sheets() {
        let (report, findings) = analyze_sheet(
            display_rel,
            workbook,
            sheet,
            &settings.config,
            settings.options,
        );
        chunk.add_table(scan_rel, report, findings, prepared);
    }
    for (sheet, diagnostic) in workbook.uncertain_sheets().iter().zip(diagnostics) {
        let report = TableReport {
            sheet_index: sheet.number,
            ..TableReport::not_classified(display_rel, &diagnostic.rule_id)
        };
        chunk.add_table(
            &label(scan_rel, sheet.entry),
            report,
            vec![diagnostic_finding(diagnostic)],
            prepared,
        );
    }
}

fn document_entry_label(base: &str, entry_path: &str) -> String {
    if entry_path.is_empty() {
        base.to_string()
    } else {
        format!("{base}:{entry_path}")
    }
}

fn rewrite_finding_paths(findings: &mut [Finding], display_rel: &str) {
    for finding in findings {
        finding.file = display_rel.to_string();
    }
}

/// Scan a single synthetic path (stdin / AI hook payloads) relative to configured project root `root`.
pub fn scan_string(
    root: &Path,
    rel_display_path: &str,
    content: &str,
    opts: ScanOptions,
) -> Result<ScanResult> {
    scan_strings(root, &[(rel_display_path, content)], opts)
}

/// Scan several synthetic paths, each `(rel_display_path, content)`, with one
/// policy load. AI hook payloads use this so path-scoped policy (allowlist
/// rows, rule path filters) only applies to the text under its own path.
pub fn scan_strings(root: &Path, parts: &[(&str, &str)], opts: ScanOptions) -> Result<ScanResult> {
    let parts: Vec<ScanPart<'_>> = parts
        .iter()
        .map(|(label, text)| ScanPart {
            label,
            text,
            inline_ignores: InlineIgnores::Honored,
        })
        .collect();
    scan_parts(root, &parts, opts)
}

/// Which inline `shk-ignore` comments of a scanned text suppress findings.
#[derive(Clone, Copy, Debug)]
pub enum InlineIgnores<'a> {
    /// All of them: the text is a file's own content.
    Honored,
    /// None: the text comes from an AI tool call or a prompt, and whoever
    /// wrote it must not be able to exempt it.
    Ignored,
    /// Those on lines the given on-disk content already has: the text is a
    /// file as a tool call would leave it.
    OnlyLinesOf(&'a str),
}

/// One text scanned under a synthetic path label.
#[derive(Clone, Copy, Debug)]
pub struct ScanPart<'a> {
    pub label: &'a str,
    pub text: &'a str,
    pub inline_ignores: InlineIgnores<'a>,
}

/// Like [`scan_strings`], with per-part control over inline `shk-ignore`
/// comments.
pub fn scan_parts(root: &Path, parts: &[ScanPart<'_>], opts: ScanOptions) -> Result<ScanResult> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (mut policy, policy_path) = Policy::load_from_dir(&root)?;
    apply_scan_flag_overrides(&mut policy, &opts);
    let include_context = opts.include_context || opts.json;
    let exit_threshold = if opts.use_pre_commit_threshold {
        opts.fail_on_override
            .unwrap_or_else(|| policy.pre_commit_fail_on())
    } else {
        opts.fail_on_override
            .unwrap_or_else(|| policy.scan_fail_on())
    };

    let expired = policy_config_warnings(&policy);
    let prepared = PreparedScan::new(&policy)?;
    let mut findings = Vec::new();
    let mut suppressed = 0;
    let mut deduplicated = 0;
    for part in parts {
        let chunk = scan_text_with_inline(
            part.label,
            part.text,
            &prepared,
            include_context,
            part.inline_ignores,
            &MatchPlaces::new(),
            None,
        )?;
        findings.extend(chunk.findings);
        suppressed += chunk.suppressed;
        deduplicated += chunk.deduplicated;
    }
    let findings = prepend_policy_warnings(expired, findings);
    drop(prepared);

    Ok(ScanResult {
        findings,
        scanned_paths: parts.iter().map(|part| part.label.to_string()).collect(),
        policy,
        policy_path,
        exit_threshold,
        suppressed,
        deduplicated,
        table_diagnostics: Vec::new(),
        tables: None,
    })
}

pub fn scan_staged(cwd: &Path, opts: ScanOptions) -> Result<ScanResult> {
    let repo = git::discover_repo_root(cwd).context("not a git repository")?;
    let repo = fs::canonicalize(&repo).unwrap_or(repo);
    if !git::is_inside_git_work_tree(&repo) {
        bail!("shk scan --staged requires a Git repository");
    }
    let blobs = git::staged_blobs(&repo)?;
    let staged = blobs
        .iter()
        .map(|blob| (blob.path.clone(), (blob.oid.clone(), blob.size)))
        .collect::<std::collections::HashMap<_, _>>();
    let paths = blobs.into_iter().map(|blob| blob.path).collect();
    scan_git_rel_paths(
        &repo,
        paths,
        &opts,
        |repo, rel, prepared, include_context| {
            let (oid, size) = staged.get(rel).context("missing staged blob metadata")?;
            scan_staged_blob(repo, rel, oid, *size, prepared, include_context)
        },
    )
}

pub fn scan_changed_since(cwd: &Path, base: &str, opts: ScanOptions) -> Result<ScanResult> {
    let repo = git::discover_repo_root(cwd).context("not a git repository")?;
    let repo = fs::canonicalize(&repo).unwrap_or(repo);
    if !git::is_inside_git_work_tree(&repo) {
        bail!("shk scan --changed-since requires a Git repository");
    }
    let paths = git::changed_files_since(&repo, base)?;
    scan_git_rel_paths(
        &repo,
        paths,
        &opts,
        |repo, rel, prepared, include_context| {
            scan_changed_worktree_path(repo, rel, prepared, include_context)
        },
    )
}

fn scan_changed_worktree_path(
    repo: &Path,
    rel_path: &Path,
    prepared: &PreparedScan<'_>,
    include_context: bool,
) -> Result<ScanChunk> {
    let full = repo.join(rel_path);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(_) => return Ok(ScanChunk::empty()),
    };
    if meta.file_type().is_symlink() && !prepared.policy.scan.follow_symlinks {
        return Ok(ScanChunk::empty());
    }
    scan_one_path(repo, rel_path, repo, prepared, include_context)
}

fn scan_git_rel_paths(
    repo: &Path,
    paths: Vec<PathBuf>,
    opts: &ScanOptions,
    scan_file: impl Fn(&Path, &Path, &PreparedScan<'_>, bool) -> Result<ScanChunk> + Sync,
) -> Result<ScanResult> {
    let (mut policy, policy_path) = Policy::load_from_dir(repo)?;
    apply_scan_flag_overrides(&mut policy, opts);
    let filters = PathFilters::from_policy(&policy)?;
    let include_context = opts.include_context || opts.json;
    let mut findings = policy_config_warnings(&policy);
    let (prepared, table_warnings) = PreparedScan::new(&policy)?.with_tables(opts)?;
    findings.extend(table_warnings);
    let filtered_paths: Vec<PathBuf> = paths
        .into_iter()
        .filter(|p| {
            let rel = p.to_string_lossy().replace('\\', "/");
            filters.allows(&rel)
        })
        .collect();
    let chunk_results: Vec<Result<ScanChunk>> = filtered_paths
        .par_iter()
        .map(|rel| scan_file(repo, rel, &prepared, include_context))
        .collect();
    let mut scanned = Vec::new();
    let mut suppressed_total = 0u64;
    let mut deduplicated_total = 0u64;
    let mut table_diagnostics = Vec::new();
    let mut tables = Vec::new();
    for (rel, chunk) in filtered_paths.iter().zip(chunk_results) {
        let chunk = chunk?;
        if chunk.scanned {
            scanned.push(rel.to_string_lossy().replace('\\', "/"));
        }
        findings.extend(chunk.findings);
        table_diagnostics.extend(chunk.table_diagnostics);
        tables.extend(chunk.tables);
        suppressed_total += chunk.suppressed;
        deduplicated_total += chunk.deduplicated;
    }
    let exit_threshold = if opts.use_pre_commit_threshold {
        opts.fail_on_override
            .unwrap_or_else(|| policy.pre_commit_fail_on())
    } else {
        opts.fail_on_override
            .unwrap_or_else(|| policy.scan_fail_on())
    };
    drop(prepared);
    Ok(ScanResult {
        findings,
        scanned_paths: scanned,
        policy,
        policy_path,
        exit_threshold,
        suppressed: suppressed_total,
        deduplicated: deduplicated_total,
        table_diagnostics,
        tables: opts.table.map(|_| tables),
    })
}

pub fn scan_git_history(cwd: &Path, opts: ScanOptions) -> Result<ScanResult> {
    let selection = select_git_history(cwd, &opts)?;
    let include_context = opts.include_context || opts.json;
    let exit_threshold = if opts.use_pre_commit_threshold {
        opts.fail_on_override
            .unwrap_or_else(|| selection.policy.pre_commit_fail_on())
    } else {
        opts.fail_on_override
            .unwrap_or_else(|| selection.policy.scan_fail_on())
    };

    let mut findings = policy_config_warnings(&selection.policy);
    let prepared = PreparedScan::new(&selection.policy)?;
    let scanned: Vec<String> = selection
        .filtered_blobs
        .iter()
        .map(history_display_label)
        .collect();
    let chunk_results: Vec<Result<ScanChunk>> = selection
        .filtered_blobs
        .par_iter()
        .map(|blob| scan_history_blob(&selection.repo, blob, &prepared, include_context))
        .collect();
    let mut suppressed_total = 0u64;
    let mut deduplicated_total = 0u64;
    let mut table_diagnostics = Vec::new();
    let mut tables = Vec::new();
    for chunk in chunk_results {
        let chunk = chunk?;
        findings.extend(chunk.findings);
        table_diagnostics.extend(chunk.table_diagnostics);
        tables.extend(chunk.tables);
        suppressed_total += chunk.suppressed;
        deduplicated_total += chunk.deduplicated;
    }
    drop(prepared);
    Ok(ScanResult {
        findings,
        scanned_paths: scanned,
        policy: selection.policy,
        policy_path: selection.policy_path,
        exit_threshold,
        suppressed: suppressed_total,
        deduplicated: deduplicated_total,
        table_diagnostics,
        tables: opts.table.map(|_| tables),
    })
}

pub fn preview_git_history(cwd: &Path, opts: ScanOptions) -> Result<GitHistoryPreview> {
    let selection = select_git_history(cwd, &opts)?;
    let sample_paths = selection
        .filtered_blobs
        .iter()
        .take(10)
        .map(history_display_label)
        .collect();

    Ok(GitHistoryPreview {
        version: 1,
        mode: "git-history-preview".into(),
        scope: selection.history_opts.scope_label(),
        since: selection.history_opts.since,
        max_commits: selection.history_opts.max_commits,
        candidate_commits: selection.candidate_commits,
        candidate_paths: selection.candidate_paths,
        unique_blobs: selection.unique_blobs,
        policy_filtered_blobs: selection.filtered_blobs.len(),
        sample_paths,
        policy_path: selection
            .policy_path
            .as_ref()
            .map(|p| p.display().to_string()),
    })
}

fn select_git_history(cwd: &Path, opts: &ScanOptions) -> Result<GitHistorySelection> {
    let repo = git::discover_repo_root(cwd).context("not a git repository")?;
    let repo = fs::canonicalize(&repo).unwrap_or(repo);
    if !git::is_inside_git_work_tree(&repo) {
        bail!("shk scan --git-history requires a Git repository");
    }
    let (mut policy, policy_path) = Policy::load_from_dir(&repo)?;
    apply_scan_flag_overrides(&mut policy, opts);
    let filters = PathFilters::from_policy(&policy)?;
    let history_opts = git_history_options(opts);
    // Path filters run before blobs are deduplicated: a blob committed under
    // both an excluded and an included path must still be scanned.
    let inventory =
        git::history_inventory_filtered(&repo, &history_opts, |rel| filters.allows(rel))?;
    let git::GitHistoryInventory {
        candidate_commits,
        candidate_paths,
        unique_blobs,
        blobs: filtered_blobs,
    } = inventory;

    Ok(GitHistorySelection {
        repo,
        policy,
        policy_path,
        history_opts,
        candidate_commits,
        candidate_paths,
        unique_blobs,
        filtered_blobs,
    })
}

/// What tells two spellings of one file apart from two files.
#[cfg(unix)]
type FileIdentity = (u64, u64);
#[cfg(not(unix))]
type FileIdentity = String;

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

/// Without inode numbers, names that differ only in letter case count as
/// the same file.
#[cfg(not(unix))]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    Some(path.to_string_lossy().to_lowercase())
}

/// Files found below a directory by [`list_files`].
pub struct FileListing {
    /// `root` joined with each file's relative path (absolute when `root`
    /// is), in walk order, followed by tracked files that ignore rules had
    /// hidden.
    pub files: Vec<PathBuf>,
    /// Directory walk errors (permission denied, broken links, …).
    pub walk_errors: Vec<String>,
    /// Directories that `prune_dirs` kept the walk out of.
    pub pruned_dirs: usize,
    /// Symlinks skipped because `follow_symlinks` was off.
    pub skipped_symlinks: usize,
}

/// Lists the regular files below `root` the way `shk scan` does, keeping the
/// ones `keep` accepts.
///
/// Git ignore rules apply, with two deliberate exceptions that stop the
/// listed tree from hiding its own files: `.ignore` files are not honoured,
/// and a file Git tracks is listed even when an ignore rule matches it.
/// Hidden files are included and `.git` is skipped. Symlinked files are
/// listed only when `follow_symlinks` is set.
pub fn list_files(
    root: &Path,
    follow_symlinks: bool,
    keep: impl FnMut(&Path) -> bool,
) -> FileListing {
    list_files_with_ignore(root, follow_symlinks, true, &[], keep)
}

/// [`list_files`] with Git ignore rules optional: build output is usually
/// ignored by Git, so `shk scan --artifacts` lists it with
/// `respect_gitignore = false`. Directories below `root` whose name is in
/// `prune_dirs` are not descended into.
pub fn list_files_with_ignore(
    root: &Path,
    follow_symlinks: bool,
    respect_gitignore: bool,
    prune_dirs: &[String],
    mut keep: impl FnMut(&Path) -> bool,
) -> FileListing {
    let pruned = Arc::new(AtomicUsize::new(0));
    let walk = file_walker(
        root,
        follow_symlinks,
        respect_gitignore,
        prune_dirs,
        Arc::clone(&pruned),
    );

    let mut files: Vec<PathBuf> = Vec::new();
    let mut walk_errors: Vec<String> = Vec::new();
    let mut skipped_symlinks = 0usize;
    // A tracked file is part of the repository even when a `.gitignore` rule
    // matches it (`git add -f`), so ignore rules must not hide it. Without
    // ignore rules the walk lists it anyway.
    let tracked: Vec<PathBuf> = if respect_gitignore {
        git::tracked_files_under(root)
            .into_iter()
            .map(|rel| root.join(rel))
            .collect()
    } else {
        Vec::new()
    };
    let tracked_set: HashSet<&Path> = tracked.iter().map(PathBuf::as_path).collect();
    // Tracked files the walk reached but `keep` rejected: the tracked-files
    // pass below must not ask `keep` about them a second time.
    let mut rejected: HashSet<PathBuf> = HashSet::new();
    for entry in walk {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                walk_errors.push(err.to_string());
                continue;
            }
        };
        // DirEntry::file_type() does not follow symlinks unless the walker
        // was built with follow_links(true), so symlinked files (which may
        // point outside the repository) are excluded when
        // follow_symlinks = false.
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            // Only a link to a regular file hides a file: a dangling link or
            // one to a directory has nothing `--follow-symlinks` would read
            // as a file here.
            if entry.path_is_symlink()
                && !follow_symlinks
                && fs::metadata(entry.path()).is_ok_and(|m| m.is_file())
            {
                skipped_symlinks += 1;
            }
            continue;
        }
        let full = entry.into_path();
        if keep(&full) {
            files.push(full);
        } else if tracked_set.contains(full.as_path()) {
            rejected.insert(full);
        }
    }
    if !respect_gitignore {
        return FileListing {
            files,
            walk_errors,
            pruned_dirs: pruned.load(Ordering::Relaxed),
            skipped_symlinks,
        };
    }
    let seen: HashSet<PathBuf> = files.iter().cloned().collect();
    let mut missing = Vec::new();
    drop(tracked_set);
    for full in tracked {
        if seen.contains(&full) || rejected.contains(&full) {
            continue;
        }
        let metadata = if follow_symlinks {
            fs::metadata(&full)
        } else {
            fs::symlink_metadata(&full)
        };
        if metadata.is_ok_and(|m| m.is_file()) && keep(&full) {
            missing.push(full);
        }
    }
    if !missing.is_empty() {
        // Git may spell a name differently from the directory listing
        // (Unicode normalisation, letter case): the same file must not be
        // scanned twice.
        let mut identities: HashSet<FileIdentity> = files
            .iter()
            .filter_map(|path| file_identity(path))
            .collect();
        for full in missing {
            if file_identity(&full).is_none_or(|identity| identities.insert(identity)) {
                files.push(full);
            }
        }
    }
    FileListing {
        files,
        walk_errors,
        pruned_dirs: pruned.load(Ordering::Relaxed),
        skipped_symlinks,
    }
}

/// The walker behind [`list_files_with_ignore`]. Each directory that
/// `prune_dirs` keeps the walk out of increments `pruned`.
fn file_walker(
    root: &Path,
    follow_symlinks: bool,
    respect_gitignore: bool,
    prune_dirs: &[String],
    pruned: Arc<AtomicUsize>,
) -> ignore::Walk {
    let mut walk = WalkBuilder::new(root);
    // standard_filters must come first: it resets every filter (including
    // hidden) and would otherwise override hidden(false) below.
    walk.standard_filters(true);
    walk.hidden(false);
    walk.git_ignore(respect_gitignore);
    walk.git_exclude(respect_gitignore);
    walk.git_global(respect_gitignore);
    // `.ignore` files are a ripgrep convention, not a Git one: honouring them
    // would let the scanned tree switch the scan off with a one-line file.
    walk.ignore(false);
    // With hidden files included, keep the walker out of .git itself.
    let prune_dirs: Vec<std::ffi::OsString> = prune_dirs.iter().map(Into::into).collect();
    walk.filter_entry(move |e| {
        if e.file_name() == std::ffi::OsStr::new(".git") {
            return false;
        }
        let is_dir = e.file_type().is_some_and(|ft| ft.is_dir());
        if is_dir && e.depth() > 0 && prune_dirs.iter().any(|name| e.file_name() == name) {
            pruned.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    });
    if follow_symlinks {
        walk.follow_links(true);
    }
    walk.build()
}

/// What a walk of a directory target without Git ignore rules found, for
/// explaining why the regular walk listed nothing.
#[derive(Default)]
struct IgnoredFilesProbe {
    /// A file the path filters accept, so Git ignore rules hid it.
    accepted: Option<PathBuf>,
    /// Files the path filters reject.
    rejected: usize,
}

/// Files an [`IgnoredFilesProbe`] looks at before it settles for what it has
/// seen, so a huge ignored tree (node_modules) is not walked to the end.
const IGNORED_FILES_PROBE_LIMIT: usize = 10_000;

/// Walks `root` without Git ignore rules until a file `keep` accepts turns
/// up or [`IGNORED_FILES_PROBE_LIMIT`] entries have been visited.
fn probe_ignored_files(
    root: &Path,
    follow_symlinks: bool,
    mut keep: impl FnMut(&Path) -> bool,
    mut on_rejected: impl FnMut(&Path),
) -> IgnoredFilesProbe {
    let mut probe = IgnoredFilesProbe::default();
    let walk = file_walker(
        root,
        follow_symlinks,
        false,
        &[],
        Arc::new(AtomicUsize::new(0)),
    );
    for entry in walk.filter_map(Result::ok) {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        if keep(entry.path()) {
            probe.accepted = Some(entry.into_path());
            break;
        }
        probe.rejected += 1;
        on_rejected(entry.path());
        if probe.rejected >= IGNORED_FILES_PROBE_LIMIT {
            break;
        }
    }
    probe
}

pub fn scan_path(target: &Path, opts: ScanOptions) -> Result<ScanResult> {
    let with_tables = opts.table.is_some();
    let mut result = scan_path_with(target, opts)?;
    if with_tables {
        for finding in &mut result.findings {
            finding.table.engine.get_or_insert(Engine::Static);
        }
    }
    Ok(result)
}

fn scan_path_with(target: &Path, opts: ScanOptions) -> Result<ScanResult> {
    if opts.staged {
        return scan_staged(target, opts);
    }
    if let Some(base) = opts.changed_since.clone() {
        return scan_changed_since(target, &base, opts);
    }
    if opts.git_history {
        return scan_git_history(target, opts);
    }

    if !target.exists() {
        bail!("scan target does not exist: {}", target.display());
    }

    let scan_root = canonical_or_same(&scan_root_for_target(target));
    let policy_root = match &opts.policy_root {
        Some(root) => {
            if !root.is_dir() {
                bail!("policy root is not a directory: {}", root.display());
            }
            canonical_or_same(root)
        }
        None => policy_root_for_scan(&scan_root),
    };
    let (mut policy, policy_path) = Policy::load_from_dir(&policy_root)?;
    apply_scan_flag_overrides(&mut policy, &opts);
    let flag_warnings = if opts.artifacts {
        normalize_artifact_limit(&mut policy)
    } else {
        Vec::new()
    };
    if opts.sensitive_check {
        policy.rules.secrets = true;
        policy.rules.pii = true;
        policy.rules.pii_languages = vec!["en".into(), "ja".into()];
        policy.allowlist.clear();
    }
    let filters = if opts.artifacts {
        PathFilters::for_artifacts(&policy)?
    } else {
        PathFilters::from_policy(&policy)?
    };
    // Artifact patterns describe the inside of a build-output directory, so
    // they are matched relative to the scan target; labels (and allowlist
    // paths) stay relative to the policy root either way.
    let filter_root = if opts.artifacts {
        scan_root.clone()
    } else {
        policy_root.clone()
    };
    let include_context = opts.include_context || opts.json;
    let exit_threshold = if opts.use_pre_commit_threshold {
        opts.fail_on_override
            .unwrap_or_else(|| policy.pre_commit_fail_on())
    } else {
        opts.fail_on_override
            .unwrap_or_else(|| policy.scan_fail_on())
    };

    let mut suppressed_total = 0u64;
    let mut deduplicated_total = 0u64;
    let mut table_diagnostics = Vec::new();
    let mut tables = Vec::new();
    let mut expired = flag_warnings;
    expired.extend(policy_config_warnings(&policy));
    let (prepared, table_warnings) =
        PreparedScan::with_suppressions(&policy, !opts.sensitive_check)?
            .for_mode(&opts)
            .with_tables(&opts)?;
    expired.extend(table_warnings);

    if target.is_file() {
        let abs_target = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
        let rel = abs_target
            .strip_prefix(&policy_root)
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| {
                target
                    .file_name()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            });
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        // A symlink named as the target canonicalizes outside its parent.
        // Directory walks already skip those links when follow_symlinks is
        // false; do the same for `--artifacts` so the mode cannot read a file
        // the named path does not contain.
        if opts.artifacts
            && !policy.scan.follow_symlinks
            && abs_target.strip_prefix(&scan_root).is_err()
        {
            drop(prepared);
            let mut findings = expired;
            // Name the link the user passed, not the file it points to, and
            // do not list it as scanned.
            findings.push(skipped_finding(
                "scan.symlink_skipped",
                target
                    .file_name()
                    .map(|name| rel_normalized(&scan_root.join(name), &policy_root))
                    .unwrap_or_else(|| rel_s.clone()),
                "Skipped: symlink target is outside the scan directory and follow_symlinks is false"
                    .into(),
            ));
            return Ok(ScanResult {
                findings,
                scanned_paths: Vec::new(),
                policy,
                policy_path,
                exit_threshold,
                suppressed: 0,
                deduplicated: 0,
                table_diagnostics: Vec::new(),
                tables: opts.table.map(|_| Vec::new()),
            });
        }
        // Artifact patterns are relative to the scanned directory, which for
        // a file target is its parent: the file is matched by its name, just
        // as a scan of that directory would match it.
        let filter_rel = if opts.artifacts {
            // The name the user passed: with --follow-symlinks the canonical
            // target may sit outside the directory, like a followed link in a
            // directory walk, which is matched by its own name too.
            target
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| rel_normalized(&abs_target, &filter_root))
        } else {
            rel_s.clone()
        };
        if !filters.allows(&filter_rel) {
            drop(prepared);
            let mut findings = expired;
            let artifacts_would_scan = !opts.artifacts
                && filters.excludes(&filter_rel)
                && target.file_name().is_some_and(|name| {
                    PathFilters::for_artifacts(&policy)
                        .is_ok_and(|f| f.allows(&name.to_string_lossy()))
                });
            let why = TargetExclusion {
                patterns: true,
                artifacts: opts.artifacts,
                default_patterns: uses_default_excludes(&policy, opts.artifacts)
                    && filters.excludes(&filter_rel),
                artifacts_would_scan,
                ..TargetExclusion::default()
            };
            findings.push(target_excluded_finding(rel_s, why));
            return Ok(ScanResult {
                findings,
                scanned_paths: Vec::new(),
                policy,
                policy_path,
                exit_threshold,
                suppressed: 0,
                deduplicated: 0,
                table_diagnostics: Vec::new(),
                tables: opts.table.map(|_| Vec::new()),
            });
        }
        let chunk = scan_one_path(
            &scan_root,
            abs_target
                .strip_prefix(&scan_root)
                .unwrap_or(abs_target.as_path()),
            &policy_root,
            &prepared,
            include_context,
        )?;
        suppressed_total += chunk.suppressed;
        deduplicated_total += chunk.deduplicated;
        let findings = prepend_policy_warnings(expired, chunk.findings);
        drop(prepared);
        return Ok(ScanResult {
            findings,
            scanned_paths: vec![rel_s],
            policy,
            policy_path,
            exit_threshold,
            suppressed: suppressed_total,
            deduplicated: deduplicated_total,
            table_diagnostics: chunk.table_diagnostics,
            tables: opts.table.map(|_| chunk.tables),
        });
    }

    let mut findings = expired;
    let prune_dirs = if opts.artifacts {
        prunable_dir_names(policy.scan.effective_artifact_exclude())
    } else {
        Vec::new()
    };
    let mut filtered_out = 0usize;
    // For a plain scan that ends up empty: would `--artifacts` have scanned
    // one of the files the patterns left out? Only then is it suggested.
    // `artifact_exclude` only matters to `--artifacts`: a bad glob there
    // drops the hint instead of failing a plain scan.
    let artifact_filters = if opts.artifacts {
        None
    } else {
        PathFilters::for_artifacts(&policy).ok()
    };
    let mut artifacts_would_scan = false;
    // Did an exclude pattern (rather than a missing include) reject a file?
    let mut exclude_matched = false;
    let mut note_rejected = |full: &Path| {
        // A file that only missed `include` is not build output that
        // `--artifacts` was made for, so it does not prompt the hint.
        let excluded = filters.excludes(&rel_normalized(full, &filter_root));
        exclude_matched |= excluded;
        if excluded
            && !artifacts_would_scan
            && let Some(af) = &artifact_filters
        {
            artifacts_would_scan = af.allows(&rel_normalized(full, &scan_root));
        }
    };
    let listing = list_files_with_ignore(
        &scan_root,
        policy.scan.follow_symlinks,
        !opts.artifacts,
        &prune_dirs,
        |full| {
            let allowed = filters.allows(&rel_normalized(full, &filter_root));
            if !allowed {
                filtered_out += 1;
                note_rejected(full);
            }
            allowed
        },
    );
    if listing.files.is_empty() {
        // With nothing listed, any file the patterns accept was hidden by Git
        // ignore rules, and any file they reject was excluded by them (even
        // if Git ignores it too). Artifacts scans do not honour Git ignore
        // rules, so there is nothing to probe.
        let probe = if opts.artifacts {
            IgnoredFilesProbe::default()
        } else {
            probe_ignored_files(
                &scan_root,
                policy.scan.follow_symlinks,
                |full| filters.allows(&rel_normalized(full, &filter_root)),
                &mut note_rejected,
            )
        };
        let why = TargetExclusion {
            patterns: filtered_out > 0 || listing.pruned_dirs > 0 || probe.rejected > 0,
            artifacts: opts.artifacts,
            // Pruned directories are matched by the default artifact
            // excludes unless `artifact_exclude` is set.
            default_patterns: uses_default_excludes(&policy, opts.artifacts)
                && (exclude_matched || listing.pruned_dirs > 0),
            // A file the probe accepted proves Git ignore rules hid it, and
            // rejected files the regular walk never reached were hidden by
            // Git as well.
            gitignore: probe.accepted.is_some() || probe.rejected > filtered_out,
            // A file Git hid from a plain scan is read by `--artifacts` unless
            // `artifact_exclude` drops it too.
            artifacts_would_scan: artifacts_would_scan
                || probe.accepted.as_deref().is_some_and(|full| {
                    artifact_filters
                        .as_ref()
                        .is_some_and(|af| af.allows(&rel_normalized(full, &scan_root)))
                }),
            symlinks: listing.skipped_symlinks > 0,
        };
        if why.any() {
            let rel = rel_normalized(&scan_root, &policy_root);
            let label = if rel.is_empty() { ".".into() } else { rel };
            findings.push(target_excluded_finding(label, why));
        }
    }
    // A build-output audit that left linked files unread must say so: with
    // other files scanned, the result would otherwise read as complete.
    if opts.artifacts && !listing.files.is_empty() && listing.skipped_symlinks > 0 {
        let rel = rel_normalized(&scan_root, &policy_root);
        findings.push(skipped_finding(
            "scan.symlink_skipped",
            if rel.is_empty() { ".".into() } else { rel },
            format!(
                "Skipped: {} symlinked file(s) not read because follow_symlinks is false. \
                 Use --follow-symlinks to scan them.",
                listing.skipped_symlinks
            ),
        ));
    }
    // Surface walk errors (permission denied, broken links, …) as info
    // findings instead of silently skipping whole subtrees.
    for err in listing.walk_errors {
        findings.push(skipped_finding(
            "scan.walk_error",
            "<walk>".into(),
            format!("Skipped: directory walk error ({err})"),
        ));
    }
    let scanned_files = listing.files;

    let chunk_results: Vec<Result<ScanChunk>> = scanned_files
        .par_iter()
        .map(|full| {
            let rel = full.strip_prefix(&scan_root).unwrap_or(full).to_path_buf();
            scan_one_path(&scan_root, &rel, &policy_root, &prepared, include_context)
        })
        .collect();

    for chunk in chunk_results {
        let chunk = chunk?;
        findings.extend(chunk.findings);
        table_diagnostics.extend(chunk.table_diagnostics);
        tables.extend(chunk.tables);
        suppressed_total += chunk.suppressed;
        deduplicated_total += chunk.deduplicated;
    }

    let scanned_paths: Vec<String> = scanned_files
        .iter()
        .map(|p| rel_normalized(p, &policy_root))
        .collect();
    drop(prepared);

    Ok(ScanResult {
        findings,
        scanned_paths,
        policy,
        policy_path,
        exit_threshold,
        suppressed: suppressed_total,
        deduplicated: deduplicated_total,
        table_diagnostics,
        tables: opts.table.map(|_| tables),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AllowlistEntry, CustomRule, Policy, Severity};

    #[test]
    fn finding_deduper_keeps_only_rule_scoped_digest() {
        let raw = "synthetic-secret-value";
        let mut deduper = FindingDeduper::new();

        assert_eq!(deduper.reported_by("secret.test", raw, 3), None);
        assert_eq!(deduper.reported_by("secret.test", raw, 4), Some(3));
        assert!(deduper.seen.keys().all(|(_, value)| value != raw));
    }

    #[test]
    fn path_filters_include_glob() {
        let mut p = Policy::default();
        p.scan.include = Some(vec!["**/only-me.txt".into()]);
        p.scan.exclude = Some(vec![]);
        let f = PathFilters::from_policy(&p).unwrap();
        assert!(f.allows("foo/only-me.txt"));
        assert!(!f.allows("foo/other.txt"));
    }

    #[test]
    fn path_filters_default_include_all() {
        let p = Policy::default();
        let f = PathFilters::from_policy(&p).unwrap();
        assert!(f.allows("anything.rs"));
    }

    #[test]
    fn path_filters_explicit_empty_include_scans_nothing() {
        let mut p = Policy::default();
        p.scan.include = Some(vec![]);
        p.scan.exclude = Some(vec![]);
        let f = PathFilters::from_policy(&p).unwrap();
        assert!(!f.allows("anything.rs"));
    }

    #[test]
    fn allowlist_suppresses_match() {
        // not real credential: synthetic detector fixture value only
        let secret = r#"sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"#;
        let hash = suppression::compute_value_hmac("secret.openai_api_key", secret);
        let mut p = Policy::default();
        p.allowlist.push(AllowlistEntry {
            rule_id: Some("secret.openai_api_key".into()),
            path: "**/*".into(),
            value_hash: Some(hash.clone()),
            reason: Some("fixture".into()),
            expires: None,
            unknown: Default::default(),
        });
        let compiled = suppression::compile_allowlist(&p.allowlist).unwrap();
        assert!(
            suppression::suppressed_by_allowlist(
                "dummy.txt",
                "secret.openai_api_key",
                secret,
                &p.allowlist,
                &compiled
            ),
            "hash {hash}"
        );
    }

    #[test]
    fn inline_suppression_reduces_emitted_findings() {
        // not real credential: synthetic detector fixture value only
        let text = "# shk-ignore-next-line secret.openai_api_key\nsk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n";
        let p = Policy::default();
        let chunk = scan_text_content("w.txt", text, &p, false).unwrap();
        assert!(
            chunk.suppressed >= 1,
            "expect suppression: findings={:?}",
            chunk.findings
        );
        assert!(
            !chunk
                .findings
                .iter()
                .any(|x| x.rule_id == "secret.openai_api_key"),
            "{:?}",
            chunk.findings
        );
    }

    #[test]
    fn duplicate_builtin_matches_emit_once_per_file_rule_and_value() {
        // not real credential: synthetic detector fixture value only
        let secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
        let text = format!("{secret}\nlet copied = \"{secret}\";\n");
        let p = Policy::default();
        let chunk = scan_text_content("w.txt", &text, &p, false).unwrap();

        assert_eq!(chunk.suppressed, 0);
        assert_eq!(chunk.deduplicated, 1);
        let matches: Vec<_> = chunk
            .findings
            .iter()
            .filter(|f| f.rule_id == "secret.openai_api_key")
            .collect();
        assert_eq!(matches.len(), 1, "{:?}", chunk.findings);
        assert_eq!(matches[0].line, 1);
    }

    #[test]
    fn custom_rules_detect_project_terms() {
        let mut p = Policy::default();
        p.rules.internal_terms = true;
        p.custom_rules.push(CustomRule {
            id: "internal.project_codename".into(),
            pattern: "ProjectNebula|社外秘".into(),
            severity: "high".into(),
            kind: "internal".into(),
            message: Some("Internal confidential term detected".into()),
            confidence: Some(0.95),
            case_insensitive: false,
            enabled: true,
        });

        let chunk = scan_text_content("notes.txt", "launch ProjectNebula\n", &p, true).unwrap();

        assert_eq!(chunk.suppressed, 0);
        let f = chunk
            .findings
            .iter()
            .find(|f| f.rule_id == "internal.project_codename")
            .expect("custom finding");
        assert_eq!(f.severity, "high");
        assert_eq!(f.kind, "internal");
        assert_eq!(f.redacted_value, "[REDACTED]");
    }

    #[test]
    fn internal_custom_rules_are_disabled_by_default() {
        let mut p = Policy::default();
        p.custom_rules.push(CustomRule {
            id: "internal.project_codename".into(),
            pattern: "ProjectNebula".into(),
            severity: "high".into(),
            kind: "internal".into(),
            message: None,
            confidence: None,
            case_insensitive: false,
            enabled: true,
        });

        let chunk = scan_text_content("notes.txt", "launch ProjectNebula\n", &p, false).unwrap();

        assert!(chunk.findings.is_empty(), "{:?}", chunk.findings);
        assert_eq!(chunk.suppressed, 0);
    }

    #[test]
    fn custom_rules_respect_allowlist() {
        let mut p = Policy::default();
        p.rules.internal_terms = true;
        p.custom_rules.push(CustomRule {
            id: "internal.project_codename".into(),
            pattern: "ProjectNebula".into(),
            severity: "high".into(),
            kind: "internal".into(),
            message: None,
            confidence: None,
            case_insensitive: false,
            enabled: true,
        });
        p.allowlist.push(AllowlistEntry {
            rule_id: Some("internal.project_codename".into()),
            path: "docs/**".into(),
            value_hash: None,
            reason: Some("public roadmap".into()),
            expires: None,
            unknown: Default::default(),
        });

        let chunk = scan_text_content("docs/roadmap.md", "ProjectNebula\n", &p, false).unwrap();

        assert!(chunk.findings.is_empty(), "{:?}", chunk.findings);
        assert_eq!(chunk.suppressed, 1);
    }

    #[test]
    fn path_matches_exclude_ignores_the_include_list() {
        let mut p = Policy::default();
        p.scan.include = Some(vec!["src/**".into()]);
        p.scan.exclude = Some(vec!["vendor/**".into()]);
        // Outside the include list: the scan filter drops it, the
        // exclude-only check does not.
        assert!(path_is_excluded(&p, "Cargo.lock").unwrap());
        assert!(!path_matches_exclude(&p, "Cargo.lock").unwrap());
        assert!(path_matches_exclude(&p, "vendor/Cargo.lock").unwrap());

        // Without `[scan].exclude` the built-in defaults apply.
        let defaults = Policy::default();
        assert!(path_matches_exclude(&defaults, "node_modules/a/Cargo.lock").unwrap());
        assert!(!path_matches_exclude(&defaults, "Cargo.lock").unwrap());

        p.scan.exclude = Some(vec!["[".into()]);
        assert!(path_matches_exclude(&p, "Cargo.lock").is_err());
    }

    #[test]
    fn policy_root_for_scan_is_cwd_only_for_targets_inside_it() {
        let cwd = canonical_or_same(&std::env::current_dir().unwrap());
        assert_eq!(policy_root_for_scan(&cwd), cwd);
        assert_eq!(policy_root_for_scan(&cwd.join("src")), cwd);

        let outside = tempfile::tempdir().unwrap();
        assert_eq!(
            policy_root_for_scan(outside.path()),
            canonical_or_same(outside.path())
        );
    }

    #[test]
    fn list_files_ignores_dot_ignore_and_skips_git_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), "").unwrap();
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join(".ignore"), "*\n").unwrap();
        fs::write(root.join(".hidden"), "").unwrap();
        fs::write(root.join("a.txt"), "").unwrap();
        fs::write(root.join("sub/b.txt"), "").unwrap();
        fs::write(root.join("sub/c.log"), "").unwrap();

        let names = |listing: FileListing| {
            let mut names: Vec<String> = listing
                .files
                .iter()
                .map(|full| rel_normalized(full, root))
                .collect();
            names.sort();
            names
        };

        let all = list_files(root, false, |_| true);
        assert!(all.walk_errors.is_empty(), "{:?}", all.walk_errors);
        assert_eq!(
            names(all),
            [".hidden", ".ignore", "a.txt", "sub/b.txt", "sub/c.log"]
        );

        let kept = list_files(root, false, |full| {
            full.extension().is_some_and(|ext| ext == "txt")
        });
        assert_eq!(names(kept), ["a.txt", "sub/b.txt"]);
    }

    #[cfg(unix)]
    #[test]
    fn list_files_lists_symlinked_files_only_when_following() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("real.txt"), "").unwrap();
        std::os::unix::fs::symlink(outside.path().join("real.txt"), dir.path().join("link.txt"))
            .unwrap();

        assert!(list_files(dir.path(), false, |_| true).files.is_empty());
        assert_eq!(list_files(dir.path(), true, |_| true).files.len(), 1);
    }

    #[test]
    fn scan_path_rejects_missing_target() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.txt");
        let result = scan_path(&missing, ScanOptions::default());
        match result {
            Err(err) => assert!(err.to_string().contains("scan target does not exist")),
            Ok(_) => panic!("missing target should fail"),
        }
    }

    #[test]
    fn scan_path_rejects_invalid_explicit_policy_root() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        fs::write(&target, "nothing here\n").unwrap();
        let missing_root = dir.path().join("missing");
        let result = scan_path(
            &target,
            ScanOptions {
                policy_root: Some(missing_root),
                ..ScanOptions::default()
            },
        );

        match result {
            Err(err) => assert!(err.to_string().contains("policy root is not a directory")),
            Ok(_) => panic!("invalid policy root should fail"),
        }
    }

    #[test]
    fn scan_path_uses_explicit_policy_root_over_cwd_heuristic() {
        let project = tempfile::tempdir().unwrap();
        // Project policy excludes the fixtures directory entirely.
        fs::write(
            project.path().join("shk.toml"),
            "[scan]\nexclude = [\"fixtures/**\"]\n",
        )
        .unwrap();
        let fixtures = project.path().join("fixtures");
        fs::create_dir(&fixtures).unwrap();
        // not real credential: synthetic detector fixture value only
        fs::write(
            fixtures.join("secret.txt"),
            "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
        )
        .unwrap();

        // Scanning the subdirectory without an explicit policy root loses the
        // project policy (neither cwd nor the target dir holds shk.toml).
        let res = scan_path(&fixtures, ScanOptions::default()).unwrap();
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule_id.starts_with("secret.")),
            "without policy_root the project exclude must not apply: {:?}",
            res.findings
        );

        // GUI callers pass the project root explicitly and get the same
        // result as `shk scan` run from the project root.
        let opts = ScanOptions {
            policy_root: Some(project.path().to_path_buf()),
            ..ScanOptions::default()
        };
        let res = scan_path(&fixtures, opts).unwrap();
        assert!(res.policy_path.is_some(), "project shk.toml must be loaded");
        let rule_ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            rule_ids,
            ["scan.target_excluded"],
            "excluded fixtures must only report that they were not scanned"
        );
    }

    fn artifact_project() -> (tempfile::TempDir, PathBuf) {
        let project = tempfile::tempdir().unwrap();
        git_ok(project.path(), &["init", "-q"]);
        fs::write(project.path().join(".gitignore"), "dist/\n").unwrap();
        let dist = project.path().join("dist");
        fs::create_dir_all(dist.join("assets")).unwrap();
        fs::write(
            dist.join("assets/app.js"),
            format!("const k=\"{}\";\n", synthetic_openai_key()),
        )
        .unwrap();
        fs::write(
            dist.join("assets/app.js.map"),
            format!(
                "{{\"version\":3,\"sourcesContent\":[\"const k=\\\"{}\\\"\"]}}",
                synthetic_openai_key()
            ),
        )
        .unwrap();
        (project, dist)
    }

    fn secret_files(res: &ScanResult) -> Vec<String> {
        let mut files: Vec<String> = res
            .findings
            .iter()
            .filter(|f| f.rule_id.starts_with("secret."))
            .map(|f| f.file.clone())
            .collect();
        files.sort();
        files.dedup();
        files
    }

    #[test]
    fn excluded_directory_target_reports_target_excluded() {
        let (project, dist) = artifact_project();
        let res = scan_path(
            &dist,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(secret_files(&res).is_empty());
        let excluded: Vec<&Finding> = res
            .findings
            .iter()
            .filter(|f| f.rule_id == "scan.target_excluded")
            .collect();
        assert_eq!(excluded.len(), 1, "{:?}", res.findings);
        assert_eq!(excluded[0].file, "dist");
        assert!(excluded[0].message.contains("--artifacts"));

        let single = scan_path(
            &dist.join("assets/app.js"),
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(single.findings.len(), 1);
        assert_eq!(single.findings[0].rule_id, "scan.target_excluded");
        assert!(
            single.scanned_paths.is_empty(),
            "{:?}",
            single.scanned_paths
        );
    }

    #[test]
    fn whole_tree_scan_does_not_report_target_excluded() {
        let (project, _dist) = artifact_project();
        fs::write(project.path().join("readme.txt"), "hello\n").unwrap();
        let res = scan_path(
            project.path(),
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(
            res.findings
                .iter()
                .all(|f| f.rule_id != "scan.target_excluded"),
            "{:?}",
            res.findings
        );
    }

    #[test]
    fn artifacts_mode_scans_gitignored_build_output() {
        let (project, dist) = artifact_project();
        for target in [project.path().to_path_buf(), dist.clone()] {
            let res = scan_path(
                &target,
                ScanOptions {
                    policy_root: Some(project.path().to_path_buf()),
                    artifacts: true,
                    ..ScanOptions::default()
                },
            )
            .unwrap();
            assert_eq!(
                secret_files(&res),
                ["dist/assets/app.js", "dist/assets/app.js.map"],
                "target {}",
                target.display()
            );
        }
    }

    #[test]
    fn artifacts_mode_uses_artifact_size_limit() {
        let (project, dist) = artifact_project();
        let mut big = "x".repeat(2 * 1024 * 1024);
        big.push_str(&format!(";const k=\"{}\";\n", synthetic_openai_key()));
        fs::write(dist.join("assets/vendor.js"), big).unwrap();
        let opts = |artifacts| ScanOptions {
            policy_root: Some(project.path().to_path_buf()),
            artifacts,
            ..ScanOptions::default()
        };

        let res = scan_path(&dist, opts(true)).unwrap();
        assert!(secret_files(&res).contains(&"dist/assets/vendor.js".to_string()));

        fs::write(
            project.path().join("shk.toml"),
            "[scan]\nartifact_max_file_size_bytes = 1048576\n",
        )
        .unwrap();
        let res = scan_path(&dist, opts(true)).unwrap();
        assert!(!secret_files(&res).contains(&"dist/assets/vendor.js".to_string()));
        assert!(
            res.findings.iter().any(|f| {
                f.rule_id == "scan.file_too_large" && f.file == "dist/assets/vendor.js"
            })
        );
    }

    #[test]
    fn artifacts_mode_reports_target_excluded_without_artifacts_hint() {
        let (project, dist) = artifact_project();
        fs::write(
            project.path().join("shk.toml"),
            "[scan]\nartifact_exclude = [\"**/*\"]\n",
        )
        .unwrap();
        let res = scan_path(
            &dist,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                artifacts: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        let finding = &res.findings[0];
        assert_eq!(finding.rule_id, "scan.target_excluded");
        assert!(finding.message.contains("artifact_exclude"));
        assert!(!finding.message.contains("--artifacts"));
        // A custom list, so the built-in defaults are not described.
        assert!(!finding.message.contains("The defaults"));
    }

    #[test]
    fn file_target_outside_policy_root_is_matched_by_file_name() {
        // `exclude` patterns are policy-root relative; a file outside the
        // policy root is matched by its name, as `path_is_excluded` callers
        // (pseudonymize --check-remaining) expect.
        let project = tempfile::tempdir().unwrap();
        fs::write(
            project.path().join("shk.toml"),
            "[scan]\nexclude = [\"**/exports/**\"]\n",
        )
        .unwrap();
        let outside = tempfile::tempdir().unwrap();
        let exports = outside.path().join("exports");
        fs::create_dir(&exports).unwrap();
        let target = exports.join("out.txt");
        fs::write(&target, format!("{}\n", synthetic_openai_key())).unwrap();
        let res = scan_path(
            &target,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(!secret_files(&res).is_empty(), "{:?}", res.findings);
        assert!(
            res.findings
                .iter()
                .all(|f| f.rule_id != "scan.target_excluded")
        );
    }

    #[test]
    fn gitignored_directory_target_reports_target_excluded() {
        let project = tempfile::tempdir().unwrap();
        git_ok(project.path(), &["init", "-q"]);
        fs::write(project.path().join(".gitignore"), "*.js\n").unwrap();
        let out = project.path().join("out");
        fs::create_dir(&out).unwrap();
        fs::write(
            out.join("app.js"),
            format!("const k=\"{}\";\n", synthetic_openai_key()),
        )
        .unwrap();
        let res = scan_path(
            &out,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        assert_eq!(res.findings[0].rule_id, "scan.target_excluded");
        assert_eq!(res.findings[0].file, "out");
        assert!(res.findings[0].message.contains("ignored by Git"));

        // An empty directory has nothing to report.
        let empty = project.path().join("empty");
        fs::create_dir(&empty).unwrap();
        let res = scan_path(
            &empty,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(res.findings.is_empty(), "{:?}", res.findings);
    }

    #[test]
    fn artifacts_mode_prunes_excluded_dependency_dirs_and_names_its_size_key() {
        let (project, dist) = artifact_project();
        let deps = dist.join("node_modules/pkg");
        fs::create_dir_all(&deps).unwrap();
        fs::write(
            deps.join("index.js"),
            format!("const k=\"{}\";\n", synthetic_openai_key()),
        )
        .unwrap();
        fs::write(
            project.path().join("shk.toml"),
            "[scan]\nmax_file_size_bytes = 8\nartifact_max_file_size_bytes = 8\n",
        )
        .unwrap();
        let res = scan_path(
            &dist,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                artifacts: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        let too_large: Vec<&Finding> = res
            .findings
            .iter()
            .filter(|f| f.rule_id == "scan.file_too_large")
            .collect();
        assert_eq!(too_large.len(), 2, "{:?}", res.findings);
        assert!(
            too_large
                .iter()
                .all(|f| f.message.contains("artifact_max_file_size_bytes")
                    && !f.file.contains("node_modules"))
        );
    }

    fn artifact_opts(project: &Path, artifacts: bool) -> ScanOptions {
        ScanOptions {
            policy_root: Some(project.to_path_buf()),
            artifacts,
            ..ScanOptions::default()
        }
    }

    #[test]
    fn artifacts_mode_scans_a_single_file_by_name() {
        let (project, dist) = artifact_project();
        let file = dist.join("assets/app.js");
        let res = scan_path(&file, artifact_opts(project.path(), true)).unwrap();
        assert_eq!(secret_files(&res), ["dist/assets/app.js"]);
        assert_eq!(res.scanned_paths, ["dist/assets/app.js"]);
    }

    #[test]
    fn artifacts_mode_keeps_allowlists_and_ignores_a_nested_policy() {
        let (project, dist) = artifact_project();
        fs::write(
            dist.join("assets/app.js"),
            format!("const k=\"{}\"; // shk-ignore\n", synthetic_openai_key()),
        )
        .unwrap();
        fs::write(dist.join("assets/app.js.map"), "{\"version\":3}\n").unwrap();
        fs::write(dist.join(".ignore"), "*\n").unwrap();
        fs::create_dir_all(project.path().join(".git/info")).unwrap();
        fs::write(project.path().join(".git/info/exclude"), "*.js\n").unwrap();
        fs::write(
            dist.join("shk.toml"),
            "[rules]\nsecrets = false\n[scan]\nartifact_exclude = [\"**/*\"]\n",
        )
        .unwrap();
        fs::write(
            project.path().join("shk.toml"),
            "[[allowlist]]\nrule_id = \"secret.openai_api_key\"\npath = \"dist/**\"\n",
        )
        .unwrap();
        let res = scan_path(&dist, artifact_opts(project.path(), true)).unwrap();
        assert!(secret_files(&res).is_empty(), "{:?}", res.findings);
        assert!(res.suppressed >= 1, "suppressed {}", res.suppressed);
    }

    #[test]
    fn artifacts_mode_clamps_zero_and_oversized_limits() {
        let (project, dist) = artifact_project();
        for raw in ["0", "999999999999"] {
            fs::write(
                project.path().join("shk.toml"),
                format!("[scan]\nartifact_max_file_size_bytes = {raw}\n"),
            )
            .unwrap();
            let res = scan_path(&dist, artifact_opts(project.path(), true)).unwrap();
            assert!(
                secret_files(&res).contains(&"dist/assets/app.js".to_string()),
                "{raw}: {:?}",
                res.findings
            );
            let warning: Vec<_> = res
                .findings
                .iter()
                .filter(|f| f.rule_id == "policy.artifact_max_file_size_bytes")
                .collect();
            assert_eq!(warning.len(), 1, "{raw}: {:?}", res.findings);
            assert_eq!(warning[0].severity, "low");
            assert_eq!(res.exit_threshold, Severity::High);
        }
    }

    #[cfg(unix)]
    #[test]
    fn artifacts_mode_does_not_read_a_symlink_outside_the_named_file() {
        let (project, dist) = artifact_project();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.js");
        fs::write(
            &secret,
            format!("const k=\"{}\";\n", synthetic_openai_key()),
        )
        .unwrap();
        let link = dist.join("escape.js");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let walked = scan_path(&dist, artifact_opts(project.path(), true)).unwrap();
        assert!(
            !walked.scanned_paths.iter().any(|p| p.contains("escape.js")),
            "{:?}",
            walked.scanned_paths
        );

        let named = scan_path(&link, artifact_opts(project.path(), true)).unwrap();
        assert!(secret_files(&named).is_empty(), "{:?}", named.findings);
        assert!(
            named
                .findings
                .iter()
                .any(|f| f.rule_id == "scan.symlink_skipped"),
            "{:?}",
            named.findings
        );
    }

    #[test]
    fn artifacts_target_holding_only_pruned_dirs_reports_target_excluded() {
        let (project, _dist) = artifact_project();
        let layer = project.path().join("layer");
        fs::create_dir_all(layer.join("nodejs/node_modules/pkg")).unwrap();
        fs::write(layer.join("nodejs/node_modules/pkg/index.js"), "x\n").unwrap();
        let res = scan_path(
            &layer,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                artifacts: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        assert_eq!(res.findings[0].rule_id, "scan.target_excluded");
        assert!(res.findings[0].message.contains("artifact_exclude"));
    }

    #[test]
    fn target_hidden_by_patterns_and_gitignore_names_both_causes() {
        let project = tempfile::tempdir().unwrap();
        git_ok(project.path(), &["init", "-q"]);
        fs::write(project.path().join(".gitignore"), "*.json\n").unwrap();
        let out = project.path().join("out");
        fs::create_dir(&out).unwrap();
        fs::write(out.join("logo.png"), "x").unwrap();
        fs::write(out.join("secrets.json"), "{}\n").unwrap();
        let res = scan_path(
            &out,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        assert!(
            res.findings[0]
                .message
                .contains("include/exclude patterns or is ignored by Git"),
            "{}",
            res.findings[0].message
        );
    }

    #[test]
    fn target_both_gitignored_and_excluded_reports_target_excluded() {
        let project = tempfile::tempdir().unwrap();
        git_ok(project.path(), &["init", "-q"]);
        fs::write(project.path().join(".gitignore"), "*.png\n").unwrap();
        let images = project.path().join("images");
        fs::create_dir(&images).unwrap();
        fs::write(images.join("logo.png"), "x").unwrap();
        let res = scan_path(
            &images,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        assert_eq!(res.findings[0].rule_id, "scan.target_excluded");
        assert!(
            res.findings[0]
                .message
                .contains("matches [scan] include/exclude")
        );
    }

    #[test]
    fn artifacts_file_target_is_matched_by_name_like_its_directory_scan() {
        let (project, dist) = artifact_project();
        let pkg_dist = dist.join("node_modules/pkg/dist");
        fs::create_dir_all(&pkg_dist).unwrap();
        let dep = pkg_dist.join("index.js");
        fs::write(&dep, format!("const k=\"{}\";\n", synthetic_openai_key())).unwrap();
        fs::write(pkg_dist.join("logo.png"), "x").unwrap();
        let opts = || ScanOptions {
            policy_root: Some(project.path().to_path_buf()),
            artifacts: true,
            ..ScanOptions::default()
        };
        // Named directly or through its own directory, the file is scanned;
        // `**/node_modules/**` only prunes below the scanned directory.
        let direct = scan_path(&dep, opts()).unwrap();
        let via_dir = scan_path(&pkg_dist, opts()).unwrap();
        assert_eq!(secret_files(&direct), secret_files(&via_dir));
        assert_eq!(
            secret_files(&direct),
            ["dist/node_modules/pkg/dist/index.js"]
        );
        // The file name is matched against artifact_exclude.
        let logo = scan_path(&pkg_dist.join("logo.png"), opts()).unwrap();
        assert_eq!(logo.findings.len(), 1, "{:?}", logo.findings);
        assert_eq!(logo.findings[0].rule_id, "scan.target_excluded");
    }

    #[test]
    fn bare_file_name_scans_from_the_current_directory() {
        assert_eq!(
            scan_root_for_target(Path::new("link.js")),
            PathBuf::from(".")
        );
        assert_eq!(
            scan_root_for_target(Path::new("dist/link.js")),
            PathBuf::from("dist")
        );
    }

    #[test]
    fn artifacts_mode_never_lowers_the_regular_size_limit() {
        let mut policy = Policy::default();
        policy.scan.max_file_size_bytes = 64 * 1024 * 1024;
        let opts = ScanOptions {
            artifacts: true,
            ..ScanOptions::default()
        };
        assert!(normalize_artifact_limit(&mut policy).is_empty());
        let prepared = PreparedScan::new(&policy).unwrap().for_mode(&opts);
        assert_eq!(prepared.file_size_limit, 64 * 1024 * 1024);
        // Document extraction keeps the regular limit.
        assert_eq!(policy.scan.max_file_size_bytes, 64 * 1024 * 1024);

        let mut policy = Policy::default();
        normalize_artifact_limit(&mut policy);
        let prepared = PreparedScan::new(&policy).unwrap().for_mode(&opts);
        assert_eq!(prepared.file_size_limit, 32 * 1024 * 1024);
        assert_eq!(policy.scan.max_file_size_bytes, 1_048_576);

        // A huge regular limit cannot lift artifacts mode past the cap.
        let mut policy = Policy::default();
        policy.scan.max_file_size_bytes = 10 * 1024 * 1024 * 1024;
        normalize_artifact_limit(&mut policy);
        let prepared = PreparedScan::new(&policy).unwrap().for_mode(&opts);
        assert_eq!(
            prepared.file_size_limit,
            crate::policy::ARTIFACT_MAX_FILE_SIZE_CAP_BYTES
        );
    }

    #[test]
    fn size_skip_names_the_key_that_set_the_limit() {
        let mut policy = Policy::default();
        policy.scan.max_file_size_bytes = 64 * 1024 * 1024;
        let opts = ScanOptions {
            artifacts: true,
            ..ScanOptions::default()
        };
        normalize_artifact_limit(&mut policy);
        let prepared = PreparedScan::new(&policy).unwrap().for_mode(&opts);
        assert_eq!(prepared.size_limit_key, "max_file_size_bytes");

        let mut policy = Policy::default();
        normalize_artifact_limit(&mut policy);
        let prepared = PreparedScan::new(&policy).unwrap().for_mode(&opts);
        assert_eq!(prepared.size_limit_key, "artifact_max_file_size_bytes");
        let plain = PreparedScan::new(&policy)
            .unwrap()
            .for_mode(&ScanOptions::default());
        assert_eq!(plain.size_limit_key, "max_file_size_bytes");
    }

    #[test]
    fn size_skip_names_the_cap_when_it_lowered_the_limit() {
        let mut policy = Policy::default();
        policy.scan.max_file_size_bytes = 200 * 1024 * 1024;
        let opts = ScanOptions {
            artifacts: true,
            ..ScanOptions::default()
        };
        normalize_artifact_limit(&mut policy);
        let prepared = PreparedScan::new(&policy).unwrap().for_mode(&opts);
        assert_eq!(prepared.size_limit_key, "the --artifacts size cap");
    }

    #[test]
    fn artifacts_mode_keeps_the_regular_limit_for_documents() {
        let (project, dist) = artifact_project();
        let mut pdf = b"%PDF-1.4\n".to_vec();
        pdf.resize(2 * 1024 * 1024, b' ');
        fs::write(dist.join("guide.pdf"), pdf).unwrap();
        let res = scan_path(
            &dist,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                artifacts: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        let skip = res
            .findings
            .iter()
            .find(|f| f.file == "dist/guide.pdf")
            .expect("pdf finding");
        assert_eq!(skip.rule_id, "scan.file_too_large");
        assert!(
            skip.message
                .contains("document exceeds max_file_size_bytes")
        );
    }

    #[test]
    fn bad_artifact_exclude_glob_does_not_break_plain_scans() {
        let (project, dist) = artifact_project();
        fs::write(
            project.path().join("shk.toml"),
            "[scan]\nartifact_exclude = [\"a/{b\"]\n",
        )
        .unwrap();
        let opts = |artifacts| ScanOptions {
            policy_root: Some(project.path().to_path_buf()),
            artifacts,
            ..ScanOptions::default()
        };
        // Plain scans never use artifact_exclude: dist is reported as
        // excluded, just without the --artifacts hint.
        let res = scan_path(&dist, opts(false)).unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        assert_eq!(res.findings[0].rule_id, "scan.target_excluded");
        assert!(scan_path(&dist, opts(true)).is_err());
    }

    #[test]
    fn artifacts_scans_a_renamed_text_file_with_a_document_extension_raw() {
        let (project, dist) = artifact_project();
        let mut text = format!("const k=\"{}\";\n", synthetic_openai_key());
        text.push_str(&"x".repeat(2 * 1024 * 1024));
        fs::write(dist.join("notes.pdf"), text).unwrap();
        let res = scan_path(
            &dist,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                artifacts: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(
            secret_files(&res).contains(&"dist/notes.pdf".to_string()),
            "{:?}",
            res.findings
        );
    }

    #[test]
    fn custom_include_alone_still_describes_the_default_excludes() {
        let (project, dist) = artifact_project();
        fs::write(
            project.path().join("shk.toml"),
            "[scan]\ninclude = [\"src/**\", \"dist/**\"]\n",
        )
        .unwrap();
        let res = scan_path(
            &dist,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        assert!(
            res.findings[0]
                .message
                .contains("The defaults exclude dist/")
        );
    }

    #[test]
    fn include_miss_alone_does_not_blame_the_default_excludes() {
        let project = tempfile::tempdir().unwrap();
        git_ok(project.path(), &["init", "-q"]);
        fs::write(
            project.path().join("shk.toml"),
            "[scan]\ninclude = [\"src/**\"]\n",
        )
        .unwrap();
        let docs = project.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("notes.txt"), "hello\n").unwrap();
        let res = scan_path(
            &docs,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        let message = &res.findings[0].message;
        assert_eq!(res.findings[0].rule_id, "scan.target_excluded");
        assert!(!message.contains("The defaults exclude"), "{message}");
        assert!(!message.contains("ignored by Git"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn artifacts_directory_scan_reports_unread_symlinked_files() {
        let (project, dist) = artifact_project();
        let outside = project.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(
            outside.join("secret.js"),
            format!("const k=\"{}\";\n", synthetic_openai_key()),
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.join("secret.js"), dist.join("link.js")).unwrap();
        let opts = |artifacts, follow_symlinks| ScanOptions {
            policy_root: Some(project.path().to_path_buf()),
            artifacts,
            follow_symlinks,
            ..ScanOptions::default()
        };
        let skipped = |res: &ScanResult| -> Vec<String> {
            res.findings
                .iter()
                .filter(|f| f.rule_id == "scan.symlink_skipped")
                .map(|f| format!("{}: {}", f.file, f.message))
                .collect()
        };

        let res = scan_path(&dist, opts(true, false)).unwrap();
        let notes = skipped(&res);
        assert_eq!(notes.len(), 1, "{:?}", res.findings);
        assert!(notes[0].starts_with("dist: Skipped: 1 symlinked file(s)"));
        assert!(!res.scanned_paths.iter().any(|p| p.contains("link.js")));

        // Followed links are read, so there is nothing to report.
        let res = scan_path(&dist, opts(true, true)).unwrap();
        assert!(skipped(&res).is_empty(), "{:?}", res.findings);
        // A plain scan keeps skipping links without a finding.
        let res = scan_path(project.path(), opts(false, false)).unwrap();
        assert!(skipped(&res).is_empty(), "{:?}", res.findings);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlinks_are_not_reported_as_unfollowed_files() {
        let project = tempfile::tempdir().unwrap();
        git_ok(project.path(), &["init", "-q"]);
        let root = project.path().join("links");
        fs::create_dir_all(root.join("dir")).unwrap();
        std::os::unix::fs::symlink(project.path().join("missing"), root.join("broken")).unwrap();
        std::os::unix::fs::symlink(root.join("dir"), root.join("to-dir")).unwrap();
        let res = scan_path(
            &root,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(res.findings.is_empty(), "{:?}", res.findings);
    }

    #[test]
    fn many_empty_directories_are_not_reported_as_ignored() {
        let project = tempfile::tempdir().unwrap();
        git_ok(project.path(), &["init", "-q"]);
        let root = project.path().join("empty");
        for i in 0..(IGNORED_FILES_PROBE_LIMIT + 50) {
            fs::create_dir_all(root.join(format!("d{i}"))).unwrap();
        }
        let res = scan_path(
            &root,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(res.findings.is_empty(), "{:?}", res.findings);
    }

    #[test]
    fn tracked_excluded_files_are_counted_once() {
        let project = tempfile::tempdir().unwrap();
        git_ok(project.path(), &["init", "-q"]);
        let root = project.path().join("pkg");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a.txt"), "x\n").unwrap();
        fs::write(root.join("b.txt"), "y\n").unwrap();
        git_ok(project.path(), &["add", "pkg"]);
        let mut calls = 0usize;
        let listing = list_files_with_ignore(&root, false, true, &[], |_| {
            calls += 1;
            false
        });
        assert!(listing.files.is_empty());
        assert_eq!(calls, 2);
    }

    #[test]
    fn gitignored_and_excluded_build_output_names_git_and_suggests_artifacts() {
        let (project, dist) = artifact_project();
        fs::write(project.path().join(".gitignore"), "dist/*\n").unwrap();
        let res = scan_path(
            &dist,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        let message = &res.findings[0].message;
        assert!(
            message.contains("include/exclude patterns or is ignored by Git"),
            "{message}"
        );
        assert!(message.contains("--artifacts"), "{message}");
    }

    #[test]
    fn media_only_target_does_not_suggest_artifacts() {
        let project = tempfile::tempdir().unwrap();
        let images = project.path().join("images");
        fs::create_dir(&images).unwrap();
        fs::write(images.join("logo.png"), "x").unwrap();
        let opts = || ScanOptions {
            policy_root: Some(project.path().to_path_buf()),
            ..ScanOptions::default()
        };
        for target in [images.clone(), images.join("logo.png")] {
            let res = scan_path(&target, opts()).unwrap();
            assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
            assert_eq!(res.findings[0].rule_id, "scan.target_excluded");
            assert!(
                !res.findings[0].message.contains("--artifacts"),
                "{}",
                res.findings[0].message
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn artifacts_follow_symlinks_file_target_is_matched_by_link_name() {
        let (project, dist) = artifact_project();
        let vendor = project.path().join("node_modules/lib");
        fs::create_dir_all(&vendor).unwrap();
        fs::write(
            vendor.join("vendor.js"),
            format!("const k=\"{}\";\n", synthetic_openai_key()),
        )
        .unwrap();
        let link = dist.join("vendor.js");
        std::os::unix::fs::symlink(vendor.join("vendor.js"), &link).unwrap();
        let res = scan_path(
            &link,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                artifacts: true,
                follow_symlinks: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(!secret_files(&res).is_empty(), "{:?}", res.findings);
    }

    #[test]
    fn read_budget_caps_a_permit_and_returns_it_on_drop() {
        let budget = ReadBudget::new(READ_BUDGET_BYTES);
        {
            let whole = budget.acquire(u64::MAX);
            assert_eq!(whole.bytes, READ_BUDGET_BYTES);
            assert_eq!(*budget.available.lock().unwrap(), 0);
        }
        let a = budget.acquire(10);
        let b = budget.acquire(20);
        assert_eq!(*budget.available.lock().unwrap(), READ_BUDGET_BYTES - 30);
        drop((a, b));
        assert_eq!(*budget.available.lock().unwrap(), READ_BUDGET_BYTES);
    }

    #[cfg(unix)]
    #[test]
    fn target_holding_only_unfollowed_symlinks_reports_target_excluded() {
        let (project, _dist) = artifact_project();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("real.js"), "x\n").unwrap();
        let links = project.path().join("links");
        fs::create_dir(&links).unwrap();
        std::os::unix::fs::symlink(outside.path().join("real.js"), links.join("app.js")).unwrap();
        let res = scan_path(
            &links,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                artifacts: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.findings.len(), 1, "{:?}", res.findings);
        assert_eq!(res.findings[0].rule_id, "scan.target_excluded");
        assert!(
            res.findings[0]
                .message
                .contains("is a symlink that is not followed"),
            "{}",
            res.findings[0].message
        );
    }

    #[test]
    fn prunable_dir_names_only_accepts_literal_any_depth_dirs() {
        let patterns: Vec<String> = [
            "**/node_modules/**",
            "**/.git/**",
            "dist/**",
            "**/*.png",
            "**/vendor*/**",
            "**/a/b/**",
            "**//**",
        ]
        .iter()
        .map(|p| p.to_string())
        .collect();
        assert_eq!(prunable_dir_names(&patterns), ["node_modules", ".git"]);
    }

    #[test]
    fn artifacts_mode_matches_artifact_exclude_relative_to_target() {
        let (project, dist) = artifact_project();
        // `exclude` would hide dist/ entirely; artifacts mode ignores it and
        // applies `artifact_exclude` relative to the scanned directory.
        fs::write(
            project.path().join("shk.toml"),
            "[scan]\nexclude = [\"dist/**\"]\nartifact_exclude = [\"**/*.map\"]\n",
        )
        .unwrap();
        let res = scan_path(
            &dist,
            ScanOptions {
                policy_root: Some(project.path().to_path_buf()),
                artifacts: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(secret_files(&res), ["dist/assets/app.js"]);
    }

    #[cfg(unix)]
    #[test]
    fn scan_skips_symlinked_files_when_follow_symlinks_disabled() {
        let outside = tempfile::tempdir().unwrap();
        let secret_path = outside.path().join("secret.txt");
        // not real credential: synthetic detector fixture value only
        fs::write(
            &secret_path,
            "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
        )
        .unwrap();

        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("clean.txt"), "nothing here\n").unwrap();
        std::os::unix::fs::symlink(&secret_path, root.path().join("link.txt")).unwrap();

        let res = scan_path(root.path(), ScanOptions::default()).unwrap();

        assert!(
            !res.scanned_paths.iter().any(|p| p.contains("link.txt")),
            "symlinked file must not be read when follow_symlinks=false: {:?}",
            res.scanned_paths
        );
        assert!(res.findings.is_empty(), "{:?}", res.findings);
    }

    // A symlink to a directory above the scan root contains the root, so
    // descending into it walks the root again. Without the loop check it also
    // walks everything above the root once, including a link to `/`.
    #[cfg(unix)]
    #[test]
    fn follow_symlinks_reports_an_ancestor_symlink_as_a_loop() {
        let td = tempfile::tempdir().unwrap();
        let outside = td.path().join("outside");
        fs::create_dir(&outside).unwrap();
        // not real credential: synthetic detector fixture value only
        fs::write(
            outside.join("stray.txt"),
            "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
        )
        .unwrap();
        let root = td.path().join("root");
        fs::create_dir_all(root.join("deep")).unwrap();
        fs::write(root.join("file.txt"), "nothing here\n").unwrap();
        std::os::unix::fs::symlink(td.path(), root.join("deep/up")).unwrap();

        let names = |listing: FileListing| {
            let mut names: Vec<String> = listing
                .files
                .iter()
                .map(|full| rel_normalized(full, &root))
                .collect();
            names.sort();
            names
        };

        let followed = list_files(&root, true, |_| true);
        assert!(
            followed
                .walk_errors
                .iter()
                .any(|err| { err.contains("File system loop found") && err.contains("deep/up") }),
            "{:?}",
            followed.walk_errors
        );
        assert_eq!(names(followed), ["file.txt"]);

        let plain = list_files(&root, false, |_| true);
        assert!(plain.walk_errors.is_empty(), "{:?}", plain.walk_errors);
        assert_eq!(names(plain), ["file.txt"]);

        let res = scan_path(
            &root,
            ScanOptions {
                follow_symlinks: true,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(
            res.scanned_paths.iter().any(|p| p == "file.txt"),
            "{:?}",
            res.scanned_paths
        );
        assert!(
            !res.scanned_paths.iter().any(|p| p.contains("stray")),
            "ancestor symlink must not widen the scan: {:?}",
            res.scanned_paths
        );
        assert!(
            res.findings.iter().any(|f| {
                f.rule_id == "scan.walk_error" && f.message.contains("File system loop found")
            }),
            "{:?}",
            res.findings
        );
        assert!(
            !res.findings
                .iter()
                .any(|f| f.rule_id.starts_with("secret.")),
            "content above the root must not be scanned: {:?}",
            res.findings
        );
    }

    // An outside directory that does not contain the scan root is not a loop.
    #[cfg(unix)]
    #[test]
    fn follow_symlinks_follows_a_directory_symlink_outside_the_root() {
        let td = tempfile::tempdir().unwrap();
        let outside = td.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("stray.txt"), "nothing here\n").unwrap();
        let root = td.path().join("root");
        fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();

        let listing = list_files(&root, true, |_| true);
        assert!(listing.walk_errors.is_empty(), "{:?}", listing.walk_errors);
        let mut names: Vec<String> = listing
            .files
            .iter()
            .map(|full| rel_normalized(full, &root))
            .collect();
        names.sort();
        assert_eq!(names, ["link/stray.txt"]);
    }

    fn cp932(text: &str) -> Vec<u8> {
        let (bytes, _, unmappable) = encoding_rs::SHIFT_JIS.encode(text);
        assert!(!unmappable);
        bytes.into_owned()
    }

    fn rule_positions(findings: &[Finding]) -> Vec<(&str, usize, usize)> {
        findings
            .iter()
            .filter(|f| !f.rule_id.starts_with("scan."))
            .map(|f| (f.rule_id.as_str(), f.line, f.column))
            .collect()
    }

    fn has_rule(findings: &[Finding], rule_id: &str) -> bool {
        findings.iter().any(|f| f.rule_id == rule_id)
    }

    // not real personal data: synthetic detector fixture values only
    fn synthetic_japanese_table() -> String {
        format!(
            "氏名,住所,連絡先\r\n見本,東京都千代田区架空町1-2-3,user@{}\r\n", // shk-ignore pii.ja.address
            "example.com"
        )
    }

    #[test]
    fn cp932_tables_report_the_same_findings_as_utf8() {
        let table = synthetic_japanese_table();
        for name in ["a.csv", "A.TSV"] {
            let utf8 = tempfile::tempdir().unwrap();
            fs::write(utf8.path().join(name), &table).unwrap();
            let utf8 = scan_path(utf8.path(), ScanOptions::default()).unwrap();

            let legacy = tempfile::tempdir().unwrap();
            fs::write(legacy.path().join(name), cp932(&table)).unwrap();
            let legacy = scan_path(legacy.path(), ScanOptions::default()).unwrap();

            assert!(
                has_rule(&utf8.findings, "pii.ja.address"),
                "{:?}",
                utf8.findings
            );
            assert_eq!(
                rule_positions(&legacy.findings),
                rule_positions(&utf8.findings)
            );
            let note = legacy
                .findings
                .iter()
                .find(|f| f.rule_id == "scan.decoded_legacy_encoding")
                .unwrap_or_else(|| panic!("{:?}", legacy.findings));
            assert_eq!((note.severity.as_str(), note.file.as_str()), ("info", name));
            assert!(!has_rule(&legacy.findings, "scan.non_utf8_lossy"));
            assert!(!has_rule(&utf8.findings, "scan.decoded_legacy_encoding"));
        }
    }

    #[test]
    fn stray_byte_does_not_clear_a_cp932_table() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("shk.toml"),
            "[rules]\ninternal_terms = true\n\n[[custom_rules]]\nid = \"internal.project\"\npattern = \"ProjectNebula\"\nseverity = \"high\"\nmessage = \"Internal project name\"\n\n[[custom_rules]]\nid = \"pii.employee_id\"\nkind = \"pii\"\npattern = \"EMP-[0-9]{6}\"\nseverity = \"high\"\nmessage = \"Employee ID\"\n",
        )
        .unwrap();
        let mut bytes = b"a,\x81".to_vec();
        bytes.extend_from_slice(synthetic_openai_key().as_bytes());
        bytes.extend_from_slice(b"\nb,\x81ProjectNebula\nc,\x81EMP-123456\n");
        // The decoded text shows the first key of this line, not the second.
        bytes.extend_from_slice(format!("d,{}Y,", synthetic_openai_key()).as_bytes());
        bytes.push(0x81);
        bytes.extend_from_slice(format!("{}Z\n", synthetic_openai_key()).as_bytes());
        bytes.extend_from_slice(b"e,\x81passport: AB1234567\n"); // shk-ignore pii.ja.passport
        fs::write(root.path().join("a.csv"), &bytes).unwrap();
        let opts = ScanOptions {
            policy_root: Some(root.path().to_path_buf()),
            ..ScanOptions::default()
        };
        let res = scan_path(&root.path().join("a.csv"), opts).unwrap();
        assert!(has_rule(&res.findings, "scan.decoded_legacy_encoding"));
        for (rule, expected) in [
            ("secret.openai_api_key", vec![1, 4, 4]),
            ("internal.project", vec![2]),
            ("pii.employee_id", vec![3]),
            ("pii.en.passport", vec![5]),
        ] {
            let mut lines: Vec<usize> = res
                .findings
                .iter()
                .filter(|f| f.rule_id == rule)
                .map(|f| f.line)
                .collect();
            lines.sort_unstable();
            assert_eq!(lines, expected, "{rule}: {:?}", res.findings);
        }
    }

    #[test]
    fn cp932_secrets_next_to_japanese_text_are_reported_once() {
        // not a real credential: synthetic detector fixture value only
        let url = ["postgres", "://app:S3cretPassw0rd@db.internal/app"].concat(); // shk-ignore pii.email
        // The second bytes of `ア` and `表` are the ASCII `A` and `\\`.
        let table = format!(
            "接続,{url},本番環境\nアpassword=q8Zr2Lk9Xw4Tn7Vb,表\nアuser@{},x\n",
            "example.com"
        );
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.csv"), &table).unwrap();
        let utf8 = scan_path(root.path(), ScanOptions::default()).unwrap();
        assert!(
            has_rule(&utf8.findings, "secret.database_url"),
            "{:?}",
            utf8.findings
        );
        fs::write(root.path().join("a.csv"), cp932(&table)).unwrap();
        let legacy = scan_path(root.path(), ScanOptions::default()).unwrap();
        assert_eq!(
            rule_positions(&legacy.findings),
            rule_positions(&utf8.findings)
        );

        // Allowlisting the reported value silences it.
        let hash = legacy
            .findings
            .iter()
            .find(|f| f.rule_id == "secret.database_url")
            .and_then(|f| f.value_hash.clone())
            .unwrap();
        fs::write(
            root.path().join("shk.toml"),
            format!("[[allowlist]]\nrule_id = \"secret.database_url\"\nvalue_hash = \"{hash}\"\nreason = \"test\"\n"),
        )
        .unwrap();
        let opts = ScanOptions {
            policy_root: Some(root.path().to_path_buf()),
            ..ScanOptions::default()
        };
        let res = scan_path(&root.path().join("a.csv"), opts).unwrap();
        assert!(
            !has_rule(&res.findings, "secret.database_url"),
            "{:?}",
            res.findings
        );
    }

    #[test]
    fn wrong_cp932_guess_keeps_the_matches_of_the_old_reading() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("shk.toml"),
            "[rules]\ninternal_terms = true\n\n[[custom_rules]]\nid = \"internal.project\"\npattern = \"Projet Nébuleuse\"\nseverity = \"high\"\nmessage = \"Project\"\n\n[[custom_rules]]\nid = \"internal.employee\"\npattern = \"EMP-[0-9]{6}\"\nseverity = \"high\"\nmessage = \"Employee\"\n",
        )
        .unwrap();
        let opts = || ScanOptions {
            policy_root: Some(root.path().to_path_buf()),
            ..ScanOptions::default()
        };
        // UTF-8 with one Latin-1 byte, and GBK (`电` ends in a lead byte).
        let mut french = "nom,note\nProjet Nébuleuse,ok\n".as_bytes().to_vec();
        french.extend_from_slice(b"temp,20\xb0\n");
        let chinese = b"\xb5\xe7EMP-123456\n".to_vec();
        for (bytes, rule) in [(french, "internal.project"), (chinese, "internal.employee")] {
            fs::write(root.path().join("a.csv"), bytes).unwrap();
            let res = scan_path(&root.path().join("a.csv"), opts()).unwrap();
            assert!(has_rule(&res.findings, "scan.decoded_legacy_encoding"));
            assert!(has_rule(&res.findings, rule), "{:?}", res.findings);
        }
    }

    #[test]
    fn wrong_cp932_guess_keeps_allowlisted_values_silent() {
        // not real personal data: synthetic detector fixture values only
        let email = |name: &str| format!("{name}@{}", "example.com");
        let root = tempfile::tempdir().unwrap();
        let hash = suppression::compute_value_hmac("pii.email", &email("user"));
        fs::write(
            root.path().join("shk.toml"),
            format!("[[allowlist]]\nrule_id = \"pii.email\"\nvalue_hash = \"{hash}\"\nreason = \"test\"\n"),
        )
        .unwrap();
        // GBK `电`: its second byte is a CP932 lead byte and takes the next letter.
        let row = |name: &str| [b"\xb5\xe7", email(name).as_bytes(), b",1\n"].concat();
        let scan = |bytes: &[u8], sensitive_check| {
            fs::write(root.path().join("a.csv"), bytes).unwrap();
            let opts = ScanOptions {
                policy_root: Some(root.path().to_path_buf()),
                sensitive_check,
                ..ScanOptions::default()
            };
            let res = scan_path(&root.path().join("a.csv"), opts).unwrap();
            assert!(has_rule(&res.findings, "scan.decoded_legacy_encoding"));
            let lines: Vec<usize> = res
                .findings
                .iter()
                .filter(|f| f.rule_id == "pii.email")
                .map(|f| f.line)
                .collect();
            (lines, res.suppressed)
        };

        assert_eq!(scan(&row("user"), false), (vec![], 1));
        // Allowlists do not count here.
        assert_eq!(scan(&row("user"), true).0, [1]);
        // Another value behind the same character, and one that equals the
        // silenced rest (`ser@…`) but stands on its own, are still reported.
        let mut bytes = row("user");
        bytes.extend_from_slice(&row("other"));
        bytes.extend_from_slice(format!("x,{}\n", email("ser")).as_bytes());
        assert_eq!(scan(&bytes, false).0, [2, 3]);
    }

    #[test]
    fn damaged_utf8_table_keeps_its_japanese_findings() {
        let root = tempfile::tempdir().unwrap();
        let mut bytes = synthetic_japanese_table().into_bytes();
        bytes.extend_from_slice(b"caf\xb0\n");
        fs::write(root.path().join("a.csv"), bytes).unwrap();
        let res = scan_path(root.path(), ScanOptions::default()).unwrap();
        assert!(
            has_rule(&res.findings, "pii.ja.address"),
            "{:?}",
            res.findings
        );
        assert!(has_rule(&res.findings, "scan.non_utf8_lossy"));
    }

    #[test]
    fn half_a_character_does_not_hide_a_cp932_table() {
        // The note is cut in the middle of `考`, as in fixed-width exports.
        let mut bytes = b"\x94\xf5\x8d,x\r\n".to_vec();
        bytes.extend_from_slice(&cp932(&synthetic_japanese_table()));
        // A stray byte still does not hide a key.
        bytes.extend_from_slice(b"k,\x81");
        bytes.extend_from_slice(synthetic_openai_key().as_bytes());
        bytes.extend_from_slice(b",x\r\n");
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.csv"), &bytes).unwrap();
        let res = scan_path(root.path(), ScanOptions::default()).unwrap();
        let positions = rule_positions(&res.findings);
        for expected in [
            ("pii.ja.address", 3, 4),
            ("pii.email", 3, 20),
            ("secret.openai_api_key", 4, 4),
        ] {
            assert!(positions.contains(&expected), "{positions:?}");
        }
        // Both the guess and the loss are reported.
        assert!(has_rule(&res.findings, "scan.decoded_legacy_encoding"));
        assert!(has_rule(&res.findings, "scan.non_utf8_lossy"));

        // `--table` classifies the columns.
        let opts = ScanOptions {
            table: Some(TableOptions::default()),
            ..ScanOptions::default()
        };
        let mut bytes = cp932(&synthetic_japanese_table());
        bytes.extend_from_slice(b"\x94\xf5\x8d,x,y\r\n");
        fs::write(root.path().join("a.csv"), &bytes).unwrap();
        let tables = scan_path(root.path(), opts).unwrap().tables.unwrap();
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].not_classified, None);
    }

    #[test]
    fn cp932_is_decoded_in_git_scans() {
        let root = tempfile::tempdir().unwrap();
        git_ok(root.path(), &["init", "-q"]);
        fs::write(
            root.path().join("a.csv"),
            cp932(&synthetic_japanese_table()),
        )
        .unwrap();
        git_ok(root.path(), &["add", "a.csv"]);

        let staged = scan_staged(root.path(), ScanOptions::default()).unwrap();
        assert!(has_rule(&staged.findings, "pii.ja.address"));
        assert!(has_rule(&staged.findings, "scan.decoded_legacy_encoding"));

        git_ok(root.path(), &["commit", "-q", "-m", "table"]);
        let history = scan_git_history(root.path(), ScanOptions::default()).unwrap();
        assert!(has_rule(&history.findings, "pii.ja.address"));
        let note = history
            .findings
            .iter()
            .find(|f| f.rule_id == "scan.decoded_legacy_encoding")
            .unwrap();
        assert!(note.file.ends_with(":a.csv"), "{}", note.file);
    }

    #[test]
    fn cp932_is_not_guessed_for_other_input() {
        let root = tempfile::tempdir().unwrap();
        let bytes = cp932(&synthetic_japanese_table());
        fs::write(root.path().join("a.txt"), &bytes).unwrap();
        // Cut inside a character: not valid CP932 either.
        fs::write(root.path().join("cut.csv"), b"a,\x8e").unwrap();
        // Looks binary, and only read because of `include_binary`.
        let mut binary = bytes;
        binary.push(0);
        fs::write(root.path().join("nul.csv"), &binary).unwrap();

        let opts = ScanOptions {
            include_binary: true,
            ..ScanOptions::default()
        };
        let res = scan_path(root.path(), opts).unwrap();
        assert!(!has_rule(&res.findings, "scan.decoded_legacy_encoding"));
        let mut lossy: Vec<&str> = res
            .findings
            .iter()
            .filter(|f| f.rule_id == "scan.non_utf8_lossy")
            .map(|f| f.file.as_str())
            .collect();
        lossy.sort_unstable();
        assert_eq!(lossy, ["a.txt", "cut.csv", "nul.csv"]);
    }

    #[test]
    fn scan_reports_non_utf8_text_as_lossy() {
        let root = tempfile::tempdir().unwrap();
        // Shift-JIS encoded 「秘密」 — invalid UTF-8 but no NUL bytes.
        fs::write(root.path().join("sjis.txt"), [0x94, 0xe9, 0x96, 0xa7, 0x0a]).unwrap();

        let res = scan_path(root.path(), ScanOptions::default()).unwrap();

        assert!(
            res.findings
                .iter()
                .any(|f| f.rule_id == "scan.non_utf8_lossy"),
            "{:?}",
            res.findings
        );
    }

    // not real credential: synthetic detector fixture value only
    fn synthetic_openai_key() -> String {
        format!("sk-proj-{}", "abcdefghijklmnopqrstuvwxyz0123456789")
    }

    fn git_ok(dir: &Path, args: &[&str]) {
        let email = format!("user.email=shk@{}", "example.invalid");
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=shk test", "-c", &email])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn git_history_scans_blob_shared_by_excluded_and_included_paths() {
        let repo = tempfile::tempdir().unwrap();
        git_ok(repo.path(), &["init", "-q"]);
        fs::write(
            repo.path().join("shk.toml"),
            "[scan]\nexclude = [\"excluded/**\"]\n",
        )
        .unwrap();
        // `excluded/` sorts first, so it is the path Git reports first.
        for sub in ["excluded", "src"] {
            fs::create_dir_all(repo.path().join(sub)).unwrap();
            fs::write(
                repo.path().join(sub).join("same.txt"),
                format!("{}\n", synthetic_openai_key()),
            )
            .unwrap();
        }
        git_ok(repo.path(), &["add", "-A"]);
        git_ok(repo.path(), &["commit", "-q", "-m", "dupes"]);

        let res = scan_git_history(repo.path(), ScanOptions::default()).unwrap();
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule_id == "secret.openai_api_key" && f.file.ends_with(":src/same.txt")),
            "{:?}",
            res.findings
        );
        assert!(
            !res.scanned_paths.iter().any(|p| p.contains("excluded/")),
            "{:?}",
            res.scanned_paths
        );

        let preview = preview_git_history(repo.path(), ScanOptions::default()).unwrap();
        // shk.toml and the shared blob: two unique blobs, both scannable.
        assert_eq!(preview.unique_blobs, 2);
        assert_eq!(preview.policy_filtered_blobs, 2);
    }

    #[test]
    fn document_extraction_failure_falls_back_to_text_scan() {
        let root = tempfile::tempdir().unwrap();
        let names = ["notes.pdf", "notes.docx", "notes.xlsx", "notes.pptx"];
        for (idx, name) in names.iter().enumerate() {
            // Distinct values so per-file results do not depend on each other.
            fs::write(
                root.path().join(name),
                format!("not a real document\n{}{idx}\n", synthetic_openai_key()),
            )
            .unwrap();
        }

        let res = scan_path(root.path(), ScanOptions::default()).unwrap();
        for name in names {
            assert!(
                res.findings
                    .iter()
                    .any(|f| f.rule_id == "secret.openai_api_key" && f.file == name && f.line == 2),
                "{name}: {:?}",
                res.findings
            );
            assert!(
                res.findings
                    .iter()
                    .any(|f| f.rule_id == "scan.file_read_error" && f.file == name),
                "{name}: {:?}",
                res.findings
            );
        }
    }

    #[test]
    fn document_extraction_failure_on_binary_keeps_both_info_findings() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("broken.docx"), b"PK\x03\x04\x00\x00junk").unwrap();

        let res = scan_path(root.path(), ScanOptions::default()).unwrap();
        for rule in ["scan.file_read_error", "scan.binary_skipped"] {
            assert!(
                res.findings.iter().any(|f| f.rule_id == rule),
                "{rule}: {:?}",
                res.findings
            );
        }
    }

    fn utf16_bytes(text: &str, big_endian: bool) -> Vec<u8> {
        let mut out = if big_endian {
            vec![0xfe, 0xff]
        } else {
            vec![0xff, 0xfe]
        };
        for unit in text.encode_utf16() {
            out.extend(if big_endian {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            });
        }
        out
    }

    #[test]
    fn utf16_text_with_bom_is_decoded_and_scanned() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("le.txt"),
            utf16_bytes(
                &format!("clean line\nkey {}L\n", synthetic_openai_key()),
                false,
            ),
        )
        .unwrap();
        fs::write(
            root.path().join("be.txt"),
            utf16_bytes(
                &format!("clean line\nkey {}B\n", synthetic_openai_key()),
                true,
            ),
        )
        .unwrap();

        let res = scan_path(root.path(), ScanOptions::default()).unwrap();
        for name in ["le.txt", "be.txt"] {
            let hit = res
                .findings
                .iter()
                .find(|f| f.rule_id == "secret.openai_api_key" && f.file == name)
                .unwrap_or_else(|| panic!("{name}: {:?}", res.findings));
            assert_eq!((hit.line, hit.column), (2, 5), "{name}");
        }
        assert!(
            !res.findings
                .iter()
                .any(|f| f.rule_id == "scan.binary_skipped" || f.rule_id == "scan.non_utf8_lossy"),
            "{:?}",
            res.findings
        );
    }

    #[test]
    fn utf8_bom_does_not_hide_first_line_from_anchored_rules() {
        let root = tempfile::tempdir().unwrap();
        let name = ["API", "TOKEN"].join("_");
        fs::write(
            root.path().join(".env"),
            format!("\u{feff}{name}=abcdefghijklmnop1234\n"),
        )
        .unwrap();
        fs::write(
            root.path().join("key.txt"),
            format!("\u{feff}{}\n", synthetic_openai_key()),
        )
        .unwrap();

        let res = scan_path(root.path(), ScanOptions::default()).unwrap();
        let env_hit = res
            .findings
            .iter()
            .find(|f| f.rule_id == "env.sensitive_assignment")
            .unwrap_or_else(|| panic!("{:?}", res.findings));
        assert_eq!((env_hit.line, env_hit.column), (1, 1));
        let key_hit = res
            .findings
            .iter()
            .find(|f| f.rule_id == "secret.openai_api_key")
            .unwrap_or_else(|| panic!("{:?}", res.findings));
        assert_eq!((key_hit.line, key_hit.column), (1, 1));
    }

    #[test]
    fn context_lines_inside_a_multi_line_match_are_redacted() {
        let mut policy = Policy::default();
        policy.custom_rules.push(CustomRule {
            id: "custom.block".into(),
            pattern: "(?s)START.*?STOP".into(),
            severity: "high".into(),
            kind: "secret".into(),
            message: None,
            confidence: None,
            case_insensitive: false,
            enabled: true,
        });
        // not real personal data: synthetic detector fixture value only
        let content = format!(
            "START alpha\nbravo user@{} charlie\ndelta STOP tail\n",
            "example.com"
        );
        let chunk = scan_text_content("notes.txt", &content, &policy, true).unwrap();
        let email = chunk
            .findings
            .iter()
            .find(|f| f.rule_id == "pii.email")
            .unwrap_or_else(|| panic!("{:?}", chunk.findings));
        assert_eq!(email.context_before, vec!["[REDACTED]".to_string()]);
        assert_eq!(email.context_after, vec!["[REDACTED] tail".to_string()]);
    }

    // not real personal data: synthetic detector fixture values only
    fn synthetic_table() -> String {
        format!(
            "name,contact,note\nNEIGHBOR-A,none,on leave\nrow,user@{},x\nNEIGHBOR-B,none,on leave\n",
            "example.com"
        )
    }

    fn email_finding(findings: &[Finding]) -> &Finding {
        findings
            .iter()
            .find(|f| f.rule_id == "pii.email")
            .unwrap_or_else(|| panic!("{findings:?}"))
    }

    fn json_options() -> ScanOptions {
        ScanOptions {
            json: true,
            ..ScanOptions::default()
        }
    }

    fn assert_no_neighbors(findings: &[Finding]) {
        let email = email_finding(findings);
        assert!(email.context_before.is_empty(), "{email:?}");
        assert!(email.context_after.is_empty(), "{email:?}");
        let json = serde_json::to_string(findings).unwrap();
        assert!(!json.contains("NEIGHBOR"), "{json}");
    }

    #[test]
    fn context_is_omitted_by_extension() {
        for path in [
            "a.csv",
            "dir.d/A.CSV",
            ".csv",
            "a.tsv",
            "a.tab",
            "a.psv",
            "a.xlsx",
            "a.xlsm",
            "a.xls",
            "2026.01.a.csv",
            "a.csv.bak",
            "a.csv.1",
            "a.csv.20261226.gz",
            "a.csv~",
            "a.csv-old",
            "a.csv (1)",
            "a.docx",
            "a.pptx",
            "a.PDF",
        ] {
            assert!(omits_context(path), "{path}");
        }
        for path in [
            "",
            "csv",
            "a.txt",
            "a.md",
            "a.txt.bak",
            "data.csv/readme",
            "data.csv/a.txt",
            "tab.ts",
            "a.csvx",
            "a-csv.rs",
            "<clipboard>",
        ] {
            assert!(!omits_context(path), "{path}");
        }
    }

    #[test]
    fn tabular_text_reports_no_neighboring_rows() {
        let table = synthetic_table();
        for name in [
            "a.csv",
            "dir/A.CSV",
            "a.tsv",
            "a.csv.bak",
            "renamed.xlsx",
            "renamed.docx",
            "renamed.pdf",
        ] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &table).unwrap();
            let res = scan_path(root.path(), json_options()).unwrap();
            assert_no_neighbors(&res.findings);
            assert_eq!(email_finding(&res.findings).line, 3);

            let res = scan_string(root.path(), name, &table, json_options()).unwrap();
            assert_no_neighbors(&res.findings);
        }
    }

    #[test]
    fn plain_text_still_reports_neighboring_lines() {
        for name in ["a.txt", "a.md", "csv"] {
            let chunk =
                scan_text_content(name, &synthetic_table(), &Policy::default(), true).unwrap();
            let email = email_finding(&chunk.findings);
            assert_eq!(email.context_before, vec!["NEIGHBOR-A,none,on leave"]);
            assert_eq!(email.context_after, vec!["NEIGHBOR-B,none,on leave"]);
        }
    }

    #[test]
    fn workbook_text_reports_no_neighboring_cells() {
        use std::io::Write;
        let shared: String = synthetic_table()
            .lines()
            .map(|line| format!("<si><t>{line}</t></si>"))
            .collect();
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        for (name, body) in [
            ("xl/workbook.xml", "<workbook/>".to_string()),
            ("xl/sharedStrings.xml", format!("<sst>{shared}</sst>")),
        ] {
            zip.start_file(name, options).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        let bytes = zip.finish().unwrap().into_inner();
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("book.xlsx"), bytes).unwrap();

        let res = scan_path(root.path(), json_options()).unwrap();
        assert_no_neighbors(&res.findings);
        assert_eq!(
            email_finding(&res.findings).file,
            "book.xlsx:xl/sharedStrings.xml"
        );
    }

    #[test]
    fn git_scans_report_no_neighboring_rows() {
        let root = tempfile::tempdir().unwrap();
        git_ok(root.path(), &["init", "-q"]);
        git_ok(
            root.path(),
            &["commit", "-q", "--allow-empty", "-m", "base"],
        );
        fs::write(root.path().join("a.csv"), synthetic_table()).unwrap();
        git_ok(root.path(), &["add", "a.csv"]);

        let staged = scan_staged(root.path(), json_options()).unwrap();
        assert_no_neighbors(&staged.findings);

        git_ok(root.path(), &["commit", "-q", "-m", "table"]);
        let changed = scan_changed_since(root.path(), "HEAD~1", json_options()).unwrap();
        assert_no_neighbors(&changed.findings);
        let history = scan_git_history(root.path(), json_options()).unwrap();
        assert_no_neighbors(&history.findings);
    }

    use crate::table::location::Location;

    fn scan_table(name: &str, bytes: &[u8]) -> ScanChunk {
        let policy = Policy::default();
        let prepared = PreparedScan::new(&policy).unwrap();
        scan_bytes(name, bytes.to_vec(), &prepared, false).unwrap()
    }

    fn cells(finding: &Finding) -> Vec<&str> {
        let table = &finding.table;
        table
            .location
            .iter()
            .chain(&table.additional_locations)
            .map(|location| match location {
                Location::Cell(location) => location.cell.as_str(),
                Location::Column { letters, .. } => letters,
            })
            .collect()
    }

    // not real personal data: synthetic detector fixture values only
    const TABLE: &str = "氏名,連絡先,備考\n\n見本,first@example.com,\"改行\nsecond@example.com\"\n見本,FIRST,first@example.com\n";

    #[test]
    fn table_findings_name_every_cell_of_a_value() {
        let (cp932, _, _) = encoding_rs::SHIFT_JIS.encode(TABLE);
        let (mut with_bom, mut utf16) = (b"\xef\xbb\xbf".to_vec(), b"\xff\xfe".to_vec());
        with_bom.extend(TABLE.bytes());
        utf16.extend(TABLE.encode_utf16().flat_map(u16::to_le_bytes));
        let crlf = TABLE.replace('\n', "\r\n");
        for bytes in [TABLE.as_bytes(), &cp932, &with_bom, &utf16, crlf.as_bytes()] {
            let chunk = scan_table("t.csv", bytes);
            let emails: Vec<&Finding> = chunk
                .findings
                .iter()
                .filter(|f| f.rule_id == "pii.email")
                .collect();
            assert_eq!(emails.len(), 2);
            assert_eq!(cells(emails[0]), ["B3", "C4"]);
            assert_eq!(emails[0].table.location_count, Some(2));
            assert_eq!(cells(emails[1]), ["C3"]);
            let Some(Location::Cell(location)) = &emails[1].table.location else {
                panic!("no cell");
            };
            assert_eq!(
                (location.physical_line_start, location.physical_line_end),
                (Some(3), Some(4))
            );
            assert_eq!(emails[1].line, 4);
            assert_eq!(chunk.deduplicated, 1);
            assert!(chunk.table_diagnostics.is_empty());
        }
        let tsv = TABLE.replace(',', "\t");
        assert_eq!(
            cells(&scan_table("t.tsv", tsv.as_bytes()).findings[0]),
            ["B3", "C4"]
        );
        let text = scan_table("t.txt", TABLE.as_bytes());
        assert_eq!(text.findings[0].table, Default::default());
    }

    #[test]
    fn uncertain_cells_are_counted_but_not_named() {
        let text = "a,b\nx,first@example.com\ny,\"first@example.com\n";
        let chunk = scan_table("t.csv", text.as_bytes());
        assert_eq!(chunk.findings.len(), 1);
        assert_eq!(cells(&chunk.findings[0]), ["B2"]);
        assert_eq!(chunk.findings[0].table.location_count, Some(2));
        assert_eq!(chunk.table_diagnostics.len(), 1);
        assert_eq!(
            chunk.table_diagnostics[0].rule_id,
            "table.ambiguous_structure"
        );
        // Undecodable tables are scanned without cells.
        let chunk = scan_table("t.csv", b"a,b\nx,first@example.com\n\xff\xff,\n");
        let email = chunk.findings.iter().find(|f| f.rule_id == "pii.email");
        assert_eq!(email.unwrap().table, Default::default());
        assert!(chunk.table_diagnostics.is_empty());
    }

    #[test]
    fn suppressed_occurrences_are_not_located() {
        let text = "a,b\nx,first@example.com # shk-ignore\ny,first@example.com\n";
        let policy = Policy::default();
        let prepared = PreparedScan::new(&policy).unwrap();
        let index = TableIndex::build(text, b',');
        let chunk = scan_text_with_inline(
            "t.yaml",
            text,
            &prepared,
            false,
            InlineIgnores::Honored,
            &MatchPlaces::new(),
            Some(TableText::Delimited(&index)),
        )
        .unwrap();
        assert_eq!(chunk.suppressed, 1);
        assert_eq!(cells(&chunk.findings[0]), ["B3"]);
        assert_eq!(chunk.findings[0].table.location_count, Some(1));
    }

    #[test]
    fn json_report_carries_cells_and_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.csv");
        fs::write(&path, format!("{TABLE}short\n")).unwrap();
        let result = scan_path(&path, ScanOptions::default()).unwrap();
        let json = serde_json::to_value(result.to_json_report(ColorMode::Never)).unwrap();
        let finding = &json["findings"][0];
        assert_eq!(finding["location"]["type"], "cell");
        assert_eq!(finding["location"]["cell"], "B3");
        assert_eq!(finding["location_count"], 2);
        assert_eq!(finding["additional_locations"][0]["row"], 4);
        assert!(finding.get("locations_truncated").is_none());
        assert_eq!(
            json["table_diagnostics"][0]["rule_id"],
            "table.irregular_row"
        );
        assert_eq!(json["table_diagnostics"][0]["file"], "t.csv");
        assert_eq!(json["summary"]["total"], result.findings.len());
        let back: ScanJsonReport = serde_json::from_value(json).unwrap();
        assert_eq!(back.findings[0].table, result.findings[0].table);
    }

    fn table_opts() -> ScanOptions {
        ScanOptions {
            table: Some(TableOptions::default()),
            ..ScanOptions::default()
        }
    }

    #[test]
    fn table_scan_raises_the_size_limit_of_tables_only() {
        let dir = tempfile::tempdir().unwrap();
        let row = "見本,first@example.com\n";
        let large = format!("氏名,x\n{}", row.repeat(1_100_000 / row.len()));
        assert!(large.len() > 1024 * 1024);
        for name in ["t.csv", "t.txt"] {
            fs::write(dir.path().join(name), &large).unwrap();
        }
        let too_large = |result: &ScanResult| -> Vec<String> {
            let mut files: Vec<String> = result
                .findings
                .iter()
                .filter(|f| f.rule_id == "scan.file_too_large")
                .map(|f| f.file.clone())
                .collect();
            files.sort();
            files
        };
        let plain = scan_path(dir.path(), ScanOptions::default()).unwrap();
        assert_eq!(too_large(&plain), ["t.csv", "t.txt"]);
        assert!(plain.tables.is_none());

        let result = scan_path(dir.path(), table_opts()).unwrap();
        assert_eq!(too_large(&result), ["t.txt"]);
        let email = result.findings.iter().find(|f| f.rule_id == "pii.email");
        assert_eq!(email.unwrap().table.engine, Some(Engine::Static));

        // A smaller `[table]` value never lowers the regular limit.
        fs::write(
            dir.path().join("shk.toml"),
            "[table]\nmax_file_size_bytes = 1048577\nfuture = 1\n",
        )
        .unwrap();
        let result = scan_path(dir.path(), table_opts()).unwrap();
        assert_eq!(too_large(&result), ["t.csv", "t.txt"]);
        let tables = result.tables.as_ref().unwrap();
        assert_eq!(tables.len(), 1);
        assert_eq!(
            tables[0].not_classified.as_deref(),
            Some("scan.file_too_large")
        );
        let messages: String = result.findings.iter().map(|f| f.message.as_str()).collect();
        assert!(messages.contains("[table] max_file_size_bytes (1048577)"));
        assert!(messages.contains("Unknown key `future` in [table]"));
        fs::write(
            dir.path().join("shk.toml"),
            "[table]\nmax_file_size_bytes = 1\n",
        )
        .unwrap();
        fs::write(dir.path().join("t.csv"), "氏名\n見本\n").unwrap();
        let result = scan_path(dir.path(), table_opts()).unwrap();
        assert_eq!(too_large(&result), ["t.txt"]);
    }

    #[test]
    fn table_findings_follow_path_and_rule_allowlist_entries() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("t.csv"), "氏名,住所\n\"見\"本,x\ny,z,1\n").unwrap();
        let ids = |policy: &str| {
            fs::write(dir.path().join("shk.toml"), policy).unwrap();
            let result = scan_path(&dir.path().join("t.csv"), table_opts()).unwrap();
            assert!(result.table_diagnostics.is_empty());
            let ids: Vec<String> = result.findings.iter().map(|f| f.rule_id.clone()).collect();
            (ids, result.suppressed)
        };
        let all = [
            "pii.person_name",
            "pii.address",
            "table.ambiguous_structure",
            "table.irregular_row",
        ];
        let (found, suppressed) = ids("");
        assert_eq!(
            (found.as_slice(), suppressed),
            (&all.map(String::from)[..], 0)
        );
        let entry =
            "[[allowlist]]\nrule_id = \"pii.person_name\"\npath = \"*.csv\"\nreason = \"r\"\n";
        let (found, suppressed) = ids(entry);
        assert_eq!(
            (found.as_slice(), suppressed),
            (&all.map(String::from)[1..], 1)
        );
        // A hash names a value, and a column has none.
        let hash = suppression::compute_value_hmac("pii.person_name", "見本");
        let (found, _) = ids(&format!("{entry}value_hash = \"{hash}\"\n"));
        assert_eq!(found.len(), 4);
    }

    #[test]
    fn table_scan_says_which_tables_it_could_not_read() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("broken.csv"), b"a,b\n\xff\xff,\n").unwrap();
        fs::write(dir.path().join("binary.tsv"), b"a\0b").unwrap();
        fs::write(dir.path().join("notes.txt"), "a,b").unwrap();
        let mut tables = scan_path(dir.path(), table_opts()).unwrap().tables.unwrap();
        tables.sort_by(|a, b| a.file.cmp(&b.file));
        let reasons: Vec<_> = tables
            .iter()
            .map(|t| (t.file.as_str(), t.not_classified.as_deref()))
            .collect();
        assert_eq!(
            reasons,
            [
                ("binary.tsv", Some("scan.binary_skipped")),
                ("broken.csv", Some("scan.non_utf8_lossy"))
            ]
        );
    }

    #[test]
    fn table_scan_covers_staged_content() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        git_ok(root, &["init"]);
        fs::write(root.join("t.csv"), "氏名\n見本\n").unwrap();
        git_ok(root, &["add", "t.csv"]);
        fs::write(root.join("t.csv"), "x\n1\n").unwrap();
        let staged = ScanOptions {
            staged: true,
            ..table_opts()
        };
        let result = scan_path(root, staged).unwrap();
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "pii.person_name")
        );
        assert_eq!(result.tables.unwrap()[0].file, "t.csv");
    }
}
