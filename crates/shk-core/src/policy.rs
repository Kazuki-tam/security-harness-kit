use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const VALID_VALUES: &'static str = "info, low, medium, high, critical";

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn meets_threshold(&self, fail_on: Severity) -> bool {
        *self >= fail_on
    }
}

impl From<shk_rules::Severity> for Severity {
    fn from(s: shk_rules::Severity) -> Self {
        match s {
            shk_rules::Severity::Info => Self::Info,
            shk_rules::Severity::Low => Self::Low,
            shk_rules::Severity::Medium => Self::Medium,
            shk_rules::Severity::High => Self::High,
            shk_rules::Severity::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ColorMode {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ScanSection {
    /// `None` = absent from shk.toml → `effective_include()` returns `["**/*"]`.
    /// `Some([])` = explicit empty in shk.toml → scan no files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<Vec<String>>,
    /// `None` = absent from shk.toml → `effective_exclude()` returns built-in defaults.
    /// `Some([])` = explicit empty in shk.toml → no exclude patterns (scan everything).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<Vec<String>>,
    #[serde(default = "default_max_file")]
    pub max_file_size_bytes: u64,
    #[serde(default = "default_binary_detection")]
    pub binary_detection_bytes: usize,
    #[serde(default)]
    pub follow_symlinks: bool,
    #[serde(default)]
    pub include_binary: bool,
    /// Exclude patterns for `shk scan --artifacts`, matched against paths
    /// relative to the scanned build-output directory. `None` = absent from
    /// shk.toml → `effective_artifact_exclude()` returns built-in defaults
    /// (dependencies, `.git`, media, fonts). `include` / `exclude` do not
    /// apply in artifacts mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_exclude: Option<Vec<String>>,
    /// Per-file size limit consulted by `shk scan --artifacts`. Bundles and
    /// source maps often exceed `max_file_size_bytes`, so an artifacts scan
    /// uses the larger of this value and `max_file_size_bytes`, capped at
    /// [`ARTIFACT_MAX_FILE_SIZE_CAP_BYTES`] (128 MiB). `0` uses the 32 MiB
    /// default; a value above the cap is clamped to it. Either case emits a
    /// low `policy.artifact_max_file_size_bytes` finding and does not fail
    /// policy load.
    #[serde(default = "default_artifact_max_file")]
    pub artifact_max_file_size_bytes: u64,
}

impl ScanSection {
    pub fn effective_include(&self) -> &[String] {
        match &self.include {
            Some(v) => v,
            None => static_default_include(),
        }
    }

    pub fn effective_exclude(&self) -> &[String] {
        match &self.exclude {
            Some(v) => v,
            None => static_default_excludes(),
        }
    }

    pub fn effective_artifact_exclude(&self) -> &[String] {
        match &self.artifact_exclude {
            Some(v) => v,
            None => static_default_artifact_excludes(),
        }
    }
}

fn static_default_include() -> &'static [String] {
    use std::sync::OnceLock;
    static CELL: OnceLock<Vec<String>> = OnceLock::new();
    CELL.get_or_init(default_include)
}

fn static_default_excludes() -> &'static [String] {
    use std::sync::OnceLock;
    static CELL: OnceLock<Vec<String>> = OnceLock::new();
    CELL.get_or_init(default_excludes)
}

fn static_default_artifact_excludes() -> &'static [String] {
    use std::sync::OnceLock;
    static CELL: OnceLock<Vec<String>> = OnceLock::new();
    CELL.get_or_init(default_artifact_excludes)
}

/// Build output is exactly what the regular defaults leave out (`dist/`,
/// `build/`), so artifacts mode keeps only the patterns for content that is
/// never a bundle: Git metadata, installed dependencies, media and fonts.
fn default_artifact_excludes() -> Vec<String> {
    let mut patterns = vec!["**/.git/**".to_string(), "**/node_modules/**".to_string()];
    patterns.extend(
        default_excludes()
            .into_iter()
            .filter(|p| p.starts_with("**/*.")),
    );
    patterns
}

fn default_include() -> Vec<String> {
    vec!["**/*".into()]
}

fn default_excludes() -> Vec<String> {
    vec![
        ".git/**".into(),
        "node_modules/**".into(),
        "dist/**".into(),
        "build/**".into(),
        "coverage/**".into(),
        "**/*.svg".into(),
        "**/*.png".into(),
        "**/*.jpg".into(),
        "**/*.jpeg".into(),
        "**/*.gif".into(),
        "**/*.webp".into(),
        "**/*.ico".into(),
        "**/*.icns".into(),
        "**/*.avif".into(),
        "**/*.bmp".into(),
        "**/*.tif".into(),
        "**/*.tiff".into(),
        "**/*.mp4".into(),
        "**/*.m4v".into(),
        "**/*.mov".into(),
        "**/*.webm".into(),
        "**/*.mkv".into(),
        "**/*.avi".into(),
        "**/*.ogv".into(),
        "**/*.mp3".into(),
        "**/*.m4a".into(),
        "**/*.wav".into(),
        "**/*.flac".into(),
        "**/*.aac".into(),
        "**/*.ogg".into(),
        "**/*.opus".into(),
        "**/*.woff".into(),
        "**/*.woff2".into(),
        "**/*.ttf".into(),
        "**/*.otf".into(),
        "**/*.eot".into(),
    ]
}

fn default_max_file() -> u64 {
    1_048_576
}

fn default_artifact_max_file() -> u64 {
    33_554_432
}

/// Largest `[scan].artifact_max_file_size_bytes` `shk scan --artifacts` will
/// honor. A larger value is clamped so a typo cannot make the scan read an
/// unbounded file into memory. `0` would skip every file and falls back to
/// the default. Policy load still succeeds: a `shk.toml` that fails to load
/// makes blocking AI hooks deny every call.
pub const ARTIFACT_MAX_FILE_SIZE_CAP_BYTES: u64 = 128 * 1024 * 1024;

/// `(limit, warning)`. `warning` is `None` when `value` is already usable.
pub fn normalize_artifact_max_file_size(value: u64) -> (u64, Option<String>) {
    if value == 0 {
        (
            default_artifact_max_file(),
            Some(
                "[scan] artifact_max_file_size_bytes is 0, which would skip every file; using the default 33554432"
                    .into(),
            ),
        )
    } else if value > ARTIFACT_MAX_FILE_SIZE_CAP_BYTES {
        (
            ARTIFACT_MAX_FILE_SIZE_CAP_BYTES,
            Some(format!(
                "[scan] artifact_max_file_size_bytes ({value}) exceeds the {} byte cap; using {}",
                ARTIFACT_MAX_FILE_SIZE_CAP_BYTES, ARTIFACT_MAX_FILE_SIZE_CAP_BYTES
            )),
        )
    } else {
        (value, None)
    }
}

fn default_binary_detection() -> usize {
    8192
}

impl Default for ScanSection {
    fn default() -> Self {
        Self {
            include: None,
            exclude: None,
            max_file_size_bytes: default_max_file(),
            binary_detection_bytes: default_binary_detection(),
            follow_symlinks: false,
            include_binary: false,
            artifact_exclude: None,
            artifact_max_file_size_bytes: default_artifact_max_file(),
        }
    }
}

/// Rule switches. Unknown keys are ignored, as they are under `[scan]`,
/// `[thresholds]`, `[mask]`, and `[action_guard]`. A typo must not fail
/// policy load: a policy that does not load makes every blocking hook deny.
/// The misspelled key does nothing, so `trusted_resolver` (singular) leaves
/// `trusted_resolvers` empty and resolver calls stay findings. `[env]`,
/// `[pseudonymize]`, and `[[secrets.profiles]]` reject unknown keys instead,
/// because those commands can fail on their own without taking the hooks down.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RulesSection {
    #[serde(default = "default_true")]
    pub secrets: bool,
    #[serde(default = "default_true")]
    pub pii: bool,
    #[serde(default = "default_pii_langs")]
    pub pii_languages: Vec<String>,
    #[serde(default = "default_true")]
    pub env: bool,
    #[serde(default)]
    pub internal_terms: bool,
    #[serde(default = "default_true")]
    pub ai_context: bool,
    /// Resolver names in `.env.schema` whose arguments name an entry rather
    /// than hold the value (`awsSecret`, `pass`, `exec`). Empty trusts none.
    /// Names are case-sensitive. See [`normalize_trusted_resolvers`].
    #[serde(default)]
    pub trusted_resolvers: Vec<String>,
}

impl Default for RulesSection {
    fn default() -> Self {
        Self {
            secrets: true,
            pii: true,
            pii_languages: default_pii_langs(),
            env: true,
            internal_terms: false,
            ai_context: true,
            trusted_resolvers: Vec::new(),
        }
    }
}

/// One `[rules] trusted_resolvers` list after empty, invalid, reserved and
/// repeated names have been dropped. `warnings` are the reasons, one per
/// dropped entry, safe to show: they name the entry, never a secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedTrustedResolvers {
    pub names: Vec<String>,
    pub warnings: Vec<String>,
}

/// Trim and keep resolver names the schema scanner can match. An empty
/// string, a name that is not an identifier, a built-in call that already
/// follows reference rules, and a repeated name are dropped. Surrounding
/// whitespace is removed; case is kept (`pass` and `Pass` are different).
pub fn normalize_trusted_resolvers(entries: &[String]) -> NormalizedTrustedResolvers {
    let mut names = Vec::new();
    let mut warnings = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let number = idx + 1;
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            warnings.push(format!(
                "[rules] trusted_resolvers entry {number} is empty and is ignored"
            ));
            continue;
        }
        if !shk_rules::is_trusted_resolver_name(trimmed) {
            warnings.push(format!(
                "[rules] trusted_resolvers entry {number} (`{}`) is not a resolver name and is ignored — use an ASCII letter or `_`, then letters, digits or `_`, at most {} characters, with the exact case of the call",
                display_resolver_entry(trimmed),
                shk_rules::TRUSTED_RESOLVER_NAME_MAX_CHARS,
            ));
            continue;
        }
        if shk_rules::trusted_resolver_name_is_builtin_reference(trimmed) {
            warnings.push(format!(
                "[rules] trusted_resolvers entry {number} (`{trimmed}`) is ignored — `{trimmed}` already follows reference rules, and listing it would hide a literal argument"
            ));
            continue;
        }
        if names.iter().any(|name| name == trimmed) {
            warnings.push(format!(
                "[rules] trusted_resolvers entry {number} (`{trimmed}`) repeats an earlier name and is ignored"
            ));
            continue;
        }
        names.push(trimmed.to_string());
    }
    NormalizedTrustedResolvers { names, warnings }
}

/// A config entry shown inside a warning. Long values are cut, and
/// characters that would break the message are replaced.
fn display_resolver_entry(entry: &str) -> String {
    let mut shown: String = entry
        .chars()
        .take(shk_rules::TRUSTED_RESOLVER_NAME_MAX_CHARS)
        .map(|ch| match ch {
            '`' | '\n' | '\r' | '\t' => ' ',
            _ => ch,
        })
        .collect();
    if entry.chars().count() > shk_rules::TRUSTED_RESOLVER_NAME_MAX_CHARS {
        shown.push('…');
    }
    shown
}

fn default_true() -> bool {
    true
}

fn default_pii_langs() -> Vec<String> {
    vec!["en".into(), "ja".into()]
}

fn default_custom_kind() -> String {
    "internal".into()
}

fn default_custom_severity() -> String {
    "medium".into()
}

fn default_custom_confidence() -> Option<f32> {
    Some(1.0)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CustomRule {
    pub id: String,
    pub pattern: String,
    #[serde(default = "default_custom_severity")]
    pub severity: String,
    #[serde(default = "default_custom_kind")]
    pub kind: String,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default = "default_custom_confidence")]
    pub confidence: Option<f32>,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn allowlist_all_paths() -> String {
    "**/*".into()
}

/// One `[[allowlist]]` table.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AllowlistEntry {
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default = "allowlist_all_paths")]
    pub path: String,
    #[serde(default)]
    pub value_hash: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
    /// Keys the entry has that `shk` does not know (`owner`, `ticket`, or a
    /// misspelled selector such as `rule` for `rule_id`). They are ignored
    /// and do not fail the load — existing policies with annotation keys must
    /// keep loading, or blocking hooks would deny everything — but each one
    /// is reported as a `policy.allowlist_unknown_key` warning finding, and
    /// an entry whose selectors are all misspelled is still rejected.
    #[serde(flatten)]
    pub unknown: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ThresholdsSection {
    #[serde(default = "default_fail_high")]
    pub default_fail_on: String,
    #[serde(default = "default_fail_high")]
    pub scan_fail_on: String,
    #[serde(default = "default_fail_high")]
    pub pre_commit_fail_on: String,
    /// Threshold for `shk deps audit` (experimental). Kept untyped on purpose:
    /// a typed field would make a mistake such as `deps_fail_on = 5` fail the
    /// whole policy load, and a policy that does not load makes every AI hook
    /// deny. Only the `deps` commands interpret and validate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deps_fail_on: Option<toml::Value>,
}

fn default_fail_high() -> String {
    "high".into()
}

impl Default for ThresholdsSection {
    fn default() -> Self {
        Self {
            default_fail_on: default_fail_high(),
            scan_fail_on: default_fail_high(),
            pre_commit_fail_on: default_fail_high(),
            deps_fail_on: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MaskSection {
    #[serde(default = "default_mask_mode")]
    pub mode: String,
    #[serde(default = "default_mask_min_severity")]
    pub min_severity: String,
    #[serde(default = "default_redaction")]
    pub redaction: String,
    #[serde(default = "default_preserve")]
    pub preserve_prefix: usize,
    #[serde(default = "default_preserve")]
    pub preserve_suffix: usize,
}

fn default_mask_mode() -> String {
    "strict".into()
}

fn default_mask_min_severity() -> String {
    "medium".into()
}

fn default_redaction() -> String {
    "match".into()
}

fn default_preserve() -> usize {
    4
}

impl Default for MaskSection {
    fn default() -> Self {
        Self {
            mode: default_mask_mode(),
            min_severity: default_mask_min_severity(),
            redaction: default_redaction(),
            preserve_prefix: default_preserve(),
            preserve_suffix: default_preserve(),
        }
    }
}

/// `[hooks]`: behaviour of the AI tool hooks that is not a threshold.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct HooksSection {
    /// Post-tool hooks replace values at or above `[mask] min_severity` in
    /// tool output before the model reads it, for the tools that let a hook
    /// replace tool output. Other tools keep warning only.
    #[serde(default)]
    pub mask_tool_output: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ActionGuardSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_action_guard_profile")]
    pub profile: String,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    /// What a write by the AI agent to shk's own configuration (`shk.toml`,
    /// `.shk/`, AI hook settings) leads to: `ask` (default) for the user's
    /// approval, `deny`, or `allow`. Independent of `enabled`, `profile` and
    /// `allow`. The project's own policy decides; a policy that only a
    /// payload path leads to may tighten this to `deny` but cannot loosen it.
    #[serde(default = "default_protected_config")]
    pub protected_config: String,
}

fn default_protected_config() -> String {
    "ask".into()
}

fn default_action_guard_profile() -> String {
    "recommended".into()
}

impl Default for ActionGuardSection {
    fn default() -> Self {
        Self {
            enabled: true,
            profile: default_action_guard_profile(),
            allow: Vec::new(),
            deny: Vec::new(),
            protected_config: default_protected_config(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct DoctorIgnoreSection {
    /// `None` = absent from shk.toml → `effective_required_patterns()` returns built-in defaults.
    /// `Some([])` = explicit empty in shk.toml → no required patterns checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_patterns: Option<Vec<String>>,
}

impl DoctorIgnoreSection {
    pub fn effective_required_patterns(&self) -> &[String] {
        match &self.required_patterns {
            Some(v) => v,
            None => static_default_required_patterns(),
        }
    }
}

fn static_default_required_patterns() -> &'static [String] {
    use std::sync::OnceLock;
    static CELL: OnceLock<Vec<String>> = OnceLock::new();
    CELL.get_or_init(default_required_patterns)
}

fn default_required_patterns() -> Vec<String> {
    vec![
        ".env".into(),
        ".env.*".into(),
        "!.env.example".into(),
        "secrets/**".into(),
        "credentials/**".into(),
        "*.pem".into(),
        "*.key".into(),
        "*.p12".into(),
        "*.mobileprovision".into(),
        "*.log".into(),
        "*.shk-map".into(),
    ]
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Policy {
    #[serde(default)]
    pub scan: ScanSection,
    #[serde(default)]
    pub rules: RulesSection,
    #[serde(default)]
    pub thresholds: ThresholdsSection,
    #[serde(default)]
    pub mask: MaskSection,
    #[serde(default)]
    pub action_guard: ActionGuardSection,
    #[serde(default)]
    pub hooks: HooksSection,
    #[serde(default)]
    pub doctor: DoctorSection,
    #[serde(default)]
    pub env: EnvSection,
    #[serde(default)]
    pub secrets: SecretsSection,
    #[serde(default)]
    pub pseudonymize: PseudonymizeSection,
    /// Path-based / hash-based suppression (also see inline `# shk-ignore` in scanner).
    #[serde(default)]
    pub allowlist: Vec<AllowlistEntry>,
    /// Project-specific sensitive words or regexes.
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    /// Raw `[deps]` table for the `shk deps` commands (experimental). Loading
    /// a policy never validates it, so a mistake in this table cannot stop
    /// scans or AI hooks; the `deps` commands interpret and validate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deps: Option<toml::Value>,
    /// Raw `[table]` settings for `shk scan --table`, kept like `deps`: only
    /// that option interprets and validates them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<toml::Value>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct DoctorSection {
    #[serde(default)]
    pub ignore: DoctorIgnoreSection,
}

fn default_env_secret_store() -> String {
    SecretStoreBackend::default().as_config_value().to_string()
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum SecretStoreBackend {
    #[default]
    Keyring,
    OnePassword,
}

impl SecretStoreBackend {
    pub const ALL: [Self; 2] = [Self::Keyring, Self::OnePassword];

    pub const fn as_config_value(self) -> &'static str {
        match self {
            Self::Keyring => "keyring",
            Self::OnePassword => "1password",
        }
    }

    pub fn supported_config_values() -> String {
        Self::ALL
            .iter()
            .map(|backend| backend.as_config_value())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl std::fmt::Display for SecretStoreBackend {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_config_value())
    }
}

impl std::str::FromStr for SecretStoreBackend {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "keyring" => Ok(Self::Keyring),
            "1password" => Ok(Self::OnePassword),
            other => Err(format!(
                "unsupported secret store backend `{other}`; supported: {}",
                Self::supported_config_values()
            )),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EnvSection {
    #[serde(default = "default_env_secret_store")]
    pub secret_store: String,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub onepassword: OnePasswordSection,
    /// When `shk env run` replaces decrypted values in the child's output.
    /// Kept as written and read with [`Policy::env_redact_output`], so a
    /// mistyped value fails `shk env run` only, not every command that
    /// loads the policy.
    #[serde(default = "default_env_redact_output")]
    pub redact_output: String,
}

impl Default for EnvSection {
    fn default() -> Self {
        Self {
            secret_store: default_env_secret_store(),
            project_id: None,
            onepassword: OnePasswordSection::default(),
            redact_output: default_env_redact_output(),
        }
    }
}

fn default_env_redact_output() -> String {
    RedactOutput::default().as_config_value().to_string()
}

/// `[env].redact_output`: when `shk env run` redacts decrypted values in the
/// child's stdout / stderr.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum RedactOutput {
    /// Redact a stream that is not a terminal, and every stream when an AI
    /// coding agent runs the command.
    #[default]
    Auto,
    /// Redact both streams, terminal or not.
    Always,
    /// Never redact.
    Never,
}

impl RedactOutput {
    pub const ALL: [Self; 3] = [Self::Auto, Self::Always, Self::Never];

    pub const fn as_config_value(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct OnePasswordSection {
    #[serde(default)]
    pub vault: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PseudonymizeSection {
    #[serde(default = "default_pseudonymize_norm")]
    pub norm: String,
    #[serde(default = "default_token_bits")]
    pub token_bits: u16,
    #[serde(default)]
    pub email_strip_subaddress: bool,
    #[serde(default)]
    pub columns: BTreeMap<String, String>,
    /// Optional text-mode rule overrides (`rule_id` → kind).
    #[serde(default)]
    pub rules: BTreeMap<String, String>,
}

fn default_pseudonymize_norm() -> String {
    "v1".into()
}

fn default_token_bits() -> u16 {
    64
}

impl Default for PseudonymizeSection {
    fn default() -> Self {
        Self {
            norm: default_pseudonymize_norm(),
            token_bits: default_token_bits(),
            email_strip_subaddress: false,
            columns: BTreeMap::new(),
            rules: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct SecretsSection {
    #[serde(default)]
    pub profiles: BTreeMap<String, SecretProfile>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SecretProfile {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub target_prefix: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub audit: Option<bool>,
    #[serde(default)]
    pub confirm: Option<bool>,
    #[serde(default)]
    pub create_if_missing: Option<bool>,
    #[serde(default)]
    pub expected_env: Option<String>,
}

/// Reject an `[[allowlist]]` entry with no selector at all: it matches every
/// finding in every file (`path` defaults to all paths), which is never what
/// its author meant. Keys that `shk` does not know are not selectors, so an
/// entry whose only selectors are misspelled is rejected too. `source` is the
/// policy text `entries` were parsed from; it tells an explicit `path` apart
/// from the default.
///
/// Nothing else fails the load, because a policy that does not load makes
/// blocking hooks deny everything: other unknown keys and an `expires` that
/// is not a date are reported as warning findings instead (see
/// `suppression::expired_allowlist_warnings`).
fn validate_allowlist_entries(source: &str, entries: &[AllowlistEntry]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let raw: toml::Table = toml::from_str(source).context("parse shk.toml")?;
    let raw_entries = raw.get("allowlist").and_then(toml::Value::as_array);
    for (idx, entry) in entries.iter().enumerate() {
        let number = idx + 1;
        let has_path = raw_entries
            .and_then(|tables| tables.get(idx))
            .and_then(toml::Value::as_table)
            .is_some_and(|table| table.contains_key("path"));
        if entry.rule_id.is_none() && entry.value_hash.is_none() && !has_path {
            let unknown = if entry.unknown.is_empty() {
                String::new()
            } else {
                let keys: Vec<String> =
                    entry.unknown.keys().map(|key| format!("`{key}`")).collect();
                format!(" (unknown keys are ignored: {})", keys.join(", "))
            };
            anyhow::bail!(
                "[[allowlist]] entry {number} has no selector and would suppress every finding in every file; set at least one of `rule_id`, `value_hash`, `path`{unknown}"
            );
        }
    }
    Ok(())
}

impl Policy {
    pub fn load_from_dir(root: &Path) -> Result<(Self, Option<std::path::PathBuf>)> {
        let p = root.join("shk.toml");
        if p.is_file() {
            let s = std::fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
            let policy: Policy = toml::from_str(&s).with_context(|| "parse shk.toml")?;
            validate_allowlist_entries(&s, &policy.allowlist)
                .with_context(|| format!("invalid {}", p.display()))?;
            Ok((policy, Some(p)))
        } else {
            Ok((Self::default(), None))
        }
    }

    pub fn scan_fail_on(&self) -> Severity {
        Severity::parse(&self.thresholds.scan_fail_on)
            .or_else(|| Severity::parse(&self.thresholds.default_fail_on))
            .unwrap_or(Severity::High)
    }

    pub fn pre_commit_fail_on(&self) -> Severity {
        Severity::parse(&self.thresholds.pre_commit_fail_on)
            .or_else(|| Severity::parse(&self.thresholds.default_fail_on))
            .unwrap_or(Severity::High)
    }

    pub fn mask_min_severity(&self) -> Result<Severity> {
        Severity::parse(&self.mask.min_severity).with_context(|| {
            format!(
                "unsupported mask.min_severity `{}` (supported: {})",
                self.mask.min_severity,
                Severity::VALID_VALUES
            )
        })
    }

    pub fn rule_engine_config(&self) -> shk_rules::RuleEngineConfig {
        shk_rules::RuleEngineConfig {
            secrets: self.rules.secrets,
            pii: self.rules.pii,
            pii_languages: self.rules.pii_languages.clone(),
            env: self.rules.env,
            internal_terms: self.rules.internal_terms,
            ai_context: self.rules.ai_context,
            trusted_resolvers: normalize_trusted_resolvers(&self.rules.trusted_resolvers).names,
        }
    }

    /// `[env].redact_output`, or an error that names the supported values.
    pub fn env_redact_output(&self) -> Result<RedactOutput> {
        let raw = self.env.redact_output.as_str();
        match RedactOutput::ALL
            .into_iter()
            .find(|setting| setting.as_config_value() == raw)
        {
            Some(setting) => Ok(setting),
            None => anyhow::bail!(
                "unsupported env.redact_output `{raw}`; supported: {}",
                RedactOutput::ALL
                    .map(RedactOutput::as_config_value)
                    .join(", ")
            ),
        }
    }

    /// Validate `[env]` settings for the configured secret store backend.
    pub fn validate_env_config(&self, root: &Path) -> Result<()> {
        match self.env.secret_store.parse::<SecretStoreBackend>() {
            Ok(SecretStoreBackend::Keyring) => Ok(()),
            Ok(SecretStoreBackend::OnePassword) => {
                if self
                    .env
                    .project_id
                    .as_ref()
                    .is_none_or(|value| value.trim().is_empty())
                {
                    let hint = suggest_env_project_id(root)
                        .map(|candidate| format!("; suggested project_id = \"{candidate}\""))
                        .unwrap_or_default();
                    anyhow::bail!(
                        "env.project_id is required when env.secret_store = \"1password\"{hint}"
                    );
                }
                if self
                    .env
                    .onepassword
                    .vault
                    .as_ref()
                    .is_none_or(|value| value.trim().is_empty())
                {
                    anyhow::bail!(
                        "env.onepassword.vault is required when env.secret_store = \"1password\""
                    );
                }
                if self
                    .env
                    .project_id
                    .as_ref()
                    .is_some_and(|value| value.contains(':'))
                {
                    anyhow::bail!(
                        "env.project_id must not contain ':' when env.secret_store = \"1password\"; use '/', '-', or '_' instead"
                    );
                }
                if self
                    .env
                    .project_id
                    .as_ref()
                    .is_some_and(|value| value != value.trim())
                {
                    anyhow::bail!(
                        "env.project_id must not have leading or trailing whitespace when env.secret_store = \"1password\""
                    );
                }
                Ok(())
            }
            Err(_) => anyhow::bail!(
                "unsupported env.secret_store `{}`; supported: {}",
                self.env.secret_store,
                SecretStoreBackend::supported_config_values()
            ),
        }
    }
}

/// Derive a stable, machine-independent project identifier suggestion from git metadata.
pub fn suggest_env_project_id(root: &Path) -> Option<String> {
    let repo_root = crate::git::discover_repo_root(root)?;
    let output = std::process::Command::new("git")
        .args(["remote", "get-url", "origin"])
        .current_dir(&repo_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return repo_root
            .file_name()
            .and_then(|name| name.to_str())
            .map(sanitize_project_id);
    }
    let remote = String::from_utf8_lossy(&output.stdout).trim().to_string();
    project_id_from_git_remote(&remote).or_else(|| {
        repo_root
            .file_name()
            .and_then(|name| name.to_str())
            .map(sanitize_project_id)
    })
}

fn project_id_from_git_remote(remote: &str) -> Option<String> {
    let trimmed = remote.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = trimmed
        .strip_prefix("git@")
        .and_then(|rest| rest.split_once(':'))
        .map(|(host, repo)| format!("{host}/{repo}"))
        .or_else(|| {
            trimmed
                .strip_prefix("ssh://")
                .or_else(|| trimmed.strip_prefix("https://"))
                .or_else(|| trimmed.strip_prefix("http://"))
                .and_then(|rest| rest.split_once('/'))
                .map(|(authority, repo)| {
                    let host = authority
                        .rsplit_once('@')
                        .map(|(_, host)| host)
                        .unwrap_or(authority);
                    format!("{host}/{repo}")
                })
        })?;
    let mut normalized = path.trim_end_matches(".git").replace('\\', "/");
    while normalized.starts_with('/') {
        normalized.remove(0);
    }
    if normalized.is_empty() {
        return None;
    }
    Some(sanitize_project_id(&normalized))
}

fn sanitize_project_id(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect()
}

pub fn default_policy_toml(strict: bool) -> String {
    if strict {
        return r#"[scan]
include = ["**/*"]
exclude = [
  ".git/**",
  "node_modules/**",
  "dist/**",
  "build/**",
  "coverage/**",
  "**/*.svg",
  "**/*.png",
  "**/*.jpg",
  "**/*.jpeg",
  "**/*.gif",
  "**/*.webp",
  "**/*.ico",
  "**/*.icns",
  "**/*.avif",
  "**/*.bmp",
  "**/*.tif",
  "**/*.tiff",
  "**/*.mp4",
  "**/*.m4v",
  "**/*.mov",
  "**/*.webm",
  "**/*.mkv",
  "**/*.avi",
  "**/*.ogv",
  "**/*.mp3",
  "**/*.m4a",
  "**/*.wav",
  "**/*.flac",
  "**/*.aac",
  "**/*.ogg",
  "**/*.opus",
  "**/*.woff",
  "**/*.woff2",
  "**/*.ttf",
  "**/*.otf",
  "**/*.eot"
]
max_file_size_bytes = 1048576
binary_detection_bytes = 8192
follow_symlinks = false
include_binary = false
# artifact_exclude applies only to `shk scan --artifacts`, matched relative to
# the scanned directory. Omit it for the built-in defaults (.git/, node_modules/, media, fonts).
# artifact_exclude = ["**/*.map"]
artifact_max_file_size_bytes = 33554432

[rules]
secrets = true
pii = true
pii_languages = ["en", "ja"]
env = true
internal_terms = false
ai_context = true
# .env.schema resolvers whose arguments are entry names, not values.
# Case-sensitive. Empty reports pass("…"), exec("…"), awsSecret("…").
trusted_resolvers = []

[thresholds]
default_fail_on = "medium"
scan_fail_on = "medium"
pre_commit_fail_on = "medium"

[mask]
mode = "strict"
min_severity = "medium"
redaction = "match"
# preserve_prefix = 4 # only when redaction = "partial"
# preserve_suffix = 4

# Mask tool output in AI post hooks instead of only warning (Claude Code, Codex, Copilot CLI).
# [hooks]
# mask_tool_output = true

[action_guard]
enabled = true
profile = "recommended" # minimal | recommended | strict
allow = []
deny = []
# AI agent writes to shk.toml, .shk/ and AI hook settings: ask | deny | allow.
# Applies even when the action guard is disabled.
protected_config = "ask"

# Project-specific sensitive terms. Patterns use Rust regex syntax.
# [[custom_rules]]
# id = "internal.codename"
# pattern = "ProjectNebula|社外秘|CONFIDENTIAL_CLIENT_X"
# severity = "high"
# kind = "internal"
# message = "Internal confidential term detected"

[doctor.ignore]
required_patterns = [
  ".env",
  ".env.*",
  "!.env.example",
  "secrets/**",
  "credentials/**",
  "*.pem",
  "*.key",
  "*.p12",
  "*.mobileprovision",
  "*.log",
  "*.shk-map"
]

# Native env secret store (default: OS keyring). Opt in to 1Password for team vault sharing.
# [env]
# secret_store = "keyring" # keyring | 1password
# project_id = "acme/backend-api" # required when secret_store = "1password"
# redact_output = "auto" # auto | always | never: redact decrypted values in `shk env run` output
# [env.onepassword]
# vault = "shk-project-keys" # required when secret_store = "1password"

# Allowlist / inline suppressions (spec §5.3). Prefer path-scoped rows; use value_hash only as an equality fingerprint.
# Inline: # shk-ignore-next-line <rule_id>
# Markdown: <!-- shk-ignore-next-line <rule_id> -->
# [[allowlist]]
# rule_id = "secret.openai_api_key"
# path = "fixtures/**"
# reason = "demo fixture"
"#
        .to_string();
    }
    r#"[scan]
include = ["**/*"]
exclude = [
  ".git/**",
  "node_modules/**",
  "dist/**",
  "build/**",
  "coverage/**",
  "**/*.svg",
  "**/*.png",
  "**/*.jpg",
  "**/*.jpeg",
  "**/*.gif",
  "**/*.webp",
  "**/*.ico",
  "**/*.icns",
  "**/*.avif",
  "**/*.bmp",
  "**/*.tif",
  "**/*.tiff",
  "**/*.mp4",
  "**/*.m4v",
  "**/*.mov",
  "**/*.webm",
  "**/*.mkv",
  "**/*.avi",
  "**/*.ogv",
  "**/*.mp3",
  "**/*.m4a",
  "**/*.wav",
  "**/*.flac",
  "**/*.aac",
  "**/*.ogg",
  "**/*.opus",
  "**/*.woff",
  "**/*.woff2",
  "**/*.ttf",
  "**/*.otf",
  "**/*.eot"
]
max_file_size_bytes = 1048576
binary_detection_bytes = 8192
follow_symlinks = false
include_binary = false
# artifact_exclude applies only to `shk scan --artifacts`, matched relative to
# the scanned directory. Omit it for the built-in defaults (.git/, node_modules/, media, fonts).
# artifact_exclude = ["**/*.map"]
artifact_max_file_size_bytes = 33554432

[rules]
secrets = true
pii = true
pii_languages = ["en", "ja"]
env = true
internal_terms = false
ai_context = true
# .env.schema resolvers whose arguments are entry names, not values.
# Case-sensitive. Empty reports pass("…"), exec("…"), awsSecret("…").
trusted_resolvers = []

[thresholds]
default_fail_on = "high"
scan_fail_on = "high"
pre_commit_fail_on = "high"

[mask]
mode = "strict"
min_severity = "medium"
redaction = "match"
# preserve_prefix = 4 # only when redaction = "partial"
# preserve_suffix = 4

# Mask tool output in AI post hooks instead of only warning (Claude Code, Codex, Copilot CLI).
# [hooks]
# mask_tool_output = true

[action_guard]
enabled = true
profile = "recommended" # minimal | recommended | strict
allow = []
deny = []
# AI agent writes to shk.toml, .shk/ and AI hook settings: ask | deny | allow.
# Applies even when the action guard is disabled.
protected_config = "ask"

# Project-specific sensitive terms. Patterns use Rust regex syntax.
# [[custom_rules]]
# id = "internal.codename"
# pattern = "ProjectNebula|社外秘|CONFIDENTIAL_CLIENT_X"
# severity = "high"
# kind = "internal"
# message = "Internal confidential term detected"

[doctor.ignore]
required_patterns = [
  ".env",
  ".env.*",
  "!.env.example",
  "secrets/**",
  "credentials/**",
  "*.pem",
  "*.key",
  "*.p12",
  "*.mobileprovision",
  "*.log",
  "*.shk-map"
]

# Native env secret store (default: OS keyring). Opt in to 1Password for team vault sharing.
# [env]
# secret_store = "keyring" # keyring | 1password
# project_id = "acme/backend-api" # required when secret_store = "1password"
# redact_output = "auto" # auto | always | never: redact decrypted values in `shk env run` output
# [env.onepassword]
# vault = "shk-project-keys" # required when secret_store = "1password"

# Allowlist / inline suppressions (spec §5.3). Prefer path-scoped rows; use value_hash only as an equality fingerprint.
# Inline: # shk-ignore-next-line <rule_id>
# Markdown: <!-- shk-ignore-next-line <rule_id> -->
# [[allowlist]]
# rule_id = "secret.openai_api_key"
# path = "fixtures/**"
# reason = "demo fixture"
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_excludes_keep_build_output_but_drop_dependencies_and_media() {
        let scan = ScanSection::default();
        let patterns = scan.effective_artifact_exclude();
        for build_dir in ["dist/**", "build/**", "coverage/**"] {
            assert!(!patterns.iter().any(|p| p == build_dir), "{build_dir}");
        }
        for kept in ["**/node_modules/**", "**/.git/**", "**/*.png", "**/*.woff2"] {
            assert!(patterns.iter().any(|p| p == kept), "{kept}");
        }
        assert_eq!(scan.artifact_max_file_size_bytes, 32 * 1024 * 1024);
        let (limit, warning) = normalize_artifact_max_file_size(0);
        assert_eq!(limit, 32 * 1024 * 1024);
        assert!(warning.is_some());
        let (limit, warning) =
            normalize_artifact_max_file_size(ARTIFACT_MAX_FILE_SIZE_CAP_BYTES + 1);
        assert_eq!(limit, ARTIFACT_MAX_FILE_SIZE_CAP_BYTES);
        assert!(warning.is_some());
        let (limit, warning) = normalize_artifact_max_file_size(1024);
        assert_eq!(limit, 1024);
        assert!(warning.is_none());
    }

    #[test]
    fn severity_parse_string_and_threshold_order_are_stable() {
        assert_eq!(Severity::parse("INFO"), Some(Severity::Info));
        assert_eq!(Severity::parse("low"), Some(Severity::Low));
        assert_eq!(Severity::parse("Medium"), Some(Severity::Medium));
        assert_eq!(Severity::parse("high"), Some(Severity::High));
        assert_eq!(Severity::parse("critical"), Some(Severity::Critical));
        assert_eq!(Severity::parse("urgent"), None);

        assert_eq!(Severity::High.as_str(), "high");
        assert!(Severity::Critical.meets_threshold(Severity::High));
        assert!(Severity::High.meets_threshold(Severity::High));
        assert!(!Severity::Medium.meets_threshold(Severity::High));
    }

    #[test]
    fn rules_section_defaults_true_for_security_rule_groups() {
        let policy: Policy = toml::from_str("").unwrap();

        assert!(policy.rules.secrets);
        assert!(policy.rules.pii);
        assert!(policy.rules.env);
        assert!(policy.rules.ai_context);
        assert_eq!(policy.rules.pii_languages, ["en", "ja"]);
        assert!(policy.rules.trusted_resolvers.is_empty());
    }

    #[test]
    fn custom_rule_defaults_are_applied_during_deserialization() {
        let policy: Policy = toml::from_str(
            r#"
[[custom_rules]]
id = "internal.codename"
pattern = "ProjectNebula"
"#,
        )
        .unwrap();

        let rule = &policy.custom_rules[0];
        assert_eq!(rule.severity, "medium");
        assert_eq!(rule.kind, "internal");
        assert_eq!(rule.confidence, Some(1.0));
        assert!(rule.enabled);
    }

    #[test]
    fn scan_patterns_distinguish_missing_from_explicit_empty() {
        let missing: Policy = toml::from_str("[scan]\n").unwrap();
        assert_eq!(missing.scan.include, None);
        assert_eq!(missing.scan.exclude, None);
        assert_eq!(missing.scan.effective_include(), ["**/*"]);
        assert!(
            missing
                .scan
                .effective_exclude()
                .iter()
                .any(|pattern| pattern == ".git/**")
        );

        let explicit_empty: Policy =
            toml::from_str("[scan]\ninclude = []\nexclude = []\n").unwrap();
        assert_eq!(explicit_empty.scan.include, Some(vec![]));
        assert_eq!(explicit_empty.scan.exclude, Some(vec![]));
        assert!(explicit_empty.scan.effective_include().is_empty());
        assert!(explicit_empty.scan.effective_exclude().is_empty());
    }

    #[test]
    fn doctor_ignore_patterns_distinguish_missing_from_explicit_empty() {
        let missing: Policy = toml::from_str("[doctor.ignore]\n").unwrap();
        assert_eq!(missing.doctor.ignore.required_patterns, None);
        assert!(
            missing
                .doctor
                .ignore
                .effective_required_patterns()
                .iter()
                .any(|pattern| pattern == ".env")
        );

        let explicit_empty: Policy =
            toml::from_str("[doctor.ignore]\nrequired_patterns = []\n").unwrap();
        assert_eq!(explicit_empty.doctor.ignore.required_patterns, Some(vec![]));
        assert!(
            explicit_empty
                .doctor
                .ignore
                .effective_required_patterns()
                .is_empty()
        );
    }

    #[test]
    fn pseudonymize_defaults_and_overrides_parse() {
        let defaulted: Policy = toml::from_str("").unwrap();
        assert_eq!(defaulted.pseudonymize.norm, "v1");
        assert_eq!(defaulted.pseudonymize.token_bits, 64);
        assert!(!defaulted.pseudonymize.email_strip_subaddress);
        assert!(defaulted.pseudonymize.columns.is_empty());

        let overridden: Policy = toml::from_str(
            r#"[pseudonymize]
norm = "v1"
token_bits = 80
email_strip_subaddress = true

[pseudonymize.columns]
"Email" = "email"
"Member ID" = "custom:member_id"
"#,
        )
        .unwrap();
        assert_eq!(overridden.pseudonymize.token_bits, 80);
        assert!(overridden.pseudonymize.email_strip_subaddress);
        assert_eq!(
            overridden
                .pseudonymize
                .columns
                .get("Email")
                .map(String::as_str),
            Some("email")
        );
        assert!(toml::from_str::<Policy>("[pseudonymize]\ntoken_bit = 128\n").is_err());
    }

    #[test]
    fn action_guard_defaults_and_overrides_parse() {
        let defaulted: Policy = toml::from_str("").unwrap();
        assert!(defaulted.action_guard.enabled);
        assert_eq!(defaulted.action_guard.profile, "recommended");
        assert!(defaulted.action_guard.allow.is_empty());
        assert!(defaulted.action_guard.deny.is_empty());

        let overridden: Policy = toml::from_str(
            r#"[action_guard]
enabled = false
profile = "minimal"
allow = ["Bash(psql:*)"]
deny = ["Bash(kubectl delete:*)"]
"#,
        )
        .unwrap();
        assert!(!overridden.action_guard.enabled);
        assert_eq!(overridden.action_guard.profile, "minimal");
        assert_eq!(overridden.action_guard.allow, ["Bash(psql:*)"]);
        assert_eq!(overridden.action_guard.deny, ["Bash(kubectl delete:*)"]);
        assert_eq!(defaulted.action_guard.protected_config, "ask");
        assert_eq!(overridden.action_guard.protected_config, "ask");
        let allowed: Policy =
            toml::from_str("[action_guard]\nprotected_config = \"allow\"\n").unwrap();
        assert_eq!(allowed.action_guard.protected_config, "allow");
    }

    #[test]
    fn secret_profiles_reject_unknown_fields() {
        let err = toml::from_str::<Policy>(
            r#"[secrets.profiles.prod]
provider = "aws"
format = "dotenv"
"#,
        )
        .unwrap_err();

        assert!(err.to_string().contains("unknown field `format`"), "{err}");
    }

    #[test]
    fn rule_engine_config_includes_policy_rule_switches() {
        let mut policy = Policy::default();
        policy.rules.secrets = false;
        policy.rules.pii = false;
        policy.rules.pii_languages = vec!["ja".into()];
        policy.rules.env = false;
        policy.rules.internal_terms = true;
        policy.rules.ai_context = false;
        policy.rules.trusted_resolvers = vec![" pass ".into(), "awsSecret".into()];

        let cfg = policy.rule_engine_config();
        assert!(!cfg.secrets);
        assert!(!cfg.pii);
        assert_eq!(cfg.pii_languages, vec!["ja"]);
        assert!(!cfg.env);
        assert!(cfg.internal_terms);
        assert!(!cfg.ai_context);
        assert_eq!(cfg.trusted_resolvers, ["pass", "awsSecret"]);
    }

    #[test]
    fn trusted_resolvers_default_empty_and_overrides_parse() {
        let defaulted: Policy = toml::from_str("[rules]\nsecrets = false\n").unwrap();
        assert!(defaulted.rules.trusted_resolvers.is_empty());
        assert!(defaulted.rule_engine_config().trusted_resolvers.is_empty());

        let overridden: Policy = toml::from_str(
            r#"
[rules]
trusted_resolvers = [" pass ", "awsSecret", "Pass", "exec"]
"#,
        )
        .unwrap();
        assert_eq!(
            overridden.rules.trusted_resolvers,
            [" pass ", "awsSecret", "Pass", "exec"]
        );
        assert_eq!(
            overridden.rule_engine_config().trusted_resolvers,
            ["pass", "awsSecret", "Pass", "exec"]
        );
        assert!(
            normalize_trusted_resolvers(&overridden.rules.trusted_resolvers)
                .warnings
                .is_empty()
        );

        let explicit_empty: Policy = toml::from_str("[rules]\ntrusted_resolvers = []\n").unwrap();
        assert!(explicit_empty.rules.trusted_resolvers.is_empty());
        assert!(
            explicit_empty
                .rule_engine_config()
                .trusted_resolvers
                .is_empty()
        );
        // A misspelled key is ignored, like any other unknown `[rules]` key,
        // and the list stays empty so calls stay findings.
        let misspelled: Policy =
            toml::from_str("[rules]\ntrusted_resolver = [\"pass\"]\n").unwrap();
        assert!(misspelled.rules.trusted_resolvers.is_empty());
        assert!(toml::from_str::<Policy>("[rules]\ntrusted_resolvers = \"pass\"\n").is_err());
        assert!(toml::from_str::<Policy>("[rules]\ntrusted_resolvers = [1]\n").is_err());
        // Unknown keys under the scan-time tables are ignored. A typo in
        // `[env]` or `[pseudonymize]` fails the load.
        assert!(toml::from_str::<Policy>("[scan]\nincludes = [\"**/*\"]\n").is_ok());
        assert!(toml::from_str::<Policy>("[thresholds]\nscan_fail_onn = \"high\"\n").is_ok());
        assert!(toml::from_str::<Policy>("[mask]\nmodes = \"strict\"\n").is_ok());
        assert!(toml::from_str::<Policy>("[action_guard]\nallows = []\n").is_ok());
        assert!(toml::from_str::<Policy>("[env]\nsecret_storez = \"keyring\"\n").is_err());
        assert!(toml::from_str::<Policy>("[pseudonymize]\ntoken_bit = 128\n").is_err());
    }

    #[test]
    fn trusted_resolvers_drop_invalid_entries_with_warnings() {
        let policy: Policy = toml::from_str(
            r#"
[rules]
trusted_resolvers = ["", "  ", "aws-secret", "op", "fallback", "pass", "pass", "exec()", "awsSecret"]
"#,
        )
        .unwrap();
        let normalized = normalize_trusted_resolvers(&policy.rules.trusted_resolvers);
        assert_eq!(normalized.names, ["pass", "awsSecret"]);
        assert_eq!(normalized.warnings.len(), 7, "{:?}", normalized.warnings);
        assert!(
            normalized.warnings[0].contains("entry 1") && normalized.warnings[0].contains("empty")
        );
        assert!(
            normalized.warnings[1].contains("entry 2") && normalized.warnings[1].contains("empty")
        );
        assert!(normalized.warnings[2].contains("`aws-secret`"));
        assert!(
            normalized.warnings[3].contains("`op`") && normalized.warnings[3].contains("literal")
        );
        assert!(normalized.warnings[4].contains("`fallback`"));
        assert!(normalized.warnings[5].contains("repeats"));
        assert!(normalized.warnings[6].contains("`exec()`"));
        let long = "a".repeat(80);
        let normalized = normalize_trusted_resolvers(std::slice::from_ref(&long));
        assert!(normalized.names.is_empty());
        assert!(
            normalized.warnings[0].contains('…'),
            "{:?}",
            normalized.warnings
        );
        assert!(!normalized.warnings[0].contains(&long));
    }

    #[test]
    fn default_mask_min_severity_is_medium() {
        let policy = Policy::default();
        assert_eq!(policy.mask_min_severity().unwrap(), Severity::Medium);
    }

    #[test]
    fn load_from_dir_rejects_invalid_toml() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shk.toml"), "not = [valid").unwrap();
        let err = Policy::load_from_dir(dir.path()).unwrap_err();
        assert!(err.to_string().contains("parse"), "{err}");
    }

    #[test]
    fn deps_settings_are_kept_raw_and_never_validated_on_load() {
        let (policy, _) = Policy::load_from_dir(tempfile::tempdir().unwrap().path()).unwrap();
        assert!(policy.deps.is_none());
        assert!(policy.thresholds.deps_fail_on.is_none());
        // An unset value must not show up when a policy is serialized.
        let json = serde_json::to_value(&policy).unwrap();
        assert!(json.get("deps").is_none(), "{json}");
        assert!(json["thresholds"].get("deps_fail_on").is_none(), "{json}");

        // Every mistake the `deps` commands reject still loads here.
        for body in [
            "[thresholds]\ndeps_fail_on = 5\n",
            "[thresholds]\ndeps_fail_on = \"urgent\"\n",
            "deps = \"not a table\"\n",
            "[deps]\nstale_after_hours = \"soon\"\nfuture_key = true\nignore = 3\n",
            "[[deps.ignore]]\nid = 7\nexpires = false\nowner = \"team\"\n",
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("shk.toml"), body).unwrap();
            let (policy, path) = Policy::load_from_dir(dir.path())
                .unwrap_or_else(|err| panic!("{body:?} must load: {err:#}"));
            assert!(path.is_some());
            assert_eq!(policy.scan_fail_on(), Severity::High, "{body:?}");
            assert!(
                policy.deps.is_some() || policy.thresholds.deps_fail_on.is_some(),
                "{body:?}"
            );
        }

        let policy: Policy = toml::from_str(
            "[thresholds]\ndeps_fail_on = \"medium\"\n[deps]\nstale_after_hours = 12\n",
        )
        .unwrap();
        assert_eq!(
            policy.thresholds.deps_fail_on,
            Some(toml::Value::String("medium".into()))
        );
        assert_eq!(
            policy.deps.unwrap().get("stale_after_hours"),
            Some(&toml::Value::Integer(12))
        );
    }

    #[test]
    fn load_from_dir_uses_defaults_when_policy_missing() {
        let dir = tempfile::tempdir().unwrap();
        let (policy, path) = Policy::load_from_dir(dir.path()).unwrap();
        assert!(path.is_none());
        assert!(policy.rules.secrets);
        assert_eq!(policy.thresholds.scan_fail_on, "high");
        assert_eq!(policy.env.secret_store, "keyring");
    }

    #[test]
    fn env_section_defaults_to_keyring() {
        let policy: Policy = toml::from_str("").unwrap();
        assert_eq!(policy.env.secret_store, "keyring");
        assert!(policy.env.project_id.is_none());
        assert!(policy.env.onepassword.vault.is_none());
        assert_eq!(policy.env_redact_output().unwrap(), RedactOutput::Auto);
    }

    #[test]
    fn env_redact_output_accepts_known_values_only() {
        let load = |raw: &str| {
            toml::from_str::<Policy>(&format!("[env]\nredact_output = \"{raw}\"\n")).unwrap()
        };
        for expected in RedactOutput::ALL {
            let policy = load(expected.as_config_value());
            assert_eq!(policy.env_redact_output().unwrap(), expected);
        }
        // A mistyped value still loads, so commands that do not use it keep
        // working; reading the setting names the supported values.
        let error = load("sometimes").env_redact_output().unwrap_err();
        assert_eq!(
            error.to_string(),
            "unsupported env.redact_output `sometimes`; supported: auto, always, never"
        );
    }

    #[test]
    fn secret_store_backend_defines_supported_config_values() {
        assert_eq!(
            SecretStoreBackend::ALL.map(SecretStoreBackend::as_config_value),
            ["keyring", "1password"]
        );
        assert_eq!(
            "1password".parse::<SecretStoreBackend>().unwrap(),
            SecretStoreBackend::OnePassword
        );
        assert_eq!(
            "unknown".parse::<SecretStoreBackend>().unwrap_err(),
            "unsupported secret store backend `unknown`; supported: keyring, 1password"
        );
    }

    #[test]
    fn validate_env_config_requires_onepassword_fields() {
        let mut policy = Policy::default();
        policy.env.secret_store = "1password".to_string();
        let dir = tempfile::tempdir().unwrap();
        let err = policy.validate_env_config(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("env.project_id is required"),
            "{err}"
        );

        policy.env.project_id = Some("acme/backend".to_string());
        let err = policy.validate_env_config(dir.path()).unwrap_err();
        assert!(
            err.to_string()
                .contains("env.onepassword.vault is required"),
            "{err}"
        );

        policy.env.onepassword.vault = Some("shk-project-keys".to_string());
        policy.validate_env_config(dir.path()).unwrap();

        policy.env.project_id = Some("team:env".to_string());
        let err = policy.validate_env_config(dir.path()).unwrap_err();
        assert!(err.to_string().contains("must not contain ':'"), "{err}");

        policy.env.project_id = Some(" acme/backend ".to_string());
        let err = policy.validate_env_config(dir.path()).unwrap_err();
        assert!(
            err.to_string()
                .contains("must not have leading or trailing whitespace"),
            "{err}"
        );
    }

    #[test]
    fn suggest_env_project_id_sanitizes_git_remote() {
        assert_eq!(
            project_id_from_git_remote("git@github.com:acme/backend-api.git"), // shk-ignore pii.email
            Some("github.com/acme/backend-api".to_string())
        );
        assert_eq!(
            project_id_from_git_remote("https://github.com/acme/backend-api.git"),
            Some("github.com/acme/backend-api".to_string())
        );
        assert_eq!(
            project_id_from_git_remote(
                "https://alice:github-token-value@github.com/acme/backend-api.git" // shk-ignore pii.email
            ),
            Some("github.com/acme/backend-api".to_string())
        );
        assert_eq!(
            project_id_from_git_remote("ssh://git@github.com/acme/backend-api.git"), // shk-ignore pii.email
            Some("github.com/acme/backend-api".to_string())
        );
        assert_eq!(
            project_id_from_git_remote("/Users/alice/repos/backend-api.git"),
            None
        );
        assert_eq!(
            project_id_from_git_remote("file:///Users/alice/repos/backend-api.git"),
            None
        );
    }

    fn load_policy_text(text: &str) -> Result<Policy> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shk.toml"), text).unwrap();
        Policy::load_from_dir(dir.path()).map(|(policy, _)| policy)
    }

    #[test]
    fn allowlist_entry_with_only_unknown_keys_is_rejected() {
        // Both selectors are misspelled, so nothing narrows the entry.
        let err = load_policy_text("[[allowlist]]\nrule = \"pii.email\"\npaht = \"docs/**\"\n")
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("[[allowlist]] entry 1 has no selector"),
            "{msg}"
        );
        assert!(msg.contains("`paht`, `rule`"), "{msg}");
        // Key names only: the values never reach the message.
        assert!(
            !msg.contains("pii.email") && !msg.contains("docs/"),
            "{msg}"
        );
    }

    #[test]
    fn allowlist_entry_keeps_unknown_annotation_keys_without_failing() {
        let policy = load_policy_text(
            "[[allowlist]]\nrule_id = \"pii.email\"\npath = \"docs/**\"\nowner = \"platform\"\nticket = 42\n\n[[allowlist]]\nrule_id = \"pii.phone\"\n",
        )
        .unwrap();
        assert_eq!(policy.allowlist.len(), 2);
        assert_eq!(policy.allowlist[0].rule_id.as_deref(), Some("pii.email"));
        assert_eq!(policy.allowlist[0].path, "docs/**");
        assert_eq!(
            policy.allowlist[0].unknown.keys().collect::<Vec<_>>(),
            vec!["owner", "ticket"]
        );
        assert!(policy.allowlist[1].unknown.is_empty());
    }

    #[test]
    fn allowlist_entry_requires_a_selector() {
        let err =
            load_policy_text("[[allowlist]]\nreason = \"catch-all by accident\"\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("[[allowlist]] entry 1"), "{msg}");
        assert!(msg.contains("rule_id"), "{msg}");

        for selector in [
            "rule_id = \"pii.email\"",
            "path = \"docs/**\"",
            "value_hash = \"sha256-hmac:00\"",
        ] {
            let policy = load_policy_text(&format!("[[allowlist]]\n{selector}\n")).unwrap();
            assert_eq!(policy.allowlist.len(), 1, "{selector}");
        }
    }

    #[test]
    fn allowlist_entry_with_unparseable_expires_still_loads() {
        // The entry is treated as expired by the suppression layer instead.
        for bad in ["2026/12/31", "next year", "2026-13-01", ""] {
            let policy = load_policy_text(&format!(
                "[[allowlist]]\nrule_id = \"pii.email\"\nexpires = \"{bad}\"\n"
            ))
            .unwrap();
            assert_eq!(policy.allowlist[0].expires.as_deref(), Some(bad));
        }
        let policy =
            load_policy_text("[[allowlist]]\nrule_id = \"pii.email\"\nexpires = \"2099-12-31\"\n")
                .unwrap();
        assert_eq!(policy.allowlist[0].expires.as_deref(), Some("2099-12-31"));
    }

    #[test]
    fn default_policy_templates_load() {
        for strict in [false, true] {
            let policy = load_policy_text(&default_policy_toml(strict));
            assert!(policy.is_ok(), "strict={strict}: {:?}", policy.err());
        }
    }
}
