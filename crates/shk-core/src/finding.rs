use crate::custom_rules::{CompiledCustomRule, CustomMatch};
use crate::policy::Severity;
use crate::table::analyze::TableReport;
use crate::table::location::{TableDetails, TableDiagnostic};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize};
use shk_rules::{Kind, RuleEngineConfig, redact_line_untruncated, truncate_for_display};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub redacted_value: String,
    #[serde(skip_serializing, default)]
    pub value_hash: Option<String>,
    pub confidence: f32,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub context_before: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub context_after: Vec<String>,
    /// Cells, for findings in delimited text and workbooks.
    #[serde(flatten)]
    pub table: TableDetails,
}

impl Finding {
    pub fn from_rule_match(
        file: &str,
        m: &shk_rules::RuleMatch,
        include_context: bool,
        content: &str,
        rule_cfg: &RuleEngineConfig,
    ) -> Self {
        let guard = include_context.then(|| {
            let mut guard = ContextGuard::for_content(content);
            guard.add_match(content, m.line, m.column, &m.matched_text);
            guard
        });
        Self::from_rule_match_with_custom_context(file, m, guard.as_ref(), content, rule_cfg, &[])
    }

    /// `context` is `None` when context lines are not wanted; otherwise it
    /// names the parts of `content` that must be redacted in them.
    pub(crate) fn from_rule_match_with_custom_context(
        file: &str,
        m: &shk_rules::RuleMatch,
        context: Option<&ContextGuard>,
        content: &str,
        rule_cfg: &RuleEngineConfig,
        custom_rules: &[CompiledCustomRule],
    ) -> Self {
        let (context_before, context_after) =
            sanitized_context(content, m.line, context, rule_cfg, custom_rules);
        Self {
            rule_id: m.rule_id.to_string(),
            severity: Severity::from(m.severity).as_str().to_string(),
            kind: kind_str(m.kind).to_string(),
            file: file.to_string(),
            line: m.line,
            column: m.column,
            message: m.message.to_string(),
            redacted_value: "[REDACTED]".into(),
            value_hash: Some(crate::suppression::compute_value_hmac(
                m.rule_id,
                &m.matched_text,
            )),
            confidence: m.confidence,
            context_before,
            context_after,
            table: TableDetails::default(),
        }
    }

    pub(crate) fn from_custom_match(
        file: &str,
        m: &CustomMatch,
        context: Option<&ContextGuard>,
        content: &str,
        rule_cfg: &RuleEngineConfig,
        custom_rules: &[CompiledCustomRule],
    ) -> Self {
        let (context_before, context_after) =
            sanitized_context(content, m.line, context, rule_cfg, custom_rules);
        Self {
            rule_id: m.rule_id.clone(),
            severity: m.severity.as_str().to_string(),
            kind: m.kind.clone(),
            file: file.to_string(),
            line: m.line,
            column: m.column,
            message: m.message.clone(),
            redacted_value: "[REDACTED]".into(),
            value_hash: Some(crate::suppression::compute_value_hmac(
                &m.rule_id,
                &m.matched_text,
            )),
            confidence: m.confidence,
            context_before,
            context_after,
            table: TableDetails::default(),
        }
    }
}

fn kind_str(k: Kind) -> &'static str {
    match k {
        Kind::Secret => "secret",
        Kind::Pii => "pii",
        Kind::Env => "env",
        Kind::AiContext => "ai-context",
        Kind::Ignore => "ignore",
        Kind::Git => "git",
    }
}

/// Parts of a scanned text that must not appear in context lines even though
/// no rule matches them on their own line: private key blocks (only the
/// header line matches a rule) and every match that spans several lines.
/// Context lines are otherwise redacted one line at a time, which cannot see
/// either.
#[derive(Debug, Default)]
pub(crate) struct ContextGuard {
    /// Byte ranges of the scanned text; unsorted and possibly overlapping.
    ranges: Vec<(usize, usize)>,
    /// Byte offset of each line of the scanned text, as
    /// [`lines_with_offsets`] yields them, so context lines are found without
    /// re-splitting the whole text for every finding. Built on first use,
    /// so a file without findings pays nothing.
    line_starts: std::cell::OnceCell<Vec<usize>>,
}

impl ContextGuard {
    pub(crate) fn for_content(content: &str) -> Self {
        Self {
            ranges: shk_rules::private_key_block_ranges(content)
                .into_iter()
                .map(|range| (range.start, range.end))
                .collect(),
            line_starts: std::cell::OnceCell::new(),
        }
    }

    fn line_starts(&self, content: &str) -> &[usize] {
        self.line_starts.get_or_init(|| {
            lines_with_offsets(content)
                .map(|(start, _)| start)
                .collect()
        })
    }

    /// The 0-based line `idx` of `content` (the text this guard was built
    /// for) with its byte offset, without its line terminator.
    fn line<'c>(&self, content: &'c str, idx: usize) -> Option<(usize, &'c str)> {
        let starts = self.line_starts(content);
        let start = *starts.get(idx)?;
        let end = starts.get(idx + 1).copied().unwrap_or(content.len());
        let raw = &content[start..end];
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        Some((start, line.strip_suffix('\r').unwrap_or(line)))
    }

    /// Register a match reported at 1-based `line` / `column` (in chars).
    /// Single-line matches are left to the per-line redaction, unless they
    /// are long enough to reach past the redacted prefix of a long line
    /// (see [`context_window`]): cut off there, such a value no longer
    /// matches its rule, so it is redacted by range instead.
    pub(crate) fn add_match(
        &mut self,
        content: &str,
        line: usize,
        column: usize,
        matched_text: &str,
    ) {
        let outlasts_window = matched_text.len() >= CONTEXT_REDACTION_WINDOW;
        if !(matched_text.contains('\n') || outlasts_window) || line == 0 || column == 0 {
            return;
        }
        let Some((line_start, line_text)) = self.line(content, line - 1) else {
            return;
        };
        let column_offset = line_text
            .char_indices()
            .nth(column - 1)
            .map_or(line_text.len(), |(offset, _)| offset);
        let start = line_start + column_offset;
        if content[start..].starts_with(matched_text) {
            self.ranges.push((start, start + matched_text.len()));
        }
    }

    /// Replace the guarded parts of the line at `line_start` with the
    /// redaction placeholder.
    fn redact_line(&self, line_start: usize, line: &str) -> String {
        let line_end = line_start + line.len();
        let mut spans: Vec<(usize, usize)> = self
            .ranges
            .iter()
            .filter_map(|&(start, end)| {
                let start = start.max(line_start);
                let end = end.min(line_end);
                (start < end).then(|| (start - line_start, end - line_start))
            })
            .collect();
        if spans.is_empty() {
            return line.to_string();
        }
        spans.sort_unstable();
        let mut out = String::with_capacity(line.len());
        let mut cursor = 0;
        let mut placeholder_written = false;
        for (start, end) in spans {
            if placeholder_written && start <= cursor {
                // Overlaps or touches the previous span: one placeholder.
                cursor = cursor.max(end);
                continue;
            }
            out.push_str(&line[cursor..start]);
            out.push_str("[REDACTED]");
            cursor = end;
            placeholder_written = true;
        }
        out.push_str(&line[cursor..]);
        out
    }
}

/// Lines of `content` as `str::lines` yields them, with their byte offset.
fn lines_with_offsets(content: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut offset = 0;
    content.split_inclusive('\n').map(move |raw| {
        let start = offset;
        offset += raw.len();
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        (start, line.strip_suffix('\r').unwrap_or(line))
    })
}

type ContextLines<'a> = Vec<(usize, &'a str)>;

fn context_lines<'c>(
    content: &'c str,
    guard: &ContextGuard,
    line_1based: usize,
    n: usize,
) -> (ContextLines<'c>, ContextLines<'c>) {
    let count = guard.line_starts(content).len();
    if count == 0 || line_1based == 0 {
        return (vec![], vec![]);
    }
    let idx = line_1based.saturating_sub(1).min(count - 1);
    let lines = |range: std::ops::Range<usize>| -> ContextLines<'c> {
        range.filter_map(|i| guard.line(content, i)).collect()
    };
    let before = lines(idx.saturating_sub(n)..idx);
    let after = lines(idx + 1..(idx + 1 + n).min(count));
    (before, after)
}

/// Bytes of a context line that are redacted for display. A line longer
/// than twice this is redacted over a prefix only, so a single-line match at
/// least this long is registered with the [`ContextGuard`]: it is the only
/// kind that can start inside the displayed prefix and end past both windows.
const CONTEXT_REDACTION_WINDOW: usize = 16 * 1024;

/// The prefix of `line` that is redacted for display: the whole line up to
/// `limit` bytes, otherwise cut just after the last separator (whitespace,
/// quote, or JSON/JS punctuation) inside the first `limit` bytes, so the cut
/// does not split a token such as a key, JWT, or email address. `None` when
/// the second half of that span holds no separator.
fn context_window(line: &str, limit: usize) -> Option<&str> {
    if line.len() <= limit {
        return Some(line);
    }
    let window = &line.as_bytes()[..limit];
    let cut = window.iter().rposition(|b| {
        b.is_ascii_whitespace()
            || matches!(
                b,
                b'"' | b'\''
                    | b'`'
                    | b','
                    | b';'
                    | b'('
                    | b')'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'<'
                    | b'>'
            )
    })?;
    // Separators are ASCII, so `cut + 1` is a char boundary.
    (cut >= limit / 2).then(|| &line[..=cut])
}

/// Shown in place of a context line too long to redact for display.
const LONG_LINE_PLACEHOLDER: &str = "[REDACTED: long line]";

fn sanitized_context(
    content: &str,
    line_1based: usize,
    guard: Option<&ContextGuard>,
    cfg: &RuleEngineConfig,
    custom_rules: &[CompiledCustomRule],
) -> (Vec<String>, Vec<String>) {
    let Some(guard) = guard else {
        return (vec![], vec![]);
    };
    let (before, after) = context_lines(content, guard, line_1based, 1);
    let sanitize = |lines: ContextLines<'_>| -> Vec<String> {
        lines
            .into_iter()
            .map(|(line_start, line)| {
                // Display keeps only the first DISPLAY_LINE_CHARS characters,
                // so a minified multi-megabyte line is redacted over a
                // bounded prefix instead of in full for every finding.
                let render = |limit: usize| -> Option<String> {
                    let window = context_window(line, limit)?;
                    let guarded = guard.redact_line(line_start, window);
                    let redacted = redact_line_untruncated(&guarded, cfg);
                    Some(truncate_for_display(
                        crate::custom_rules::redact_line_for_display(&redacted, custom_rules),
                    ))
                };
                let wide = 2 * CONTEXT_REDACTION_WINDOW;
                if line.len() <= wide {
                    // Short enough to redact in full.
                    return render(wide).unwrap_or_else(|| LONG_LINE_PLACEHOLDER.into());
                }
                // A value cut in two at a window's end no longer matches its
                // rule. If the display reached it, doubling the window would
                // redact it and change the display; only a display that both
                // windows agree on is shown.
                match (render(CONTEXT_REDACTION_WINDOW), render(wide)) {
                    (Some(narrow), Some(wider)) if narrow == wider => narrow,
                    _ => LONG_LINE_PLACEHOLDER.to_string(),
                }
            })
            .collect()
    };
    (sanitize(before), sanitize(after))
}

#[derive(Debug, Deserialize)]
pub struct ScanJsonReport {
    pub version: u32,
    pub scanned_paths: Vec<String>,
    pub findings: Vec<Finding>,
    pub summary: ScanSummary,
    pub exit_threshold: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_path: Option<String>,
    pub suppressed: u64,
    pub deduplicated: u64,
    pub color_mode: String,
    #[serde(default)]
    pub table_diagnostics: Vec<TableDiagnostic>,
    /// The tables of a `--table` scan.
    #[serde(default)]
    pub tables: Option<Vec<TableReport>>,
}

impl Serialize for ScanJsonReport {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut len = 8;
        if self.policy_path.is_some() {
            len += 1;
        }
        if !self.table_diagnostics.is_empty() {
            len += 1;
        }
        if self.tables.is_some() {
            len += 1;
        }
        let mut state = serializer.serialize_struct("ScanJsonReport", len)?;
        state.serialize_field("version", &self.version)?;
        state.serialize_field("scanned_paths", &self.scanned_paths)?;
        state.serialize_field("findings", &ReportFindings(&self.findings))?;
        state.serialize_field("summary", &self.summary)?;
        state.serialize_field("exit_threshold", &self.exit_threshold)?;
        if let Some(policy_path) = &self.policy_path {
            state.serialize_field("policy_path", policy_path)?;
        }
        state.serialize_field("suppressed", &self.suppressed)?;
        state.serialize_field("deduplicated", &self.deduplicated)?;
        state.serialize_field("color_mode", &self.color_mode)?;
        if !self.table_diagnostics.is_empty() {
            state.serialize_field("table_diagnostics", &self.table_diagnostics)?;
        }
        if let Some(tables) = &self.tables {
            state.serialize_field("tables", tables)?;
        }
        state.end()
    }
}

struct ReportFindings<'a>(&'a [Finding]);

impl Serialize for ReportFindings<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for finding in self.0 {
            seq.serialize_element(&ReportFinding(finding))?;
        }
        seq.end()
    }
}

struct ReportFinding<'a>(&'a Finding);

impl Serialize for ReportFinding<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let finding = self.0;
        let mut len = 9;
        if finding.value_hash.is_some() {
            len += 1;
        }
        if !finding.context_before.is_empty() {
            len += 1;
        }
        if !finding.context_after.is_empty() {
            len += 1;
        }
        let table = &finding.table;
        len += usize::from(table.location.is_some())
            + usize::from(table.location_count.is_some())
            + usize::from(!table.additional_locations.is_empty())
            + usize::from(table.locations_truncated)
            + usize::from(table.unreferenced)
            + usize::from(table.engine.is_some())
            + usize::from(table.classified_by.is_some());
        let mut state = serializer.serialize_struct("Finding", len)?;
        state.serialize_field("rule_id", &finding.rule_id)?;
        state.serialize_field("severity", &finding.severity)?;
        state.serialize_field("kind", &finding.kind)?;
        state.serialize_field("file", &finding.file)?;
        state.serialize_field("line", &finding.line)?;
        state.serialize_field("column", &finding.column)?;
        state.serialize_field("message", &finding.message)?;
        state.serialize_field("redacted_value", &finding.redacted_value)?;
        if let Some(value_hash) = &finding.value_hash {
            state.serialize_field("value_hash", value_hash)?;
        }
        state.serialize_field("confidence", &finding.confidence)?;
        if !finding.context_before.is_empty() {
            state.serialize_field("context_before", &finding.context_before)?;
        }
        if !finding.context_after.is_empty() {
            state.serialize_field("context_after", &finding.context_after)?;
        }
        if let Some(location) = &table.location {
            state.serialize_field("location", location)?;
        }
        if let Some(count) = &table.location_count {
            state.serialize_field("location_count", count)?;
        }
        if !table.additional_locations.is_empty() {
            state.serialize_field("additional_locations", &table.additional_locations)?;
        }
        if table.locations_truncated {
            state.serialize_field("locations_truncated", &true)?;
        }
        if table.unreferenced {
            state.serialize_field("unreferenced", &true)?;
        }
        if let Some(engine) = &table.engine {
            state.serialize_field("engine", engine)?;
        }
        if let Some(classified_by) = &table.classified_by {
            state.serialize_field("classified_by", classified_by)?;
        }
        state.end()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total: usize,
    pub by_severity: std::collections::BTreeMap<String, usize>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use shk_rules::RuleEngineConfig;

    #[test]
    fn context_of_a_huge_line_is_redacted_and_truncated() {
        let cfg = RuleEngineConfig::default();
        // not real credential or personal data: synthetic detector fixture value only
        let neighbour = format!(
            "{} user@secret.com {}",
            "a;".repeat(50),
            "b;".repeat(500_000)
        );
        let content = format!("{neighbour}\nowner admin@example.com\n{neighbour}\n");
        let m = shk_rules::scan_content(&content, "x.js", &cfg)
            .into_iter()
            .find(|x| x.rule_id == "pii.email" && x.line == 2)
            .expect("email match on line 2");
        let f = Finding::from_rule_match("x.js", &m, true, &content, &cfg);
        for line in f.context_before.iter().chain(&f.context_after) {
            assert!(!line.contains("secret.com"), "{line}");
            assert!(line.contains("[REDACTED]"), "{line}");
            assert!(line.ends_with('…'), "{line}");
            assert!(line.chars().count() <= 201, "{}", line.len());
        }
    }

    #[test]
    fn cut_context_line_never_shows_a_value_split_by_the_window() {
        let cfg = RuleEngineConfig::default();
        // not real credential: synthetic detector fixture values only. A long
        // JWT collapses to [REDACTED], which would pull an OpenAI-style key
        // cut in two by the window into the displayed prefix.
        let jwt_head = format!("eyJ{}.{}.", "a".repeat(30), "b".repeat(30));
        let key = format!("sk-proj-{}", "abcdefghijklmnopqrstuvwxyz0123456789");
        let tail_len = CONTEXT_REDACTION_WINDOW - jwt_head.len() - 1 - 10;
        let neighbour = format!(
            "{jwt_head}{} {key} {}",
            "c".repeat(tail_len),
            "d;".repeat(20_000)
        );
        assert!(neighbour.find("sk-proj-").unwrap() + key.len() > CONTEXT_REDACTION_WINDOW);
        let content = format!("{neighbour}\nowner admin@example.com\n");
        let m = shk_rules::scan_content(&content, "x.js", &cfg)
            .into_iter()
            .find(|x| x.rule_id == "pii.email" && x.line == 2)
            .expect("email match on line 2");
        let f = Finding::from_rule_match("x.js", &m, true, &content, &cfg);
        assert_eq!(f.context_before, vec!["[REDACTED: long line]".to_string()]);
    }

    #[test]
    fn match_reaching_past_both_windows_is_redacted_in_context() {
        let cfg = RuleEngineConfig::default();
        // not real credential: synthetic detector fixture values only. The
        // URL only matches once its `@host` is seen, past both windows.
        let password = "p4ssw0rdchunk,".repeat(3 * CONTEXT_REDACTION_WINDOW / 14);
        // The scheme is passed in so this source line is not itself a match.
        let url = format!("{}://admin:{password}@db.example.com:5432/app", "postgres");
        assert!(url.len() > 2 * CONTEXT_REDACTION_WINDOW);
        let content = format!("{url}\nowner admin@example.com\n");
        let matches = shk_rules::scan_content(&content, "x.js", &cfg);
        assert!(
            matches
                .iter()
                .any(|m| m.rule_id == "secret.database_url" && m.line == 1),
            "the long URL must be detected"
        );
        let mut guard = ContextGuard::for_content(&content);
        for m in &matches {
            guard.add_match(&content, m.line, m.column, &m.matched_text);
        }
        let email = matches
            .iter()
            .find(|m| m.rule_id == "pii.email" && m.line == 2)
            .expect("email match on line 2");
        let f = Finding::from_rule_match_with_custom_context(
            "x.js",
            email,
            Some(&guard),
            &content,
            &cfg,
            &[],
        );
        assert_eq!(f.context_before.len(), 1);
        assert!(
            !f.context_before[0].contains("p4ssw0rd"),
            "{}",
            f.context_before[0]
        );
        assert!(f.context_before[0].contains("[REDACTED]"));
    }

    #[test]
    fn context_window_cuts_after_a_separator_or_gives_up() {
        let w = CONTEXT_REDACTION_WINDOW;
        assert_eq!(context_window("short", w), Some("short"));
        // No separator at all: the line is not shown.
        assert_eq!(context_window(&"é".repeat(w), w), None);
        let line = format!("{}, {}", "a".repeat(10_000), "b".repeat(20_000));
        assert_eq!(context_window(&line, w), Some(&line[..=10_001]));
        // A separator only in the first half of the window is too early.
        let line = format!("{}, {}", "a".repeat(100), "b".repeat(20_000));
        assert_eq!(context_window(&line, w), None);
    }

    #[test]
    fn context_never_leaks_raw_email() {
        let cfg = RuleEngineConfig::default();
        // not real credential or personal data: synthetic detector fixture value only
        let content = "line0 ok\nline1 user@secret.com\nline2 tail\n";
        let m = shk_rules::scan_content(content, "x.txt", &cfg)
            .into_iter()
            .find(|x| x.rule_id == "pii.email")
            .expect("email match");
        let f = Finding::from_rule_match("x.txt", &m, true, content, &cfg);
        let blob = format!("{:?}{:?}", f.context_before, f.context_after);
        assert!(!blob.contains("secret.com"));
    }

    #[test]
    fn context_never_leaks_private_key_block_body() {
        let cfg = RuleEngineConfig::default();
        let dashes = "-".repeat(5);
        let label = ["RSA", "PRIVATE", "KEY"].join(" ");
        let body = "Q1w2".repeat(12);
        let footer = format!("{dashes}END {label}{dashes}");
        // not real credential or personal data: synthetic detector fixture value only
        let content =
            format!("{dashes}BEGIN {label}{dashes}\n{body}\n{footer}\nowner user@example.com\n");
        let matches = shk_rules::scan_content(&content, "x.txt", &cfg);
        let header = matches
            .iter()
            .find(|m| m.rule_id == "secret.private_key_block")
            .expect("private key header match");
        let f = Finding::from_rule_match("x.txt", header, true, &content, &cfg);
        assert_eq!(f.context_after.len(), 1);
        assert!(!f.context_after[0].contains(&body), "{:?}", f.context_after);

        let email = matches
            .iter()
            .find(|m| m.rule_id == "pii.email")
            .expect("email match");
        let f = Finding::from_rule_match("x.txt", email, true, &content, &cfg);
        assert_eq!(f.context_before, vec!["[REDACTED]".to_string()]);
    }
}
