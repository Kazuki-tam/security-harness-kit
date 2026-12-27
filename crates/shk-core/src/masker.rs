use crate::custom_rules;
use crate::policy::{Policy, Severity};
use crate::scanner::matches_hidden_by_cp932;
use crate::table::decode::{self, DecodedText, TextEncoding};
use anyhow::{Result, bail};
use serde::Serialize;
use shk_rules::{RuleEngineConfig, scan_content};
use std::collections::HashMap;
use std::ops::Range;
use zeroize::Zeroize;

#[derive(Debug, Serialize)]
pub struct MaskJsonOutput {
    pub masked_content: String,
    pub findings: Vec<crate::finding::Finding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskRedaction {
    FullLine,
    Match,
    Partial {
        preserve_prefix: usize,
        preserve_suffix: usize,
    },
}

/// Mask content line-by-line while preserving original line boundaries.
pub fn mask_text(
    content: &str,
    cfg: &RuleEngineConfig,
    rel_path: &str,
    redaction: MaskRedaction,
) -> (String, Vec<crate::finding::Finding>) {
    mask_text_with_custom(
        content,
        cfg,
        &[],
        rel_path,
        redaction,
        Severity::Info,
        &[],
        &keep_every_match,
    )
}

/// Decides whether a match is masked: `(rule_id, line, matched_text)`, with
/// `line` counted from 1 in the whole content. A match it rejects is left in
/// place and not reported.
type KeepMatch<'a> = dyn Fn(&str, usize, &str) -> bool + 'a;

fn keep_every_match(_: &str, _: usize, _: &str) -> bool {
    true
}

/// `hidden` holds places in `content` that are masked whatever the rules find.
#[allow(clippy::too_many_arguments)]
fn mask_text_with_custom(
    content: &str,
    cfg: &RuleEngineConfig,
    custom: &[custom_rules::CompiledCustomRule],
    rel_path: &str,
    redaction: MaskRedaction,
    min_severity: Severity,
    hidden: &[Range<usize>],
    keep: &KeepMatch<'_>,
) -> (String, Vec<crate::finding::Finding>) {
    let mut findings = Vec::new();
    let mut out = String::with_capacity(content.len());
    // A leading byte order mark is kept in the output but must not sit in
    // front of the first line, where it hides the line from anchored rules.
    let content = match content.strip_prefix(BYTE_ORDER_MARK) {
        Some(rest) => {
            out.push(BYTE_ORDER_MARK);
            rest
        }
        None => content,
    };
    // Rules run per line, so only the header line of a private key block
    // matches. The body and footer are masked through these block ranges.
    let key_blocks = if cfg.secrets {
        shk_rules::private_key_block_ranges(content)
    } else {
        Vec::new()
    };
    let mut line_start = 0;
    // Preserve each line's original terminator (LF vs CRLF) so masking never
    // rewrites line endings on lines without findings.
    for (i, raw_line) in content.split_inclusive('\n').enumerate() {
        let (line, ending) = if let Some(stripped) = raw_line.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = raw_line.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (raw_line, "")
        };
        let mut block_spans = spans_within_line(&key_blocks, line_start, line.len());
        block_spans.extend(spans_within_line(hidden, line_start, line.len()));
        line_start += raw_line.len();
        let mut ms = scan_content(line, rel_path, cfg);
        for m in &mut ms {
            m.line = i + 1;
        }
        ms.retain_mut(|m| {
            let kept = Severity::from(m.severity).meets_threshold(min_severity)
                && keep(m.rule_id, m.line, &m.matched_text);
            if !kept {
                m.matched_text.zeroize();
            }
            kept
        });
        let mut custom_ms = custom_rules::scan_content(line, custom);
        for m in &mut custom_ms {
            m.line = i + 1;
        }
        custom_ms.retain_mut(|m| {
            let kept = m.severity.meets_threshold(min_severity)
                && keep(&m.rule_id, m.line, &m.matched_text);
            if !kept {
                m.matched_text.zeroize();
            }
            kept
        });
        if ms.is_empty() && custom_ms.is_empty() && block_spans.is_empty() {
            out.push_str(line);
        } else {
            for m in &ms {
                findings.push(
                    crate::finding::Finding::from_rule_match_with_custom_context(
                        rel_path, m, None, line, cfg, custom,
                    ),
                );
            }
            for m in &custom_ms {
                findings.push(crate::finding::Finding::from_custom_match(
                    rel_path, m, None, line, cfg, custom,
                ));
            }
            let values = ms
                .iter()
                .map(|m| m.matched_text.clone())
                .chain(custom_ms.iter().map(|m| m.matched_text.clone()))
                .collect();
            match redaction {
                MaskRedaction::FullLine => out.push_str("[REDACTED_LINE]"),
                MaskRedaction::Match => {
                    out.push_str(&mask_line_values(line, values, &block_spans, |_| {
                        "[REDACTED]".into()
                    }))
                }
                MaskRedaction::Partial {
                    preserve_prefix,
                    preserve_suffix,
                } => out.push_str(&mask_line_values(line, values, &block_spans, |value| {
                    partial_value(value, preserve_prefix, preserve_suffix)
                })),
            }
            for m in &mut ms {
                m.matched_text.zeroize();
            }
            for m in &mut custom_ms {
                m.matched_text.zeroize();
            }
        }
        out.push_str(ending);
    }
    mask_remaining_matches(
        &mut out,
        &mut findings,
        cfg,
        custom,
        rel_path,
        &redaction,
        min_severity,
        keep,
    );
    (out, findings)
}

/// Masks what a scan of the whole text still finds in it.
///
/// The pass above works line by line. A scan does not: a rule may match a key
/// name on one line and its value on the next, or decide by a keyword
/// elsewhere in the file whether to run at all. Without this pass such a
/// value is reported by `shk scan` and left in place by `shk mask`.
///
/// The matched text is replaced by a marker on each line it spans, without
/// the whitespace and line breaks at its ends, so the line count does not
/// change. In full-line mode every line the match touches becomes a
/// `[REDACTED_LINE]`. Partial redaction keeps nothing of such a value.
#[allow(clippy::too_many_arguments)]
fn mask_remaining_matches(
    out: &mut String,
    findings: &mut Vec<crate::finding::Finding>,
    cfg: &RuleEngineConfig,
    custom: &[custom_rules::CompiledCustomRule],
    rel_path: &str,
    redaction: &MaskRedaction,
    min_severity: Severity,
    keep: &KeepMatch<'_>,
) {
    // A marker does not match again, so one pass is normally all there is;
    // the bound is for matches that overlap each other. Masking keeps the
    // line count, so match lines are lines of the original content.
    for _ in 0..4 {
        let mut matches = scan_content(out, rel_path, cfg);
        matches.retain_mut(|m| {
            let kept = Severity::from(m.severity).meets_threshold(min_severity)
                && keep(m.rule_id, m.line, &m.matched_text);
            if !kept {
                m.matched_text.zeroize();
            }
            kept
        });
        let mut custom_matches = custom_rules::scan_content(out, custom);
        custom_matches.retain_mut(|m| {
            let kept = m.severity.meets_threshold(min_severity)
                && keep(&m.rule_id, m.line, &m.matched_text);
            if !kept {
                m.matched_text.zeroize();
            }
            kept
        });
        if matches.is_empty() && custom_matches.is_empty() {
            return;
        }

        let line_starts: Vec<usize> = std::iter::once(0)
            .chain(out.match_indices('\n').map(|(index, _)| index + 1))
            .collect();
        // Where the text of a match starts: at its line and column (counted
        // in characters), or wherever else it occurs if that is not it.
        let locate = |line: usize, column: usize, text: &str| {
            let start = line_starts
                .get(line.wrapping_sub(1))
                .and_then(|line_start| {
                    let rest = &out[*line_start..];
                    rest.char_indices()
                        .nth(column.saturating_sub(1))
                        .map(|(offset, _)| line_start + offset)
                });
            start
                .filter(|start| out[*start..].starts_with(text))
                .or_else(|| out.find(text))
        };
        let mut ranges = Vec::new();
        let mut cover = |line: usize, column: usize, text: &str| {
            let core = text.trim();
            if core.is_empty() {
                return;
            }
            if let Some(start) = locate(line, column, text) {
                let start = start + (text.len() - text.trim_start().len());
                ranges.push(start..start + core.len());
            }
        };
        for m in &matches {
            cover(m.line, m.column, &m.matched_text);
        }
        for m in &custom_matches {
            cover(m.line, m.column, &m.matched_text);
        }
        if ranges.is_empty() {
            return;
        }
        for m in &matches {
            findings.push(
                crate::finding::Finding::from_rule_match_with_custom_context(
                    rel_path, m, None, "", cfg, custom,
                ),
            );
        }
        for m in &custom_matches {
            findings.push(crate::finding::Finding::from_custom_match(
                rel_path, m, None, "", cfg, custom,
            ));
        }
        for m in &mut matches {
            m.matched_text.zeroize();
        }
        for m in &mut custom_matches {
            m.matched_text.zeroize();
        }

        let full_lines = matches!(redaction, MaskRedaction::FullLine);
        if full_lines {
            // Widen each range to the lines it touches, line endings left out.
            for range in &mut ranges {
                range.start = out[..range.start].rfind('\n').map_or(0, |index| index + 1);
                let line_end = out[range.end..]
                    .find('\n')
                    .map_or(out.len(), |index| range.end + index);
                range.end = if out[..line_end].ends_with('\r') {
                    line_end - 1
                } else {
                    line_end
                };
            }
        }
        ranges.sort_by_key(|range| (range.start, std::cmp::Reverse(range.end)));
        let mut masked = String::with_capacity(out.len());
        let mut copied = 0;
        for range in ranges {
            if range.end <= copied {
                continue;
            }
            let start = range.start.max(copied);
            masked.push_str(&out[copied..start]);
            // One marker per line the match spans, each line keeping its
            // indentation and its own ending, so the line count is unchanged.
            for line in out[start..range.end].split_inclusive('\n') {
                let content = line.trim_end_matches(['\r', '\n']);
                let text = content.trim_start();
                if full_lines {
                    masked.push_str("[REDACTED_LINE]");
                } else if !text.is_empty() {
                    masked.push_str(&content[..content.len() - text.len()]);
                    masked.push_str("[REDACTED]");
                }
                masked.push_str(&line[content.len()..]);
            }
            copied = range.end;
        }
        masked.push_str(&out[copied..]);
        std::mem::swap(out, &mut masked);
        masked.zeroize();
    }
}

const BYTE_ORDER_MARK: char = '\u{feff}';

/// Parts of `ranges` (byte offsets into the whole content) that fall inside
/// the line starting at `line_start`, as offsets into that line.
fn spans_within_line(
    ranges: &[std::ops::Range<usize>],
    line_start: usize,
    line_len: usize,
) -> Vec<(usize, usize)> {
    let line_end = line_start + line_len;
    ranges
        .iter()
        .filter_map(|range| {
            let start = range.start.max(line_start);
            let end = range.end.min(line_end);
            (start < end).then(|| (start - line_start, end - line_start))
        })
        .collect()
}

#[cfg(test)]
fn mask_line_partial(
    line: &str,
    matches: Vec<String>,
    preserve_prefix: usize,
    preserve_suffix: usize,
) -> String {
    mask_line_values(line, matches, &[], |value| {
        partial_value(value, preserve_prefix, preserve_suffix)
    })
}

#[cfg(test)]
fn mask_line_match(line: &str, matches: Vec<String>) -> String {
    mask_line_values(line, matches, &[], |_| "[REDACTED]".into())
}

/// Replace every occurrence of the matched values in `line`. Overlapping
/// occurrences are merged into one span, so the tail of a partially
/// overlapping match is never left behind. `forced_spans` are always replaced
/// with the full placeholder, whatever `replacement_for` would preserve.
fn mask_line_values(
    line: &str,
    matches: Vec<String>,
    forced_spans: &[(usize, usize)],
    mut replacement_for: impl FnMut(&str) -> String,
) -> String {
    let mut values = matches;
    values.sort();
    values.dedup();

    let mut spans: Vec<(usize, usize, bool)> = forced_spans
        .iter()
        .map(|&(start, end)| (start, end, true))
        .collect();
    for value in &values {
        if value.is_empty() {
            continue;
        }
        for (start, _) in line.match_indices(value.as_str()) {
            spans.push((start, start + value.len(), false));
        }
    }
    for value in &mut values {
        value.zeroize();
    }
    spans.sort_by_key(|&(start, end, _)| (start, std::cmp::Reverse(end)));

    let mut merged: Vec<(usize, usize, bool)> = Vec::with_capacity(spans.len());
    for (start, end, forced) in spans {
        match merged.last_mut() {
            Some(last) if start < last.1 => {
                last.1 = last.1.max(end);
                last.2 |= forced;
            }
            _ => merged.push((start, end, forced)),
        }
    }

    let mut masked = String::with_capacity(line.len());
    let mut cursor = 0;
    for (start, end, forced) in merged {
        masked.push_str(&line[cursor..start]);
        if forced {
            masked.push_str("[REDACTED]");
        } else {
            masked.push_str(&replacement_for(&line[start..end]));
        }
        cursor = end;
    }
    masked.push_str(&line[cursor..]);
    masked
}

fn partial_value(value: &str, preserve_prefix: usize, preserve_suffix: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    // Never more than half of a value is kept: with a short value (a phone
    // number, a PIN) or large settings, what is kept would be most of it.
    let kept = preserve_prefix.saturating_add(preserve_suffix);
    if kept.saturating_mul(2) > chars.len() {
        return "[REDACTED]".into();
    }

    let prefix: String = chars.iter().take(preserve_prefix).collect();
    let suffix: String = chars
        .iter()
        .skip(chars.len().saturating_sub(preserve_suffix))
        .collect();
    format!("{prefix}[REDACTED]{suffix}")
}

pub fn mask_from_policy(
    content: &str,
    policy: &Policy,
    rel_path: &str,
) -> Result<(String, Vec<crate::finding::Finding>)> {
    let settings = MaskSettings::from_policy(policy)?;
    Ok(settings.mask(content, rel_path, &[]))
}

/// [`mask_from_policy`] for text decoded from a file. When the encoding was
/// guessed as CP932, it also masks and reports what only the text read as
/// broken UTF-8 shows, as `shk scan` does: a stray byte in front of a key
/// takes the key's first letter with it, and the rest is no longer a match.
pub fn mask_decoded_from_policy(
    decoded: &DecodedText,
    policy: &Policy,
    rel_path: &str,
) -> Result<(String, Vec<crate::finding::Finding>)> {
    let settings = MaskSettings::from_policy(policy)?;
    let (hidden, mut hidden_findings) = match &decoded.source {
        Some(source) if decoded.encoding == TextEncoding::Cp932 => {
            find_hidden_by_cp932(source, &decoded.text, &settings, rel_path)
        }
        _ => Default::default(),
    };
    let (masked, mut findings) = settings.mask(&decoded.text, rel_path, &hidden);
    findings.append(&mut hidden_findings);
    Ok((masked, findings))
}

/// Places in `text`, read from `source` as CP932, of the matches that reading
/// hides, and a finding for each match.
fn find_hidden_by_cp932(
    source: &[u8],
    text: &str,
    settings: &MaskSettings,
    rel_path: &str,
) -> (Vec<Range<usize>>, Vec<crate::finding::Finding>) {
    let MaskSettings { cfg, custom, .. } = settings;
    let mut view = decode::utf8_view(source);
    let hidden = matches_hidden_by_cp932(&view, text, rel_path, cfg, custom);
    // Line and column in the view: where the match lies in `source`.
    let hidden: HashMap<(&str, usize, usize), &Range<usize>> = hidden
        .iter()
        .map(|m| ((m.rule_id.as_str(), m.line, m.column), &m.bytes))
        .collect();
    let mut ranges = Vec::new();
    let mut findings = Vec::new();
    if !hidden.is_empty() {
        let places = Cp932Places::new(text);
        for mut m in scan_content(&view, rel_path, cfg) {
            if Severity::from(m.severity).meets_threshold(settings.min_severity)
                && let Some(bytes) = hidden.get(&(m.rule_id, m.line, m.column))
            {
                let (range, column) = places.locate(bytes);
                m.column = column;
                ranges.push(range);
                findings.push(
                    crate::finding::Finding::from_rule_match_with_custom_context(
                        rel_path, &m, None, "", cfg, custom,
                    ),
                );
            }
            m.matched_text.zeroize();
        }
        for mut m in custom_rules::scan_content(&view, custom) {
            if m.severity.meets_threshold(settings.min_severity)
                && let Some(bytes) = hidden.get(&(m.rule_id.as_str(), m.line, m.column))
            {
                let (range, column) = places.locate(bytes);
                m.column = column;
                ranges.push(range);
                findings.push(crate::finding::Finding::from_custom_match(
                    rel_path, &m, None, "", cfg, custom,
                ));
            }
            m.matched_text.zeroize();
        }
    }
    view.zeroize();
    (ranges, findings)
}

/// Maps places in the CP932 source of a text to places in the text. Built with
/// one walk, so a file with many matches does not need one walk for each.
struct Cp932Places<'a> {
    text: &'a str,
    /// For every character, the end of its bytes in the source and its start
    /// in the text.
    chars: Vec<(usize, usize)>,
    /// Positions in `chars` where a line starts.
    lines: Vec<usize>,
}

impl<'a> Cp932Places<'a> {
    fn new(text: &'a str) -> Self {
        let mut chars = Vec::new();
        let mut lines = vec![0];
        let mut source_end = 0;
        for (index, ch) in text.char_indices() {
            source_end += decode::cp932_len(ch);
            chars.push((source_end, index));
            if ch == '\n' {
                lines.push(chars.len());
            }
        }
        Self { text, chars, lines }
    }

    /// The part of the text read from `bytes` of the source, and its column
    /// (in characters, from 1). A character read only partly from there
    /// belongs to it. Whitespace at the ends is left out, as in every mask.
    fn locate(&self, bytes: &Range<usize>) -> (Range<usize>, usize) {
        let index_of = |position: usize| {
            self.chars
                .get(position)
                .map_or(self.text.len(), |&(_, index)| index)
        };
        let first = self.chars.partition_point(|&(end, _)| end <= bytes.start);
        // The first character that ends at or after the end of `bytes` is the
        // last one read from there.
        let last = self.chars.partition_point(|&(end, _)| end < bytes.end);
        let matched = &self.text[index_of(first)..index_of(last + 1)];
        let core = matched.trim_start();
        let start = index_of(first) + (matched.len() - core.len());
        let line = self.lines.partition_point(|&position| position <= first) - 1;
        (
            start..start + core.trim_end().len(),
            first - self.lines[line] + 1,
        )
    }
}

/// `[mask]` and `[rules]` settings of a policy, compiled once.
struct MaskSettings {
    min_severity: Severity,
    cfg: RuleEngineConfig,
    custom: Vec<custom_rules::CompiledCustomRule>,
    redaction: MaskRedaction,
}

impl MaskSettings {
    fn mask(
        &self,
        content: &str,
        rel_path: &str,
        hidden: &[Range<usize>],
    ) -> (String, Vec<crate::finding::Finding>) {
        mask_text_with_custom(
            content,
            &self.cfg,
            &self.custom,
            rel_path,
            self.redaction,
            self.min_severity,
            hidden,
            &keep_every_match,
        )
    }

    fn from_policy(policy: &Policy) -> Result<Self> {
        if !policy.mask.mode.eq_ignore_ascii_case("strict") {
            bail!(
                "unsupported mask.mode `{}` (supported: strict)",
                policy.mask.mode
            );
        }
        let min_severity = policy.mask_min_severity()?;
        let cfg = policy.rule_engine_config();
        let custom = custom_rules::compile_for_policy(&policy.custom_rules, cfg.internal_terms)?;
        let redaction = match policy.mask.redaction.to_ascii_lowercase().as_str() {
            "full" => MaskRedaction::FullLine,
            "match" => MaskRedaction::Match,
            "partial" => MaskRedaction::Partial {
                preserve_prefix: policy.mask.preserve_prefix,
                preserve_suffix: policy.mask.preserve_suffix,
            },
            other => {
                bail!("unsupported mask.redaction `{other}` (supported: full, match, partial)")
            }
        };
        Ok(Self {
            min_severity,
            cfg,
            custom,
            redaction,
        })
    }
}

/// Masks text an AI tool hook passes to the model, as a hook scan judges it.
///
/// Built once per hook call from the policy, then applied to each text with
/// the path it is scanned under. Unlike [`mask_from_policy`], a match the
/// scan would not report is left in place: one under an `[[allowlist]]`
/// entry for the path, or under an inline `shk-ignore` that `inline_ignores`
/// lets count. `redaction = "partial"` masks the whole value, so no part of a
/// value reaches the model.
pub struct HookMasker {
    settings: MaskSettings,
    allowlist_entries: Vec<crate::policy::AllowlistEntry>,
    allowlist: Vec<crate::suppression::CompiledAllowlist>,
}

impl HookMasker {
    pub fn from_policy(policy: &Policy) -> Result<Self> {
        let mut settings = MaskSettings::from_policy(policy)?;
        if matches!(settings.redaction, MaskRedaction::Partial { .. }) {
            settings.redaction = MaskRedaction::Match;
        }
        Ok(Self {
            settings,
            allowlist_entries: policy.allowlist.clone(),
            allowlist: crate::suppression::compile_allowlist(&policy.allowlist)?,
        })
    }

    pub fn min_severity(&self) -> Severity {
        self.settings.min_severity
    }

    /// Masks `content` scanned under `rel_path` and returns the masked text
    /// with the findings it masked.
    pub fn mask(
        &self,
        content: &str,
        rel_path: &str,
        inline_ignores: crate::scanner::InlineIgnores<'_>,
    ) -> (String, Vec<crate::finding::Finding>) {
        use crate::scanner::InlineIgnores;
        use crate::suppression;

        let body = content.strip_prefix(BYTE_ORDER_MARK).unwrap_or(content);
        let inline = match inline_ignores {
            InlineIgnores::Honored => suppression::parse_inline_suppressions(body),
            InlineIgnores::Ignored => suppression::InlineSuppressions::default(),
            InlineIgnores::OnlyLinesOf(on_disk) => {
                let on_disk = on_disk.strip_prefix(BYTE_ORDER_MARK).unwrap_or(on_disk);
                suppression::parse_inline_suppressions_trusting(body, on_disk)
            }
        };
        let keep = |rule_id: &str, line: usize, text: &str| {
            !inline.is_suppressed(line, rule_id)
                && !suppression::suppressed_by_allowlist(
                    rel_path,
                    rule_id,
                    text,
                    &self.allowlist_entries,
                    &self.allowlist,
                )
        };
        mask_text_with_custom(
            content,
            &self.settings.cfg,
            &self.settings.custom,
            rel_path,
            self.settings.redaction,
            self.settings.min_severity,
            &[],
            &keep,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_leaves_clean_lines() {
        let cfg = RuleEngineConfig::default();
        let (out, hits) = mask_text(
            // not real credential: synthetic detector fixture value only
            "ok line\nsk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
            &cfg,
            "x.txt",
            MaskRedaction::FullLine,
        );
        assert!(out.contains("ok line"));
        assert!(out.contains("[REDACTED_LINE]"));
        assert!(!hits.is_empty());
    }

    /// Masks `bytes` as a file that is read as CP932.
    fn mask_cp932(bytes: &[u8], policy: &Policy) -> (String, Vec<crate::finding::Finding>) {
        let Ok(decoded) = decode::decode_text(bytes.to_vec(), true) else {
            panic!("undecodable");
        };
        assert_eq!(decoded.encoding, TextEncoding::Cp932);
        mask_decoded_from_policy(&decoded, policy, "x.csv").unwrap()
    }

    // not real credential: synthetic detector fixture value only
    const KEY: &str = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";

    /// Rows of CP932 text with a stray lead byte in front of [`KEY`].
    fn stray_byte_rows() -> Vec<u8> {
        let mut bytes = encoding_rs::SHIFT_JIS
            .encode("名前,鍵\r\n山田,")
            .0
            .into_owned();
        bytes.push(0x81);
        bytes.extend_from_slice(KEY.as_bytes());
        bytes.extend_from_slice(&encoding_rs::SHIFT_JIS.encode(",東京\r\n").0);
        bytes
    }

    #[test]
    fn mask_covers_a_key_whose_first_letter_a_stray_byte_took() {
        let (out, hits) = mask_cp932(&stray_byte_rows(), &Policy::default());
        assert_eq!(out, "名前,鍵\r\n山田,[REDACTED],東京\r\n");
        let hit = hits
            .iter()
            .find(|f| f.rule_id.starts_with("secret."))
            .unwrap_or_else(|| panic!("{hits:?}"));
        assert_eq!((hit.line, hit.column), (2, 4));
        // The hash is the one of the whole key, not of what is left of it.
        assert_eq!(
            hit.value_hash.as_deref(),
            Some(crate::suppression::compute_value_hmac(&hit.rule_id, KEY).as_str())
        );
    }

    #[test]
    fn hidden_matches_are_located_in_the_text() {
        // Bytes per character: 1, 2, 1, 2, 1, 1, 1.
        let text = "a名\n鍵 bｱ";
        let places = Cp932Places::new(text);
        let at = |bytes: Range<usize>| {
            let (range, column) = places.locate(&bytes);
            (&text[range], column)
        };
        assert_eq!(at(0..1), ("a", 1));
        // Half of a character is enough, on either side.
        assert_eq!(at(2..3), ("名", 2));
        assert_eq!(at(0..2), ("a名", 1));
        assert_eq!(at(5..8), ("鍵 b", 1));
        assert_eq!(at(3..7), ("鍵", 3));
        assert_eq!(at(8..9), ("ｱ", 4));
    }

    #[test]
    fn hidden_matches_follow_the_mask_settings() {
        let mut policy = Policy::default();
        policy.mask.redaction = "full".into();
        let (out, _) = mask_cp932(&stray_byte_rows(), &policy);
        assert_eq!(out, "名前,鍵\r\n[REDACTED_LINE]\r\n");

        policy.mask.redaction = "partial".into();
        policy.mask.preserve_prefix = 4;
        policy.mask.preserve_suffix = 4;
        let (out, _) = mask_cp932(&stray_byte_rows(), &policy);
        assert_eq!(out, "名前,鍵\r\n山田,[REDACTED],東京\r\n");

        let mut policy = Policy::default();
        policy.rules.secrets = false;
        let (out, hits) = mask_cp932(&stray_byte_rows(), &policy);
        assert!(out.contains("proj-abc") && hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn hidden_custom_matches_are_masked_from_their_severity_up() {
        let mut policy = Policy::default();
        policy.custom_rules.push(crate::policy::CustomRule {
            id: "custom.ticket".into(),
            pattern: "TICKET-[0-9]{4}".into(),
            severity: "medium".into(),
            kind: "secret".into(),
            enabled: true,
            case_insensitive: false,
            message: None,
            confidence: None,
        });
        let bytes = b"\x96\xbc\x91O,\x81TICKET-1234,x\n";
        let (out, hits) = mask_cp932(bytes, &policy);
        assert_eq!(out, "名前,[REDACTED],x\n");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!((hits[0].line, hits[0].column), (1, 4));

        policy.mask.min_severity = "high".into();
        let (out, hits) = mask_cp932(bytes, &policy);
        assert!(out.contains("ICKET-1234") && hits.is_empty(), "{out}");
    }

    #[test]
    fn matches_cp932_shows_are_masked_as_before() {
        let text = "名前,メール\n山田,test.user@example.com\n"; // shk-ignore pii.email
        let policy = Policy::default();
        let (out, hits) = mask_cp932(&encoding_rs::SHIFT_JIS.encode(text).0, &policy);
        let (expected, expected_hits) = mask_from_policy(text, &policy, "x.csv").unwrap();
        assert_eq!(out, expected);
        assert_eq!(hits.len(), expected_hits.len(), "{hits:?}");
    }

    #[test]
    fn mask_schema_honors_trusted_resolvers() {
        // not real credentials: synthetic detector fixture value only
        let line = "DB_PASSWORD=pass(\"actual-password\")\n";
        let (masked, hits) = mask_from_policy(line, &Policy::default(), ".env.schema").unwrap();
        assert!(
            hits.iter()
                .any(|hit| hit.rule_id == "env.sensitive_assignment"),
            "{hits:?}"
        );
        assert!(masked.contains("[REDACTED]"), "{masked}");

        let mut policy = Policy::default();
        // Surrounding whitespace is removed by rule_engine_config.
        policy.rules.trusted_resolvers = vec![" pass ".into()];
        let (kept, hits) = mask_from_policy(line, &policy, ".env.schema").unwrap();
        assert_eq!(kept, line);
        assert!(hits.is_empty(), "{hits:?}");
        // Outside a schema the allowlist does not apply.
        let (masked, hits) = mask_from_policy(line, &policy, ".env").unwrap();
        assert!(
            hits.iter()
                .any(|hit| hit.rule_id == "env.sensitive_assignment"),
            "{hits:?}"
        );
        assert!(masked.contains("[REDACTED]"), "{masked}");
    }

    #[test]
    fn mask_preserves_crlf_line_endings() {
        let cfg = RuleEngineConfig::default();
        let (out, hits) = mask_text(
            // not real credential: synthetic detector fixture value only
            "clean one\r\nsk-proj-abcdefghijklmnopqrstuvwxyz0123456789\r\nclean two\r\n",
            &cfg,
            "x.txt",
            MaskRedaction::FullLine,
        );
        assert_eq!(out, "clean one\r\n[REDACTED_LINE]\r\nclean two\r\n");
        assert!(!hits.is_empty());
    }

    #[test]
    fn mask_preserves_missing_trailing_newline() {
        let cfg = RuleEngineConfig::default();
        let (out, _) = mask_text("no newline at end", &cfg, "x.txt", MaskRedaction::FullLine);
        assert_eq!(out, "no newline at end");
    }

    #[test]
    fn partial_redaction_keeps_at_most_half_of_a_value() {
        // 4 + 4 of 16 characters is half: kept.
        assert_eq!(
            partial_value("0123456789abcdef", 4, 4),
            "0123[REDACTED]cdef"
        );
        // 4 + 4 of 10 would leave two characters hidden: redacted whole.
        assert_eq!(partial_value("0901234567", 4, 4), "[REDACTED]");
        // Settings larger than the value cannot reveal it.
        assert_eq!(partial_value("0123456789abcdef", 100, 0), "[REDACTED]");
        assert_eq!(
            partial_value("0123456789abcdef", usize::MAX, usize::MAX),
            "[REDACTED]"
        );
        assert_eq!(partial_value("0123456789abcdef", 0, 0), "[REDACTED]");
    }

    #[test]
    fn partial_mask_preserves_edges() {
        let cfg = RuleEngineConfig::default();
        let (out, hits) = mask_text(
            // not real credential: synthetic detector fixture value only
            "token sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
            &cfg,
            "x.txt",
            MaskRedaction::Partial {
                preserve_prefix: 4,
                preserve_suffix: 4,
            },
        );
        assert!(!hits.is_empty());
        assert!(out.contains("sk-p[REDACTED]6789"), "{out}");
        assert!(!out.contains("abcdefghijklmnopqrstuvwxyz012345"), "{out}");
    }

    #[test]
    fn match_mask_replaces_only_detected_value() {
        let cfg = RuleEngineConfig::default();
        let (out, hits) = mask_text(
            // not real credential: synthetic detector fixture value only
            "token sk-proj-abcdefghijklmnopqrstuvwxyz0123456789 stays\n",
            &cfg,
            "x.txt",
            MaskRedaction::Match,
        );
        assert!(!hits.is_empty());
        assert_eq!(out, "token [REDACTED] stays\n");
    }

    #[test]
    fn match_mask_does_not_remask_replacement_text() {
        let out = mask_line_match(
            "token secret REDACTED",
            vec!["secret".into(), "REDACTED".into()],
        );
        assert_eq!(out, "token [REDACTED] [REDACTED]");
    }

    #[test]
    fn partial_mask_prefers_longer_overlapping_matches() {
        let out = mask_line_partial(
            "token sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
            vec![
                "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789".into(),
                "sk-p".into(),
            ],
            4,
            4,
        );
        assert_eq!(out, "token sk-p[REDACTED]6789");
    }

    #[test]
    fn mask_findings_keep_original_line_numbers() {
        let cfg = RuleEngineConfig::default();
        let (_out, hits) = mask_text(
            // not real credential: synthetic detector fixture value only
            "clean\nsk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
            &cfg,
            "x.txt",
            MaskRedaction::FullLine,
        );
        let hit = hits
            .iter()
            .find(|f| f.rule_id == "secret.openai_api_key")
            .expect("openai finding");
        assert_eq!(hit.line, 2, "{hits:?}");
    }

    #[test]
    fn mask_from_policy_rejects_unsupported_mode() {
        let mut policy = Policy::default();
        policy.mask.mode = "passthrough".into();
        let err = mask_from_policy("hello@example.com\n", &policy, "<stdin>").unwrap_err();
        assert!(err.to_string().contains("unsupported mask.mode"), "{err:#}");
    }

    #[test]
    fn mask_from_policy_rejects_unsupported_redaction() {
        let mut policy = Policy::default();
        policy.mask.redaction = "line".into();
        let err = mask_from_policy("hello@example.com\n", &policy, "<stdin>").unwrap_err();
        assert!(
            err.to_string().contains("unsupported mask.redaction"),
            "{err:#}"
        );
    }

    #[test]
    fn mask_from_policy_rejects_unsupported_min_severity() {
        let mut policy = Policy::default();
        policy.mask.min_severity = "severe".into();
        let err = mask_from_policy("hello@example.com\n", &policy, "<stdin>").unwrap_err();
        assert!(
            err.to_string().contains("unsupported mask.min_severity"),
            "{err:#}"
        );
    }

    #[test]
    fn mask_from_policy_masks_medium_and_above_by_default() {
        let policy = Policy::default();
        let (out, findings) = mask_from_policy(
            // not real credential: synthetic detector fixture value only
            "contact hello@example.com\ntoken sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n",
            &policy,
            "<stdin>",
        )
        .unwrap();

        assert!(out.contains("contact [REDACTED]"), "{out}");
        assert!(out.contains("token [REDACTED]"), "{out}");
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "secret.openai_api_key"),
            "{findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.rule_id == "pii.email"),
            "{findings:?}"
        );
    }

    #[test]
    fn hook_masker_skips_allowlisted_matches() {
        let mut policy = Policy::default();
        policy.allowlist.push(
            toml::from_str("rule_id = \"pii.email\"\npath = \"docs/**\"\nreason = \"public\"")
                .unwrap(),
        );
        let masker = HookMasker::from_policy(&policy).unwrap();
        // not real credential: synthetic detector fixture value only
        let text = "contact hello@example.com\n";
        let (kept, findings) =
            masker.mask(text, "docs/team.md", crate::scanner::InlineIgnores::Ignored);
        assert_eq!(kept, text);
        assert!(findings.is_empty(), "{findings:?}");
        let (masked, findings) =
            masker.mask(text, "src/team.md", crate::scanner::InlineIgnores::Ignored);
        assert_eq!(masked, "contact [REDACTED]\n");
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn hook_masker_honors_only_trusted_inline_ignores() {
        let masker = HookMasker::from_policy(&Policy::default()).unwrap();
        // not real credential: synthetic detector fixture value only
        let file = "contact hello@example.com # shk-ignore pii.email\n";
        let (kept, _) = masker.mask(
            file,
            "a.txt",
            crate::scanner::InlineIgnores::OnlyLinesOf(file),
        );
        assert_eq!(kept, file);
        // The same marker in text that is not on disk (tool output) does not count.
        let (masked, _) = masker.mask(file, "a.txt", crate::scanner::InlineIgnores::Ignored);
        assert!(masked.starts_with("contact [REDACTED]"), "{masked}");
        let (masked, _) = masker.mask(
            file,
            "a.txt",
            crate::scanner::InlineIgnores::OnlyLinesOf(""),
        );
        assert!(masked.starts_with("contact [REDACTED]"), "{masked}");
    }

    #[test]
    fn hook_masker_masks_whole_values_under_partial_redaction() {
        let mut policy = Policy::default();
        policy.mask.redaction = "partial".into();
        let masker = HookMasker::from_policy(&policy).unwrap();
        // not real credential: synthetic detector fixture value only
        let token = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
        let (masked, _) = masker.mask(
            &format!("token {token}\n"),
            "<hook>",
            crate::scanner::InlineIgnores::Ignored,
        );
        assert_eq!(masked, "token [REDACTED]\n");
        let (partial, _) =
            mask_from_policy(&format!("token {token}\n"), &policy, "<stdin>").unwrap();
        assert_ne!(
            partial, "token [REDACTED]\n",
            "shk mask keeps partial redaction"
        );
    }

    #[test]
    fn mask_from_policy_can_raise_min_severity() {
        let mut policy = Policy::default();
        policy.mask.min_severity = "high".into();

        let (out, findings) = mask_from_policy("contact hello@example.com\n", &policy, "<stdin>")
            .expect("mask with high threshold");

        assert_eq!(out, "contact hello@example.com\n");
        assert!(
            !findings.iter().any(|f| f.rule_id == "pii.email"),
            "{findings:?}"
        );
    }

    #[test]
    fn mask_from_policy_applies_custom_rules() {
        let mut policy = Policy::default();
        policy.rules.internal_terms = true;
        policy.custom_rules.push(crate::policy::CustomRule {
            id: "internal.project_codename".into(),
            pattern: "ProjectNebula".into(),
            severity: "high".into(),
            kind: "internal".into(),
            message: Some("Internal confidential term detected".into()),
            confidence: None,
            case_insensitive: false,
            enabled: true,
        });

        let (out, findings) =
            mask_from_policy("codename ProjectNebula\n", &policy, "<stdin>").unwrap();

        assert_eq!(out, "codename [REDACTED]\n");
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "internal.project_codename"),
            "{findings:?}"
        );
    }

    #[test]
    fn mask_from_policy_skips_internal_custom_rules_by_default() {
        let mut policy = Policy::default();
        policy.custom_rules.push(crate::policy::CustomRule {
            id: "internal.project_codename".into(),
            pattern: "ProjectNebula".into(),
            severity: "high".into(),
            kind: "internal".into(),
            message: None,
            confidence: None,
            case_insensitive: false,
            enabled: true,
        });

        let (out, findings) =
            mask_from_policy("codename ProjectNebula\n", &policy, "<stdin>").unwrap();

        assert_eq!(out, "codename ProjectNebula\n");
        assert!(findings.is_empty(), "{findings:?}");
    }

    /// Synthetic PEM-shaped block assembled at runtime; the body is not key
    /// material.
    fn synthetic_key_block(label: &str, eol: &str, terminated: bool) -> (String, Vec<String>) {
        let dashes = "-".repeat(5);
        let body: Vec<String> = ["Q1w2", "E3r4", "T5y6"]
            .iter()
            .map(|seed| seed.repeat(12))
            .collect();
        let mut block = format!("{dashes}BEGIN {label}{dashes}{eol}");
        for line in &body {
            block.push_str(line);
            block.push_str(eol);
        }
        if terminated {
            block.push_str(&format!("{dashes}END {label}{dashes}{eol}"));
        }
        (block, body)
    }

    const KEY_BLOCK_LABELS: &[&str] = &[
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "DSA PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
    ];

    #[test]
    fn match_mask_redacts_whole_private_key_block() {
        let cfg = RuleEngineConfig::default();
        for label in KEY_BLOCK_LABELS {
            let (block, body) = synthetic_key_block(label, "\n", true);
            let content = format!("before\n{block}after\n");
            let (out, hits) = mask_text(&content, &cfg, "x.txt", MaskRedaction::Match);
            assert!(!hits.is_empty(), "{label}");
            for line in &body {
                assert!(!out.contains(line.as_str()), "{label}: body leaked");
            }
            assert!(!out.contains("END "), "{label}: footer kept: {out}");
            assert!(out.starts_with("before\n"), "{label}: {out}");
            assert!(out.ends_with("after\n"), "{label}: {out}");
            assert_eq!(out.lines().count(), content.lines().count(), "{label}");
        }
    }

    #[test]
    fn full_line_mask_redacts_every_private_key_block_line() {
        let cfg = RuleEngineConfig::default();
        let (block, _) = synthetic_key_block("RSA PRIVATE KEY", "\r\n", true);
        let content = format!("before\r\n{block}after\r\n");
        let (out, _) = mask_text(&content, &cfg, "x.txt", MaskRedaction::FullLine);
        let expected = format!("before\r\n{}after\r\n", "[REDACTED_LINE]\r\n".repeat(5));
        assert_eq!(out, expected);
    }

    #[test]
    fn partial_mask_does_not_preserve_private_key_block_edges() {
        let cfg = RuleEngineConfig::default();
        let (block, body) = synthetic_key_block("EC PRIVATE KEY", "\n", true);
        let (out, _) = mask_text(
            &block,
            &cfg,
            "x.txt",
            MaskRedaction::Partial {
                preserve_prefix: 4,
                preserve_suffix: 4,
            },
        );
        for line in &body {
            assert!(!out.contains(&line[..4]), "{out}");
        }
    }

    #[test]
    fn unterminated_private_key_block_body_is_masked() {
        let cfg = RuleEngineConfig::default();
        let (block, body) = synthetic_key_block("OPENSSH PRIVATE KEY", "\n", false);
        let content = format!("before\n{block}");
        let (out, _) = mask_text(&content, &cfg, "x.txt", MaskRedaction::Match);
        for line in &body {
            assert!(!out.contains(line.as_str()), "{out}");
        }
        assert!(out.starts_with("before\n"), "{out}");
        assert_eq!(out.lines().count(), content.lines().count(), "{out}");

        // Text after the armor body is not part of the key.
        let content = format!("before\n{block}trailing words\n");
        let (out, _) = mask_text(&content, &cfg, "x.txt", MaskRedaction::Match);
        for line in &body {
            assert!(!out.contains(line.as_str()), "{out}");
        }
        assert!(out.ends_with("trailing words\n"), "{out}");
    }

    #[test]
    fn private_key_header_quoted_in_code_does_not_mask_following_code() {
        let cfg = RuleEngineConfig::default();
        let (header, _) = synthetic_key_block("RSA PRIVATE KEY", "\n", false);
        let header = header.lines().next().unwrap();
        let code = "fn main() {\n    let total = add(1, 2);\n}\n";
        let content = format!("const HEADER: &str = \"{header}\";\n{code}");
        for redaction in [MaskRedaction::Match, MaskRedaction::FullLine] {
            let (out, hits) = mask_text(&content, &cfg, "x.rs", redaction);
            assert!(!hits.is_empty());
            assert!(out.ends_with(code), "{out}");
        }
    }

    #[test]
    fn private_key_header_inside_a_sentence_does_not_mask_following_prose() {
        let cfg = RuleEngineConfig::default();
        let (header, _) = synthetic_key_block("PRIVATE KEY", "\n", false);
        let header = header.lines().next().unwrap();
        let prose = "The next paragraph explains rotation.\nIt has two lines.\n";
        let content = format!("Key files start with {header} on line one.\n{prose}");
        let (out, _) = mask_text(&content, &cfg, "notes.md", MaskRedaction::Match);
        assert!(out.starts_with("Key files start with "), "{out}");
        assert!(out.ends_with(prose), "{out}");
    }

    #[test]
    fn private_key_block_is_left_alone_when_secret_rules_are_off() {
        let cfg = RuleEngineConfig {
            secrets: false,
            ..RuleEngineConfig::default()
        };
        let (block, _) = synthetic_key_block("RSA PRIVATE KEY", "\n", true);
        let (out, hits) = mask_text(&block, &cfg, "x.txt", MaskRedaction::Match);
        assert_eq!(out, block);
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn match_mask_merges_partially_overlapping_values() {
        let out = mask_line_match("xxabcdefyy", vec!["abcd".into(), "cdef".into()]);
        assert_eq!(out, "xx[REDACTED]yy");
    }

    #[test]
    fn partial_mask_merges_partially_overlapping_values() {
        let out = mask_line_partial(
            "xx0123456789abcdefyy",
            vec!["0123456789ab".into(), "89abcdef".into()],
            2,
            2,
        );
        assert_eq!(out, "xx01[REDACTED]efyy");
    }

    #[test]
    fn mask_keeps_leading_bom_and_still_masks_first_line() {
        let policy = Policy::default();
        let name = ["API", "TOKEN"].join("_");
        let content = format!("\u{feff}{name}=abcdefghijklmnop1234\nplain\n");
        let (out, hits) = mask_from_policy(&content, &policy, ".env").unwrap();
        assert!(!hits.is_empty());
        assert!(out.starts_with('\u{feff}'), "{out:?}");
        assert!(!out.contains("abcdefghijklmnop1234"), "{out}");
        assert!(out.ends_with("plain\n"), "{out}");
    }

    #[test]
    fn a_value_matched_across_lines_is_masked() {
        let cfg = RuleEngineConfig::default();
        // not real credential: synthetic detector fixture value only
        let value = "0123456789abcdef".repeat(2);
        let value = value.as_str();
        // The value means nothing on its own line: only the key name on the
        // line above makes it a finding.
        let content = format!("datadog_api_key:\n  \"{value}\"\ntail\n");
        assert!(!scan_content(&content, "c.yaml", &cfg).is_empty());
        assert!(scan_content(&format!("  \"{value}\"\n"), "c.yaml", &cfg).is_empty());

        for redaction in [
            MaskRedaction::Match,
            MaskRedaction::FullLine,
            MaskRedaction::Partial {
                preserve_prefix: 4,
                preserve_suffix: 4,
            },
        ] {
            let (masked, findings) = mask_text(&content, &cfg, "c.yaml", redaction);
            assert!(!masked.contains(value), "{masked}");
            assert!(masked.ends_with("tail\n"), "{masked}");
            assert!(!findings.is_empty());
            // Nothing a scan still reports is left in the masked text.
            let left = scan_content(&masked, "c.yaml", &cfg);
            assert!(left.is_empty(), "{left:?}");
            // No lines are joined or lost.
            assert_eq!(masked.lines().count(), content.lines().count(), "{masked}");
        }
    }

    #[test]
    fn a_match_that_ends_in_a_line_break_keeps_the_break() {
        let cfg = RuleEngineConfig::default();
        // A rule that only runs because of a keyword elsewhere in the file,
        // and whose match takes the line break behind the value with it.
        let hex = "0123456789abcdef".repeat(3);
        let value = &hex[..40];
        for ending in ["\n", "\r\n"] {
            let content = format!("ref: {value}{ending}next_line: 1{ending}# sourcegraph{ending}");
            if scan_content(&content, "c.yaml", &cfg).is_empty() {
                // The rule set no longer flags this shape; nothing to pin.
                continue;
            }
            for redaction in [MaskRedaction::Match, MaskRedaction::FullLine] {
                let (masked, _) = mask_text(&content, &cfg, "c.yaml", redaction);
                assert!(!masked.contains(value), "{masked:?}");
                assert_eq!(masked.matches(ending).count(), 3, "{masked:?}");
                assert!(
                    masked.contains(&format!("{ending}next_line: 1{ending}")),
                    "{masked:?}"
                );
            }
        }
    }
}
