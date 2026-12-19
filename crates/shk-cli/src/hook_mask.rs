//! Masking of tool output in post-tool hooks (`[hooks] mask_tool_output`).
//!
//! The output a tool returned is masked where it stands in the hook payload:
//! every string value is masked on its own and keys, types and array order
//! stay as they were, so the replacement has the shape of the original. Files
//! a post hook reads from disk for the scan are never part of what is
//! returned.

use crate::args::AiTool;
use serde_json::{Value, json};
use shk_core::finding::Finding;
use shk_core::masker::HookMasker;
use shk_core::scanner::InlineIgnores;
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Bytes of tool output a post hook masks, the same budget a hook scan
/// spends on payload text. Text past it is replaced by [`OMITTED_TEXT`].
pub const MAX_MASKED_OUTPUT_BYTES: usize = 4096 * 512;

/// Stands in for tool output that was too large to check.
pub const OMITTED_TEXT: &str = "[shk: output too large to check; omitted]";

/// Claude Code built-in tools whose output a `PostToolUse` hook replaces
/// through `updatedToolOutput`, checked with Claude Code 2.1.353 (`Task` is
/// the earlier name of `Agent`). MCP tools (`mcp__*`) are replaced as Claude
/// Code's hook reference documents. Any other tool only gets a warning: a
/// replacement that does not match a tool's output shape can leave Claude
/// with the original output, so a tool is added here only once a replacement
/// has been seen to reach the model.
pub const CLAUDE_REPLACEABLE_TOOLS: &[&str] = &["Bash", "Read", "Grep", "Glob", "Agent", "Task"];

/// Whether a tool's hooks can replace tool output at all, as `shk doctor`
/// reports it.
pub fn tool_can_replace_output(tool: AiTool) -> bool {
    matches!(tool, AiTool::ClaudeCode | AiTool::Codex | AiTool::Copilot)
}

/// The tool name a post payload names, for the tools whose name decides
/// whether the output can be replaced.
fn payload_tool_name(payload: &Value) -> Option<&str> {
    ["tool_name", "toolName"]
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str))
}

/// Whether a Claude Code post payload reports a `Read` call.
pub fn is_claude_read(tool: AiTool, payload: &Value) -> bool {
    tool == AiTool::ClaudeCode && payload_tool_name(payload) == Some("Read")
}

/// The tool output in a post payload that a hook can replace, or `None` when
/// this tool (or this call) gives a hook no way to replace it.
pub fn replaceable_output(tool: AiTool, payload: &Value) -> Option<&Value> {
    match tool {
        AiTool::ClaudeCode => {
            let name = payload_tool_name(payload)?;
            let known = CLAUDE_REPLACEABLE_TOOLS.contains(&name) || name.starts_with("mcp__");
            known.then(|| payload.get("tool_response")).flatten()
        }
        // Copilot CLI replaces the result through `modifiedResult`, which
        // takes the shape of `toolResult`.
        AiTool::Copilot => payload.get("toolResult").filter(|value| value.is_object()),
        // Codex shows the model the reason of a blocking post hook in place
        // of the output.
        AiTool::Codex => payload.get("tool_response"),
        AiTool::Antigravity
        | AiTool::Cursor
        | AiTool::Grok
        | AiTool::Opencode
        | AiTool::Windsurf => None,
    }
}

/// Tool output with its values masked.
pub struct MaskedOutput {
    pub value: Value,
    /// Findings masked, by rule id.
    pub rules: BTreeMap<String, usize>,
    /// Part of the output was past [`MAX_MASKED_OUTPUT_BYTES`] and replaced.
    pub omitted: bool,
    /// Numbers with a finding. A number cannot be masked and stay a number,
    /// so it is left in place and reported.
    pub unmasked_numbers: usize,
    /// Findings of the hook scan below `[mask] min_severity`, which masking
    /// leaves in place. The caller that ran the scan sets it; they are
    /// reported next to what was masked, as the hook reports them when it
    /// masks nothing.
    pub below_threshold: usize,
}

impl MaskedOutput {
    pub fn masked_count(&self) -> usize {
        self.rules.values().sum()
    }

    /// Whether the output differs from what the tool returned.
    pub fn changed(&self) -> bool {
        self.masked_count() > 0 || self.omitted
    }

    /// Whether the hook must replace the output or tell the user and the
    /// model about it. A number with a finding stays in place, so the
    /// output is unchanged, but the notice still has to go out.
    pub fn needs_notice(&self) -> bool {
        self.changed() || self.unmasked_numbers > 0
    }
}

impl Drop for MaskedOutput {
    fn drop(&mut self) {
        zeroize_json(&mut self.value);
    }
}

/// A parsed hook payload whose strings and keys are zeroized when dropped.
pub struct ZeroizingJson(pub Value);

impl Drop for ZeroizingJson {
    fn drop(&mut self) {
        zeroize_json(&mut self.0);
    }
}

/// Zeroizes every string and object key in `value`.
fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        Value::Object(map) => {
            for (mut key, mut item) in std::mem::take(map) {
                key.zeroize();
                zeroize_json(&mut item);
            }
        }
        _ => {}
    }
}

/// Masks every string in `output` under `label`, the path the hook scan
/// scans the output under.
pub fn mask_output(
    output: &Value,
    masker: &HookMasker,
    label: &str,
    inline_ignores: InlineIgnores<'_>,
) -> MaskedOutput {
    let mut lengths = Vec::new();
    text_lengths(output, &mut lengths);
    let (full_length, spent) = full_length_limit(&mut lengths, MAX_MASKED_OUTPUT_BYTES);
    let mut walk = Walk {
        masker,
        label,
        inline_ignores,
        full_length,
        budget: MAX_MASKED_OUTPUT_BYTES - spent,
        rules: BTreeMap::new(),
        omitted: false,
        unmasked_numbers: 0,
    };
    let value = walk.value(output);
    MaskedOutput {
        value,
        rules: walk.rules,
        omitted: walk.omitted,
        unmasked_numbers: walk.unmasked_numbers,
        below_threshold: 0,
    }
}

/// The byte length of every string and object key in `value`.
fn text_lengths(value: &Value, lengths: &mut Vec<usize>) {
    match value {
        Value::String(text) => lengths.push(text.len()),
        Value::Array(items) => items.iter().for_each(|item| text_lengths(item, lengths)),
        Value::Object(map) => {
            for (key, item) in map {
                lengths.push(key.len());
                text_lengths(item, lengths);
            }
        }
        _ => {}
    }
}

/// The longest length at which every text of that length or shorter fits in
/// `budget` together, with the bytes those texts spend. Short texts (field
/// names, types, paths) are then always masked whole, and only the long ones
/// share what is left of the budget and may be cut.
fn full_length_limit(lengths: &mut [usize], budget: usize) -> (usize, usize) {
    lengths.sort_unstable();
    let (mut limit, mut spent, mut start) = (0, 0usize, 0);
    while start < lengths.len() {
        let len = lengths[start];
        let end = start + lengths[start..].partition_point(|&other| other == len);
        let group = len.saturating_mul(end - start);
        if spent.saturating_add(group) > budget {
            break;
        }
        spent += group;
        limit = len;
        start = end;
    }
    (limit, spent)
}

struct Walk<'m, 'a> {
    masker: &'m HookMasker,
    label: &'m str,
    inline_ignores: InlineIgnores<'a>,
    /// Texts this long or shorter are masked whole without spending `budget`.
    full_length: usize,
    budget: usize,
    rules: BTreeMap<String, usize>,
    omitted: bool,
    unmasked_numbers: usize,
}

impl Walk<'_, '_> {
    fn value(&mut self, value: &Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.text(text)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.value(item)).collect())
            }
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (key, item) in map {
                    // Two keys masked to the same marker stay two entries.
                    let mut key = self.text(key);
                    if out.contains_key(&key) {
                        let base = std::mem::take(&mut key);
                        key = (2..)
                            .map(|n| format!("{base} #{n}"))
                            .find(|candidate| !out.contains_key(candidate))
                            .unwrap_or_default();
                    }
                    let item = self.value(item);
                    out.insert(key, item);
                }
                Value::Object(out)
            }
            Value::Number(number) => {
                let text = number.to_string();
                let (mut masked, findings) =
                    self.masker.mask(&text, self.label, self.inline_ignores);
                masked.zeroize();
                if !findings.is_empty() {
                    self.unmasked_numbers += 1;
                }
                value.clone()
            }
            other => other.clone(),
        }
    }

    fn text(&mut self, text: &str) -> String {
        if text.len() <= self.full_length {
            return self.mask(text);
        }
        if text.len() <= self.budget {
            self.budget -= text.len();
            return self.mask(text);
        }
        // What fits is masked up to the last whole line, so a value is never
        // cut in two and half of it passed on.
        let fits = &text[..text.floor_char_boundary(self.budget)];
        let head = fits.rfind('\n').map_or("", |end| &fits[..=end]);
        self.budget = 0;
        self.omitted = true;
        let mut out = self.mask(head);
        out.push_str(OMITTED_TEXT);
        out
    }

    fn mask(&mut self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let (masked, findings) = self.masker.mask(text, self.label, self.inline_ignores);
        if findings.is_empty() {
            let mut masked = masked;
            masked.zeroize();
            return text.to_string();
        }
        count_rules(&mut self.rules, &findings);
        masked
    }
}

fn count_rules(rules: &mut BTreeMap<String, usize>, findings: &[Finding]) {
    for finding in findings {
        *rules.entry(finding.rule_id.clone()).or_default() += 1;
    }
}

/// `pii.email x2, secret.aws_key` for a list of rule counts.
fn rule_summary(rules: &BTreeMap<String, usize>) -> String {
    rules
        .iter()
        .map(|(rule, count)| {
            if *count == 1 {
                rule.clone()
            } else {
                format!("{rule} x{count}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The note shown to the user when output was masked.
pub fn masked_user_message(masked: &MaskedOutput) -> String {
    let mut message = if masked.masked_count() > 0 {
        format!(
            "shk: masked {} value(s) in tool output",
            masked.masked_count()
        )
    } else {
        String::from("shk: tool output checked")
    };
    if !masked.rules.is_empty() {
        message.push_str(&format!(" ({})", rule_summary(&masked.rules)));
    }
    if masked.omitted {
        message.push_str("; part of the output was too large to check and was omitted");
    }
    if masked.unmasked_numbers > 0 {
        message.push_str(&format!(
            "; {} number(s) with a finding could not be masked",
            masked.unmasked_numbers
        ));
    }
    if masked.below_threshold > 0 {
        message.push_str(&format!(
            "; {} finding(s) below the masking threshold left in place - review before using",
            masked.below_threshold
        ));
    }
    message
}

/// The note added to the model's context next to the masked output.
pub fn masked_model_notice(masked: &MaskedOutput) -> String {
    let mut notice = String::new();
    if masked.masked_count() > 0 {
        notice.push_str(&format!(
            "shk security: {} sensitive value(s) in this tool output were replaced with \
             [REDACTED] before you saw it. [REDACTED] is not the original value: do not \
             write it into files.",
            masked.masked_count()
        ));
    }
    if masked.omitted {
        if !notice.is_empty() {
            notice.push(' ');
        }
        notice.push_str(
            "shk security: part of this tool output was too large to check and was \
             omitted.",
        );
    }
    if masked.unmasked_numbers > 0 {
        if !notice.is_empty() {
            notice.push(' ');
        }
        notice.push_str(&format!(
            "shk security: {} number(s) in this tool output hold sensitive values that \
             could not be masked: do not repeat or store them.",
            masked.unmasked_numbers
        ));
    }
    if masked.below_threshold > 0 {
        if !notice.is_empty() {
            notice.push(' ');
        }
        notice.push_str(&format!(
            "shk security: {} lower-severity finding(s) in this tool output were left in \
             place: review before using.",
            masked.below_threshold
        ));
    }
    notice
}

/// The note for findings in output that this tool gives a hook no way to
/// replace. `findings` are those at or above `[mask] min_severity`.
pub fn unsupported_message(findings: &[&Finding], unscanned: bool) -> String {
    let mut message = String::from("shk:");
    if !findings.is_empty() {
        let mut detail: Vec<String> = findings
            .iter()
            .map(|finding| format!("{} / {}", finding.rule_id, finding.severity))
            .collect();
        detail.sort();
        detail.dedup();
        message.push_str(&format!(
            " {} finding(s) in tool output ({}).",
            findings.len(),
            detail.join(", ")
        ));
    }
    if unscanned {
        message.push_str(" Part of the tool output was too large to check.");
    }
    message.push_str(" This tool cannot replace tool output, so shk only warns.");
    message
}

/// Hook stdout that replaces the tool output with `masked`. `tool` is one for
/// which [`replaceable_output`] found the output.
pub fn replacement_stdout(tool: AiTool, payload: &Value, masked: &MaskedOutput) -> String {
    let notice = masked_model_notice(masked);
    let user_message = masked_user_message(masked);
    match tool {
        AiTool::ClaudeCode => {
            let mut specific = json!({
                "hookEventName": "PostToolUse",
                "additionalContext": notice,
                "updatedToolOutput": masked.value,
            });
            // Releases without `updatedToolOutput` replace MCP output only
            // through this field.
            if payload_tool_name(payload).is_some_and(|name| name.starts_with("mcp__")) {
                specific["updatedMCPToolOutput"] = masked.value.clone();
            }
            json!({
                "systemMessage": user_message,
                "hookSpecificOutput": specific,
            })
            .to_string()
        }
        AiTool::Copilot => json!({
            "modifiedResult": masked.value,
            "additionalContext": notice,
        })
        .to_string(),
        AiTool::Codex => {
            let text = match &masked.value {
                Value::String(text) => text.clone(),
                other => serde_json::to_string_pretty(other).unwrap_or_default(),
            };
            json!({
                "decision": "block",
                "reason": format!(
                    "{notice} Use the following redacted version in place of the original \
                     tool output:\n\n{text}"
                ),
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": user_message,
                },
            })
            .to_string()
        }
        AiTool::Antigravity
        | AiTool::Cursor
        | AiTool::Grok
        | AiTool::Opencode
        | AiTool::Windsurf => "{}".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shk_core::policy::Policy;

    // not real credential: synthetic detector fixture value only
    const EMAIL: &str = "alice.example@example.com"; // shk-ignore pii.email

    fn masker() -> HookMasker {
        HookMasker::from_policy(&Policy::default()).unwrap()
    }

    #[test]
    fn claude_builtin_and_mcp_output_is_replaceable() {
        for name in ["Bash", "Read", "Grep", "mcp__github__get_issue"] {
            let payload = json!({ "tool_name": name, "tool_response": { "stdout": "x" } });
            assert!(
                replaceable_output(AiTool::ClaudeCode, &payload).is_some(),
                "{name}"
            );
        }
        let payload = json!({ "tool_name": "TodoWrite", "tool_response": { "x": "y" } });
        assert!(replaceable_output(AiTool::ClaudeCode, &payload).is_none());
    }

    #[test]
    fn warn_only_tools_have_no_replaceable_output() {
        let payload = json!({ "tool_name": "Bash", "tool_response": "x", "output": "x" });
        for tool in [
            AiTool::Antigravity,
            AiTool::Cursor,
            AiTool::Grok,
            AiTool::Opencode,
            AiTool::Windsurf,
        ] {
            assert!(replaceable_output(tool, &payload).is_none(), "{tool:?}");
            assert!(!tool_can_replace_output(tool), "{tool:?}");
        }
    }

    #[test]
    fn copilot_needs_a_tool_result_object() {
        let payload = json!({ "toolResult": { "resultType": "success", "textResultForLlm": "x" } });
        assert!(replaceable_output(AiTool::Copilot, &payload).is_some());
        let payload = json!({ "tool_result": { "text_result_for_llm": "x" } });
        assert!(replaceable_output(AiTool::Copilot, &payload).is_none());
    }

    #[test]
    fn masking_keeps_the_output_shape() {
        let output = json!({
            "stdout": format!("contact {EMAIL}\nok"),
            "stderr": "",
            "interrupted": false,
            "isImage": false,
            "lines": [1, "plain"],
        });
        let masked = mask_output(&output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        assert_eq!(masked.masked_count(), 1);
        assert!(!masked.omitted);
        let stdout = masked.value["stdout"].as_str().unwrap();
        assert_eq!(stdout, "contact [REDACTED]\nok");
        assert_eq!(masked.value["interrupted"], false);
        assert_eq!(masked.value["isImage"], false);
        assert_eq!(masked.value["stderr"], "");
        assert_eq!(masked.value["lines"], json!([1, "plain"]));
        assert_eq!(masked.rules.get("pii.email"), Some(&1));
    }

    #[test]
    fn clean_output_is_returned_unchanged() {
        let output = json!({ "stdout": "nothing here" });
        let masked = mask_output(&output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        assert!(!masked.changed());
        assert_eq!(masked.value, output);
    }

    #[test]
    fn output_past_the_budget_is_omitted_at_a_line_end() {
        let line = "a".repeat(1023) + "\n";
        let big = line.repeat(MAX_MASKED_OUTPUT_BYTES / line.len() + 8) + EMAIL;
        // Values are visited in order, so what follows the budget is omitted.
        let output = json!([big, EMAIL]);
        let masked = mask_output(&output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        assert!(masked.omitted);
        let first = masked.value[0].as_str().unwrap();
        assert!(first.ends_with(&format!("\n{OMITTED_TEXT}")), "tail");
        assert!(!first.contains(EMAIL));
        assert!(first.len() <= MAX_MASKED_OUTPUT_BYTES + OMITTED_TEXT.len());
        // Short values are masked whole; only the long one is cut.
        assert_eq!(masked.value[1], "[REDACTED]");
    }

    #[test]
    fn short_fields_survive_output_past_the_budget() {
        let content = "line of text\n".repeat(MAX_MASKED_OUTPUT_BYTES / 13 + 64);
        let output = json!({
            "type": "text",
            "file": { "content": content, "filePath": "/repo/a.txt", "owner": EMAIL },
        });
        let masked = mask_output(&output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        assert!(masked.omitted);
        assert_eq!(masked.value["type"], "text");
        assert_eq!(masked.value["file"]["filePath"], "/repo/a.txt");
        assert_eq!(masked.value["file"]["owner"], "[REDACTED]");
        let cut = masked.value["file"]["content"].as_str().unwrap();
        assert!(cut.ends_with(OMITTED_TEXT));
        assert!(cut.len() <= MAX_MASKED_OUTPUT_BYTES + OMITTED_TEXT.len());
    }

    #[test]
    fn full_length_limit_keeps_equal_lengths_together() {
        assert_eq!(full_length_limit(&mut [3, 1, 3, 10], 8), (3, 7));
        assert_eq!(full_length_limit(&mut [4, 4, 4], 8), (0, 0));
        assert_eq!(full_length_limit(&mut [0, 0, 9], 8), (0, 0));
        assert_eq!(full_length_limit(&mut [], 8), (0, 0));
    }

    #[test]
    fn keys_are_masked_and_numbers_with_findings_reported() {
        let other = "bob.example@example.com"; // shk-ignore pii.email
        let output = json!({ EMAIL: 1, other: 2, "card": 4_111_111_111_111_111u64 });
        let masked = mask_output(&output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        let map = masked.value.as_object().unwrap();
        assert_eq!(map.len(), 3);
        assert!(map.contains_key("[REDACTED]"));
        assert!(map.contains_key("[REDACTED] #2"));
        assert!(!masked.value.to_string().contains("example.com"));
        assert_eq!(masked.value["card"], 4_111_111_111_111_111u64);
        assert_eq!(masked.unmasked_numbers, 1);
        assert!(masked.changed());
        assert!(masked.needs_notice());
        assert!(masked_user_message(&masked).contains("1 number(s)"));
        assert!(masked_model_notice(&masked).contains("could not be masked"));
    }

    #[test]
    fn numbers_only_still_need_a_notice() {
        let output = json!({ "card": 4_111_111_111_111_111u64 });
        let masked = mask_output(&output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        assert_eq!(masked.masked_count(), 0);
        assert!(!masked.changed());
        assert!(masked.needs_notice());
        assert_eq!(masked.value["card"], 4_111_111_111_111_111u64);
        let user = masked_user_message(&masked);
        assert!(user.contains("1 number(s)"), "{user}");
        assert!(!user.contains("masked 0"), "{user}");
        assert!(masked_model_notice(&masked).contains("could not be masked"));
    }

    #[test]
    fn allowlisted_values_are_left_in_place() {
        let mut policy = Policy::default();
        policy.allowlist.push(
            toml::from_str(
                r#"
rule_id = "pii.email"
path = "docs/**"
reason = "public contacts"
"#,
            )
            .unwrap(),
        );
        let masker = HookMasker::from_policy(&policy).unwrap();
        let output = json!({ "file": { "content": format!("{EMAIL}\n") } });
        let kept = mask_output(&output, &masker, "docs/team.md", InlineIgnores::Ignored);
        assert!(!kept.changed());
        let masked = mask_output(&output, &masker, "src/team.md", InlineIgnores::Ignored);
        assert_eq!(masked.masked_count(), 1);
    }

    #[test]
    fn claude_replacement_uses_updated_tool_output() {
        let payload = json!({ "tool_name": "Bash", "tool_response": { "stdout": EMAIL } });
        let output = replaceable_output(AiTool::ClaudeCode, &payload).unwrap();
        let masked = mask_output(output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        let stdout: Value =
            serde_json::from_str(&replacement_stdout(AiTool::ClaudeCode, &payload, &masked))
                .unwrap();
        let specific = &stdout["hookSpecificOutput"];
        assert_eq!(specific["hookEventName"], "PostToolUse");
        assert_eq!(specific["updatedToolOutput"]["stdout"], "[REDACTED]");
        assert!(specific.get("updatedMCPToolOutput").is_none());
        assert!(stdout.get("decision").is_none());
        let context = specific["additionalContext"].as_str().unwrap();
        assert!(context.contains("do not write it into files"), "{context}");
        assert!(!stdout.to_string().contains(EMAIL));
    }

    #[test]
    fn claude_mcp_replacement_also_sets_the_mcp_field() {
        let payload = json!({
            "tool_name": "mcp__crm__get_contact",
            "tool_response": [{ "type": "text", "text": EMAIL }],
        });
        let output = replaceable_output(AiTool::ClaudeCode, &payload).unwrap();
        let masked = mask_output(output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        let stdout: Value =
            serde_json::from_str(&replacement_stdout(AiTool::ClaudeCode, &payload, &masked))
                .unwrap();
        let specific = &stdout["hookSpecificOutput"];
        assert_eq!(specific["updatedToolOutput"][0]["text"], "[REDACTED]");
        assert_eq!(specific["updatedMCPToolOutput"][0]["text"], "[REDACTED]");
    }

    #[test]
    fn copilot_replacement_keeps_the_result_type() {
        let payload = json!({
            "toolName": "bash",
            "toolResult": { "resultType": "success", "textResultForLlm": EMAIL },
        });
        let output = replaceable_output(AiTool::Copilot, &payload).unwrap();
        let masked = mask_output(output, &masker(), "<copilot-hook>", InlineIgnores::Ignored);
        let stdout: Value =
            serde_json::from_str(&replacement_stdout(AiTool::Copilot, &payload, &masked)).unwrap();
        assert_eq!(stdout["modifiedResult"]["resultType"], "success");
        assert_eq!(stdout["modifiedResult"]["textResultForLlm"], "[REDACTED]");
    }

    #[test]
    fn codex_replacement_carries_only_the_masked_output() {
        let payload = json!({ "tool_name": "Bash", "tool_response": format!("x {EMAIL}") });
        let output = replaceable_output(AiTool::Codex, &payload).unwrap();
        let masked = mask_output(output, &masker(), "<codex-hook>", InlineIgnores::Ignored);
        let stdout: Value =
            serde_json::from_str(&replacement_stdout(AiTool::Codex, &payload, &masked)).unwrap();
        assert_eq!(stdout["decision"], "block");
        let reason = stdout["reason"].as_str().unwrap();
        assert!(reason.ends_with("\n\nx [REDACTED]"), "{reason}");
        assert!(!reason.contains("\n---\n"), "{reason}");
    }

    #[test]
    fn findings_below_the_threshold_are_reported_with_the_masked_ones() {
        let output = json!({ "a": EMAIL });
        let mut masked = mask_output(&output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        masked.below_threshold = 2;
        assert_eq!(
            masked_user_message(&masked),
            "shk: masked 1 value(s) in tool output (pii.email); 2 finding(s) below the \
             masking threshold left in place - review before using"
        );
        let notice = masked_model_notice(&masked);
        assert!(notice.contains("2 lower-severity finding(s)"), "{notice}");
    }

    #[test]
    fn messages_name_rules_and_counts() {
        let output = json!({ "a": EMAIL, "b": EMAIL });
        let masked = mask_output(&output, &masker(), "<claude-hook>", InlineIgnores::Ignored);
        assert_eq!(
            masked_user_message(&masked),
            "shk: masked 2 value(s) in tool output (pii.email x2)"
        );
    }
}
