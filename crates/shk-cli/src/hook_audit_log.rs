//! Metadata-only audit log payloads for hook-mode scans and blocks.

use crate::args::AiTool;
use crate::audit_log;
use crate::hook_output::{self, HookEvent};
use anyhow::Result;
use shk_core::finding::Finding;
use shk_core::policy::Severity;
use shk_core::scanner::ScanResult;
use shk_integrations::ActionGuardMatch;
use std::collections::BTreeSet;
use std::path::Path;

pub const EVENT_BLOCKED: &str = "blocked";
/// A pre hook put the call to the user for approval (a protected config
/// write); whether the user approved it is not known to the hook.
pub const EVENT_APPROVAL_REQUESTED: &str = "approval_requested";
pub const REASON_FINDING_THRESHOLD: &str = "finding_threshold";
pub const REASON_ACTION_GUARD: &str = "action_guard";
pub const REASON_POLICY_ERROR: &str = "policy_error";
pub const REASON_PAYLOAD_TOO_LARGE: &str = "payload_too_large";
pub const REASON_REDACTION_MARKER_WRITE: &str = "redaction_marker_write";

pub fn hook_phase_name(event: HookEvent) -> &'static str {
    match event {
        HookEvent::PostToolUse => "post",
        HookEvent::UserPromptSubmit => "user-prompt",
        HookEvent::PreToolUse | HookEvent::PermissionRequest => "pre",
    }
}

/// The findings a blocked hook scan was blocked for: those at or over the
/// threshold, and a secret in a dotenv schema at any severity.
pub fn blocking_findings(res: &ScanResult) -> Vec<&Finding> {
    let threshold = res.exit_threshold;
    res.findings
        .iter()
        .filter(|f| {
            is_schema_secret_finding(f)
                || Severity::parse(&f.severity)
                    .map(|s| s.meets_threshold(threshold))
                    .unwrap_or(false)
        })
        .collect()
}

/// A `secret` or `env` finding in a file named `.env.schema`. A blocking pre
/// hook denies the read of such a schema at every `--fail-on` level.
pub fn is_schema_secret_finding(finding: &Finding) -> bool {
    let name = finding
        .file
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(finding.file.as_str());
    name.eq_ignore_ascii_case(".env.schema") && matches!(finding.kind.as_str(), "secret" | "env")
}

pub fn unique_sorted(items: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.as_ref().to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub fn audit_hook_payload(
    tool: AiTool,
    event: HookEvent,
    display_path: &str,
    res: &ScanResult,
) -> serde_json::Value {
    let max_sev = res.max_severity().map(|s| s.as_str());
    serde_json::json!({
        "tool": tool.kebab_str(),
        "hook": hook_phase_name(event),
        "display_path": display_path,
        "finding_count": res.findings.len(),
        "suppressed": res.suppressed,
        "deduplicated": res.deduplicated,
        "max_severity": max_sev,
    })
}

pub fn blocked_scan_payload(
    tool: AiTool,
    event: HookEvent,
    display_path: &str,
    res: &ScanResult,
) -> serde_json::Value {
    let blocking = blocking_findings(res);
    let rule_ids = unique_sorted(blocking.iter().map(|f| f.rule_id.as_str()));
    let kinds = unique_sorted(blocking.iter().map(|f| f.kind.as_str()));
    let max_sev = blocking
        .iter()
        .filter_map(|f| Severity::parse(&f.severity))
        .max()
        .map(|s| s.as_str());

    serde_json::json!({
        "event": EVENT_BLOCKED,
        "tool": tool.kebab_str(),
        "hook": hook_phase_name(event),
        "reason": REASON_FINDING_THRESHOLD,
        "display_path": display_path,
        "finding_count": blocking.len(),
        "suppressed_total": res.suppressed,
        "deduplicated_total": res.deduplicated,
        "max_severity": max_sev,
        "rule_ids": rule_ids,
        "kinds": kinds,
    })
}

pub fn blocked_action_guard_payload(
    tool: AiTool,
    event: HookEvent,
    guard_match: &ActionGuardMatch,
) -> serde_json::Value {
    action_guard_payload(EVENT_BLOCKED, tool, event, guard_match)
}

fn action_guard_payload(
    event_name: &str,
    tool: AiTool,
    event: HookEvent,
    guard_match: &ActionGuardMatch,
) -> serde_json::Value {
    serde_json::json!({
        "event": event_name,
        "tool": tool.kebab_str(),
        "hook": hook_phase_name(event),
        "reason": REASON_ACTION_GUARD,
        "action_category": guard_match.category,
    })
}

fn blocked_reason_payload(tool: AiTool, event: HookEvent, reason: &str) -> serde_json::Value {
    serde_json::json!({
        "event": EVENT_BLOCKED,
        "tool": tool.kebab_str(),
        "hook": hook_phase_name(event),
        "reason": reason,
    })
}

pub fn append_audit_hook(
    repo_root: &Path,
    tool: AiTool,
    event: HookEvent,
    display_path: &str,
    res: &ScanResult,
) -> Result<()> {
    append_audit_hook_with(repo_root, tool, event, display_path, res, None)
}

/// Like [`append_audit_hook`], with metadata fields merged into the entry
/// (the outcome of masking a post hook's tool output: counts and an outcome
/// name, never a value).
pub fn append_audit_hook_with(
    repo_root: &Path,
    tool: AiTool,
    event: HookEvent,
    display_path: &str,
    res: &ScanResult,
    extra: Option<serde_json::Value>,
) -> Result<()> {
    let mut payload = audit_hook_payload(tool, event, display_path, res);
    if let (Some(serde_json::Value::Object(extra)), Some(map)) = (extra, payload.as_object_mut()) {
        map.extend(extra);
    }
    audit_log::append_line(repo_root, payload)?;
    let max_sev = res.max_severity().map(|s| s.as_str());
    eprintln!(
        "{}",
        hook_output::audit_note(res.findings.len(), res.suppressed, max_sev),
    );
    Ok(())
}

pub fn append_blocked_scan(
    repo_root: &Path,
    tool: AiTool,
    event: HookEvent,
    display_path: &str,
    res: &ScanResult,
) -> Result<()> {
    let payload = blocked_scan_payload(tool, event, display_path, res);
    let rule_count = payload["rule_ids"].as_array().map_or(0, |a| a.len());
    let finding_count = payload["finding_count"].as_u64().unwrap_or(0) as usize;
    audit_log::append_line(repo_root, payload)?;
    eprintln!("shk blocked: findings={finding_count} rules={rule_count} (see .shk/audit.log)",);
    Ok(())
}

pub fn append_blocked_action_guard(
    repo_root: &Path,
    tool: AiTool,
    event: HookEvent,
    guard_match: &ActionGuardMatch,
) -> Result<()> {
    let payload = blocked_action_guard_payload(tool, event, guard_match);
    audit_log::append_line(repo_root, payload)?;
    eprintln!(
        "shk blocked: action_guard category={} (see .shk/audit.log)",
        guard_match.category,
    );
    Ok(())
}

/// Records that an action guard match was put to the user for approval
/// instead of being blocked.
pub fn append_action_guard_approval_request(
    repo_root: &Path,
    tool: AiTool,
    event: HookEvent,
    guard_match: &ActionGuardMatch,
) -> Result<()> {
    let payload = action_guard_payload(EVENT_APPROVAL_REQUESTED, tool, event, guard_match);
    audit_log::append_line(repo_root, payload)?;
    eprintln!(
        "shk: approval requested: action_guard category={} (see .shk/audit.log)",
        guard_match.category,
    );
    Ok(())
}

pub fn append_blocked_policy_error(repo_root: &Path, tool: AiTool, event: HookEvent) -> Result<()> {
    append_blocked_reason(
        repo_root,
        tool,
        event,
        REASON_POLICY_ERROR,
        "invalid policy",
    )
}

pub fn append_blocked_redaction_marker_write(
    repo_root: &Path,
    tool: AiTool,
    event: HookEvent,
) -> Result<()> {
    append_blocked_reason(
        repo_root,
        tool,
        event,
        REASON_REDACTION_MARKER_WRITE,
        "redaction marker written back",
    )
}

pub fn append_blocked_payload_too_large(
    repo_root: &Path,
    tool: AiTool,
    event: HookEvent,
) -> Result<()> {
    append_blocked_reason(
        repo_root,
        tool,
        event,
        REASON_PAYLOAD_TOO_LARGE,
        "hook payload too large to scan",
    )
}

fn append_blocked_reason(
    repo_root: &Path,
    tool: AiTool,
    event: HookEvent,
    reason: &str,
    note: &str,
) -> Result<()> {
    audit_log::append_line(repo_root, blocked_reason_payload(tool, event, reason))?;
    eprintln!("shk blocked: {note} (see .shk/audit.log)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shk_core::policy::Policy;

    fn sample_finding(rule_id: &str, severity: &str, kind: &str) -> Finding {
        Finding {
            rule_id: rule_id.into(),
            severity: severity.into(),
            kind: kind.into(),
            file: "demo.txt".into(),
            line: 1,
            column: 1,
            message: "test finding".into(),
            redacted_value: "[REDACTED]".into(),
            value_hash: None,
            confidence: 0.9,
            context_before: vec![],
            context_after: vec![],
            table: Default::default(),
        }
    }

    fn scan_result(findings: Vec<Finding>, threshold: Severity) -> ScanResult {
        ScanResult {
            findings,
            scanned_paths: vec!["demo.txt".into()],
            policy: Policy::default(),
            policy_path: None,
            exit_threshold: threshold,
            suppressed: 2,
            deduplicated: 1,
            table_diagnostics: vec![],
            tables: None,
        }
    }

    #[test]
    fn blocking_findings_respects_exit_threshold() {
        let res = scan_result(
            vec![
                sample_finding("secret.high", "high", "secret"),
                sample_finding("pii.low", "low", "pii"),
            ],
            Severity::High,
        );
        let blocking = blocking_findings(&res);
        assert_eq!(blocking.len(), 1);
        assert_eq!(blocking[0].rule_id, "secret.high");
    }

    #[test]
    fn blocking_findings_include_a_schema_secret_under_the_threshold() {
        let mut in_schema = sample_finding("env.sensitive_assignment", "medium", "env");
        in_schema.file = "apps/web/.env.schema".to_string();
        let mut pii_in_schema = sample_finding("pii.low", "low", "pii");
        pii_in_schema.file = ".env.schema".to_string();
        let res = scan_result(
            vec![
                in_schema,
                pii_in_schema,
                sample_finding("env.sensitive_assignment", "medium", "env"),
            ],
            Severity::High,
        );
        let blocking = blocking_findings(&res);
        assert_eq!(blocking.len(), 1);
        assert_eq!(blocking[0].file, "apps/web/.env.schema");
        let payload = blocked_scan_payload(AiTool::ClaudeCode, HookEvent::PreToolUse, "x", &res);
        assert_eq!(payload["finding_count"], 1);
        assert_eq!(payload["max_severity"], "medium");
    }

    #[test]
    fn unique_sorted_dedupes_and_sorts() {
        assert_eq!(
            unique_sorted(["b", "a", "b", "c"]),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
    }

    #[test]
    fn blocked_scan_payload_is_metadata_only() {
        let res = scan_result(
            vec![Finding {
                rule_id: "secret.openai_api_key".into(),
                severity: "high".into(),
                kind: "secret".into(),
                file: "x.txt".into(),
                line: 1,
                column: 10,
                message: "Possible API key detected".into(),
                redacted_value: "[REDACTED]".into(),
                value_hash: None,
                confidence: 0.95,
                context_before: vec!["neighbor-before".into()],
                context_after: vec!["neighbor-after".into()],
                table: Default::default(),
            }],
            Severity::High,
        );

        let payload = blocked_scan_payload(AiTool::Cursor, HookEvent::PreToolUse, "x.txt", &res);
        let encoded = payload.to_string();

        assert_eq!(payload["event"], EVENT_BLOCKED);
        assert_eq!(payload["reason"], REASON_FINDING_THRESHOLD);
        assert_eq!(payload["tool"], "cursor");
        assert_eq!(payload["hook"], "pre");
        assert_eq!(payload["display_path"], "x.txt");
        assert_eq!(payload["finding_count"], 1);
        assert_eq!(payload["suppressed_total"], 2);
        assert_eq!(payload["deduplicated_total"], 1);
        assert!(payload.get("suppressed").is_none());
        assert!(payload.get("deduplicated").is_none());
        assert_eq!(
            payload["rule_ids"],
            serde_json::json!(["secret.openai_api_key"])
        );
        assert_eq!(payload["kinds"], serde_json::json!(["secret"]));

        assert!(!encoded.contains("neighbor-before"));
        assert!(!encoded.contains("neighbor-after"));
        assert!(!encoded.contains("[REDACTED]"));
        assert!(!encoded.contains("message"));
        assert!(!encoded.contains("redacted_value"));
        assert!(!encoded.contains("context_before"));
    }

    #[test]
    fn blocked_action_guard_payload_uses_category_not_reason() {
        let guard = ActionGuardMatch {
            category: "direct_db_mutation",
            reason: "shk action guard: blocked command details omitted".into(),
        };
        let payload =
            blocked_action_guard_payload(AiTool::Codex, HookEvent::PermissionRequest, &guard);
        let encoded = payload.to_string();

        assert_eq!(payload["event"], EVENT_BLOCKED);
        assert_eq!(payload["reason"], REASON_ACTION_GUARD);
        assert_eq!(payload["action_category"], "direct_db_mutation");
        assert_eq!(payload["hook"], "pre");
        assert!(!encoded.contains("blocked command"));
        assert!(!encoded.contains("guard_match"));
    }

    #[test]
    fn approval_request_payload_is_metadata_only() {
        let guard = ActionGuardMatch {
            category: "protected_config_write",
            reason: "Write(/home/me/project/shk.toml)".into(),
        };
        let payload = action_guard_payload(
            EVENT_APPROVAL_REQUESTED,
            AiTool::ClaudeCode,
            HookEvent::PreToolUse,
            &guard,
        );

        assert_eq!(payload["event"], EVENT_APPROVAL_REQUESTED);
        assert_eq!(payload["reason"], REASON_ACTION_GUARD);
        assert_eq!(payload["action_category"], "protected_config_write");
        assert_eq!(payload["hook"], "pre");
        assert!(!payload.to_string().contains("/home/me"));
    }

    #[test]
    fn blocked_policy_error_payload_is_metadata_only() {
        let payload = blocked_reason_payload(
            AiTool::ClaudeCode,
            HookEvent::PreToolUse,
            REASON_POLICY_ERROR,
        );

        assert_eq!(payload["event"], EVENT_BLOCKED);
        assert_eq!(payload["reason"], REASON_POLICY_ERROR);
        assert_eq!(payload["tool"], "claude-code");
        assert_eq!(payload["hook"], "pre");
        assert_eq!(payload.as_object().map(serde_json::Map::len), Some(4));
    }

    #[test]
    fn blocked_payload_too_large_payload_is_metadata_only() {
        let payload = blocked_reason_payload(
            AiTool::Cursor,
            HookEvent::PreToolUse,
            REASON_PAYLOAD_TOO_LARGE,
        );

        assert_eq!(payload["event"], EVENT_BLOCKED);
        assert_eq!(payload["reason"], REASON_PAYLOAD_TOO_LARGE);
        assert_eq!(payload["tool"], "cursor");
        assert_eq!(payload["hook"], "pre");
        let mut keys: Vec<_> = payload
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["event", "hook", "reason", "tool"]);
    }

    #[test]
    fn audit_hook_payload_shape() {
        let res = scan_result(
            vec![sample_finding("pii.email", "medium", "pii")],
            Severity::High,
        );
        let payload =
            audit_hook_payload(AiTool::ClaudeCode, HookEvent::PostToolUse, "out.txt", &res);

        assert_eq!(payload["tool"], "claude-code");
        assert_eq!(payload["hook"], "post");
        assert_eq!(payload["display_path"], "out.txt");
        assert_eq!(payload["finding_count"], 1);
        assert!(payload.get("event").is_none());
    }

    #[test]
    fn hook_phase_name_maps_events() {
        assert_eq!(hook_phase_name(HookEvent::UserPromptSubmit), "user-prompt");
        assert_eq!(hook_phase_name(HookEvent::PermissionRequest), "pre");
    }
}
