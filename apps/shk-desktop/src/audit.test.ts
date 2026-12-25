import { describe, expect, it } from "vitest";
import {
  auditEventDetail,
  auditHasBlockedEvents,
  blockedBreakdowns,
  blockedRecentRows,
  blockedRowDetailFields,
  formatActionCategory,
  formatAuditTimestamp,
  formatBlockedRowSummary,
  formatToolName,
  hiddenBlockedCount,
  highestBlockedSeverity,
  isBlockedAuditReason,
  loadAuditReport,
  rowLinksToFindings,
} from "./audit";
import { en } from "./i18n/messages/en";
import { ja } from "./i18n/messages/ja";
import type { AuditReport, AuditReportOptions } from "./types";

function sampleReport(overrides: Partial<AuditReport> = {}): AuditReport {
  return {
    version: 1,
    log_path: ".shk/audit.log",
    log_exists: true,
    parse_errors: 0,
    filters: { limit: 10 },
    summary: {
      total_entries: 2,
      blocked_events: 1,
      hook_audit_events: 1,
      secrets_push_events: 0,
    },
    by_rule: [{ label: "secret.generic_api_key", count: 2 }],
    by_tool: [],
    by_reason: [
      { label: "finding_threshold", count: 2 },
      { label: "hook_audit", count: 1 },
    ],
    by_action_category: [{ label: "environment_dump", count: 1 }],
    recent: [
      {
        ts: "2026-05-23T02:31:00Z",
        tool: "cursor",
        hook: "pre",
        reason: "finding_threshold",
        max_severity: "high",
        display_path: "secret.txt",
        finding_count: 2,
      },
      {
        ts: "2026-05-23T02:30:00Z",
        tool: "cursor",
        hook: "pre",
        reason: "hook_audit",
        finding_count: 1,
      },
    ],
    ...overrides,
  };
}

describe("isBlockedAuditReason", () => {
  it("accepts blocked-event reasons only", () => {
    expect(isBlockedAuditReason("finding_threshold")).toBe(true);
    expect(isBlockedAuditReason("action_guard")).toBe(true);
    expect(isBlockedAuditReason("hook_audit")).toBe(false);
    expect(isBlockedAuditReason(undefined)).toBe(false);
  });

  it("accepts every reason the CLI writes for blocked events", () => {
    expect(isBlockedAuditReason("policy_error")).toBe(true);
    expect(isBlockedAuditReason("payload_too_large")).toBe(true);
    expect(isBlockedAuditReason("redaction_marker_write")).toBe(true);
  });
});

describe("blocked reason labels", () => {
  it.each([
    ["en", en],
    ["ja", ja],
  ] as const)("labels every blocked reason in %s", (_locale, messages) => {
    expect(Object.keys(messages.audit.reasonLabels).sort()).toEqual([
      "action_guard",
      "finding_threshold",
      "payload_too_large",
      "policy_error",
      "redaction_marker_write",
    ]);
  });
});

describe("untrusted identifiers", () => {
  it("never resolves a prototype member as a label", () => {
    const fields = blockedRowDetailFields(
      {
        ts: "2026-05-23T02:31:00Z",
        event: "blocked",
        tool: "__proto__",
        hook: "__proto__",
        reason: "__proto__",
        kinds: ["__proto__", "constructor"],
      },
      en.audit,
    );
    for (const field of fields) {
      expect(typeof field.value).toBe("string");
    }
    expect(fields.find((field) => field.label === en.audit.detailReason)?.value).toBe("__proto__");
    expect(fields.find((field) => field.label === en.audit.detailHook)?.value).toBe("__proto__");
    expect(fields.find((field) => field.label === en.audit.detailKinds)?.value).toBe(
      "__proto__, constructor",
    );
  });
});

describe("blockedRecentRows", () => {
  it("filters non-blocked recent rows", () => {
    const rows = blockedRecentRows(sampleReport());
    expect(rows).toHaveLength(1);
    expect(rows[0]?.reason).toBe("finding_threshold");
  });

  it("lists blocked events whatever their reason", () => {
    const recent = [
      { ts: "2026-05-23T02:33:00Z", event: "blocked", tool: "cursor", reason: "policy_error" },
      { ts: "2026-05-23T02:32:00Z", event: "blocked", tool: "cursor", reason: "payload_too_large" },
      { ts: "2026-05-23T02:31:00Z", event: "blocked", tool: "cursor", reason: "future_reason" },
      { ts: "2026-05-23T02:30:00Z", tool: "cursor", hook: "post", reason: "hook_audit" },
    ];
    expect(blockedRecentRows(sampleReport({ recent })).map((row) => row.reason)).toEqual([
      "policy_error",
      "payload_too_large",
      "future_reason",
    ]);
  });
});

describe("auditEventDetail", () => {
  it("prefers severity for finding-threshold blocks", () => {
    expect(
      auditEventDetail({
        ts: "2026-05-23T02:31:00Z",
        reason: "finding_threshold",
        max_severity: "high",
        display_path: "secret.txt",
      }),
    ).toBe("high");
  });

  it("prefers action category for action-guard blocks", () => {
    expect(
      auditEventDetail({
        ts: "2026-05-23T02:31:00Z",
        reason: "action_guard",
        action_category: "environment_dump",
      }),
    ).toBe("environment_dump");
  });

  it("falls back to display path and dash", () => {
    expect(
      auditEventDetail({
        ts: "2026-05-23T02:31:00Z",
        display_path: "secret.txt",
      }),
    ).toBe("secret.txt");
    expect(auditEventDetail({ ts: "2026-05-23T02:31:00Z" })).toBe("—");
  });
});

describe("formatAuditTimestamp", () => {
  it("formats valid RFC3339 timestamps with full date and time", () => {
    const formatted = formatAuditTimestamp("2026-05-23T02:31:00Z", "en-US");
    expect(formatted).toMatch(/2026/);
    expect(formatted).toMatch(/May/);
  });

  it("truncates invalid timestamps", () => {
    expect(formatAuditTimestamp("not-a-date")).toBe("not-a-date");
  });
});

describe("auditHasBlockedEvents", () => {
  it("reflects summary blocked count", () => {
    expect(auditHasBlockedEvents(sampleReport())).toBe(true);
    expect(
      auditHasBlockedEvents(
        sampleReport({
          summary: {
            total_entries: 0,
            blocked_events: 0,
            hook_audit_events: 0,
            secrets_push_events: 0,
          },
        }),
      ),
    ).toBe(false);
  });
});

describe("formatToolName", () => {
  it("localizes known tool ids", () => {
    expect(formatToolName("cursor", { cursor: "Cursor", codex: "Codex" })).toBe("Cursor");
  });
  it("falls back to raw id for unknown tools", () => {
    expect(formatToolName("mystery", { cursor: "Cursor" })).toBe("mystery");
  });
  it("returns a dash for missing tool", () => {
    expect(formatToolName(undefined, {})).toBe("—");
  });
});

describe("formatActionCategory", () => {
  it("localizes known categories", () => {
    expect(formatActionCategory("environment_dump", { environment_dump: "Environment dump" })).toBe(
      "Environment dump",
    );
  });
  it("covers action-guard categories emitted by the backend", () => {
    const backendCategories = [
      "secret_file_access",
      "secret_dump_command",
      "environment_dump",
      "destructive_filesystem",
      "direct_db_mutation",
      "privilege_system_change",
      "external_transfer",
      "system_install",
      "opaque_execution",
      "broker_bypass",
      "protected_config_write",
      "custom_policy",
    ];

    for (const category of backendCategories) {
      expect(en.audit.actionCategories[category]).toBeTruthy();
      expect(ja.audit.actionCategories[category]).toBeTruthy();
    }
  });
  it("falls back to raw id", () => {
    expect(formatActionCategory("unknown_thing", {})).toBe("unknown_thing");
  });
  it("returns a dash for missing category", () => {
    expect(formatActionCategory(undefined, {})).toBe("—");
  });
});

describe("highestBlockedSeverity", () => {
  it("returns the highest severity among blocked rows", () => {
    expect(
      highestBlockedSeverity(
        sampleReport({
          recent: [
            {
              ts: "2026-05-23T02:31:00Z",
              tool: "cursor",
              reason: "finding_threshold",
              max_severity: "medium",
            },
            {
              ts: "2026-05-23T02:32:00Z",
              tool: "cursor",
              reason: "finding_threshold",
              max_severity: "critical",
            },
            {
              ts: "2026-05-23T02:33:00Z",
              tool: "cursor",
              reason: "hook_audit",
              max_severity: "high",
            },
          ],
        }),
      ),
    ).toBe("critical");
  });

  it("falls back to summary max severity", () => {
    expect(
      highestBlockedSeverity(
        sampleReport({
          recent: [],
          summary: {
            total_entries: 0,
            blocked_events: 0,
            hook_audit_events: 0,
            secrets_push_events: 0,
            max_severity: "high",
          },
        }),
      ),
    ).toBe("high");
  });

  it("returns undefined when no severity is available", () => {
    expect(
      highestBlockedSeverity(
        sampleReport({
          recent: [],
          summary: {
            total_entries: 0,
            blocked_events: 0,
            hook_audit_events: 0,
            secrets_push_events: 0,
          },
        }),
      ),
    ).toBeUndefined();
  });
});

describe("rowLinksToFindings", () => {
  it("links only finding-threshold rows", () => {
    expect(rowLinksToFindings({ ts: "x", reason: "finding_threshold" })).toBe(true);
    expect(rowLinksToFindings({ ts: "x", reason: "action_guard" })).toBe(false);
    expect(rowLinksToFindings({ ts: "x" })).toBe(false);
  });
});

describe("blockedBreakdowns", () => {
  it("returns blocked-only reason rows with category and rule aggregates", () => {
    expect(blockedBreakdowns(sampleReport())).toEqual({
      reasons: [{ label: "finding_threshold", count: 2 }],
      actionCategories: [{ label: "environment_dump", count: 1 }],
      rules: [{ label: "secret.generic_api_key", count: 2 }],
    });
  });

  it("omits empty breakdown sections", () => {
    expect(
      blockedBreakdowns(
        sampleReport({
          by_reason: [{ label: "hook_audit", count: 1 }],
          by_action_category: [],
          by_rule: [],
        }),
      ),
    ).toEqual({
      reasons: [],
      actionCategories: [],
      rules: [],
    });
  });
});

describe("blockedRowDetailFields", () => {
  const labels = {
    detailWhen: "When",
    detailTool: "AI tool",
    detailReason: "Block reason",
    detailOperation: "What was blocked",
    detailHook: "Hook phase",
    detailRuleIds: "Rule IDs",
    detailKinds: "Detection kinds",
    detailSuppressed: "Suppressed findings",
    detailDeduplicated: "Deduplicated findings",
    hookLabels: { pre: "Pre-tool" },
    kindLabels: { secret: "Secret" },
    reasonLabels: {
      finding_threshold: "Secret/PII blocked",
      action_guard: "Risky action blocked",
    },
    toolNames: { cursor: "Cursor" },
    actionCategories: { environment_dump: "Environment dump" },
  };
  const ts = "2026-05-23T02:31:00Z";
  const when = formatAuditTimestamp(ts, "en-US");

  it("builds localized detail rows from blocked metadata", () => {
    expect(
      blockedRowDetailFields(
        {
          ts,
          tool: "cursor",
          reason: "finding_threshold",
          display_path: "secret.txt",
          hook: "pre",
          rule_ids: ["secret.a"],
          kinds: ["secret"],
          suppressed_total: 1,
          deduplicated_total: 2,
        },
        labels,
        "en-US",
      ),
    ).toEqual([
      { label: "When", value: when },
      { label: "AI tool", value: "Cursor" },
      { label: "Block reason", value: "Secret/PII blocked" },
      { label: "What was blocked", value: "secret.txt" },
      { label: "Hook phase", value: "Pre-tool" },
      { label: "Rule IDs", value: "secret.a" },
      { label: "Detection kinds", value: "Secret" },
      { label: "Suppressed findings", value: "1" },
      { label: "Deduplicated findings", value: "2" },
    ]);
  });

  it("always includes when and tool even without extra metadata", () => {
    expect(
      blockedRowDetailFields(
        {
          ts,
          reason: "action_guard",
          action_category: "environment_dump",
        },
        labels,
        "en-US",
      ),
    ).toEqual([
      { label: "When", value: when },
      { label: "AI tool", value: "—" },
      { label: "Block reason", value: "Risky action blocked" },
      { label: "What was blocked", value: "Environment dump" },
    ]);
  });
});

describe("formatBlockedRowSummary", () => {
  it("localizes action-guard categories", () => {
    expect(
      formatBlockedRowSummary(
        {
          ts: "2026-05-23T02:31:00Z",
          reason: "action_guard",
          action_category: "environment_dump",
        },
        { environment_dump: "Environment dump" },
      ),
    ).toBe("Environment dump");
  });

  it("falls back to display path for finding-threshold blocks", () => {
    expect(
      formatBlockedRowSummary(
        {
          ts: "2026-05-23T02:31:00Z",
          reason: "finding_threshold",
          display_path: "secret.txt",
        },
        {},
      ),
    ).toBe("secret.txt");
  });
});

describe("hiddenBlockedCount", () => {
  it("returns positive count when summary exceeds visible rows", () => {
    expect(
      hiddenBlockedCount(
        sampleReport({
          summary: {
            total_entries: 12,
            blocked_events: 12,
            hook_audit_events: 0,
            secrets_push_events: 0,
          },
        }),
      ),
    ).toBe(11);
  });

  it("clamps to zero when visible exceeds summary", () => {
    expect(hiddenBlockedCount(sampleReport())).toBe(0);
  });
});

describe("loadAuditReport", () => {
  it("returns done state with fetched report", async () => {
    const report = sampleReport();
    const state = await loadAuditReport("/tmp/project", {}, async () => report);
    expect(state.status).toBe("done");
    if (state.status === "done") {
      expect(state.data).toBe(report);
      expect(state.loadedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    }
  });

  it("passes audit filters to the fetcher", async () => {
    let receivedOptions: AuditReportOptions | undefined;
    await loadAuditReport(
      "/tmp/project",
      { since: "2026-05-23", reason: "action_guard", tool: "cursor", hidePaths: true },
      async (_path, options) => {
        receivedOptions = options;
        return sampleReport();
      },
    );

    expect(receivedOptions).toEqual({
      limit: 10,
      since: "2026-05-23",
      reason: "action_guard",
      tool: "cursor",
      hidePaths: true,
    });
  });

  it("fetches blocked rows separately when newer audit events displaced them", async () => {
    const blockedRow = sampleReport().recent[0];
    const requests: AuditReportOptions[] = [];
    const state = await loadAuditReport("/tmp/project", {}, async (_path, options) => {
      requests.push(options);
      if (options.reason === "blocked") {
        return sampleReport({ recent: [blockedRow] });
      }
      return sampleReport({
        recent: [
          {
            ts: "2026-05-23T02:32:00Z",
            tool: "cursor",
            hook: "post",
            reason: "hook_audit",
          },
        ],
      });
    });

    expect(requests).toEqual([{ limit: 10 }, { limit: 10, reason: "blocked" }]);
    expect(state.status).toBe("done");
    if (state.status === "done") {
      expect(blockedRecentRows(state.data)).toEqual([blockedRow]);
    }
  });

  it("reads the log once when the blocked rows have other reasons", async () => {
    const requests: AuditReportOptions[] = [];
    const report = sampleReport({
      recent: [
        { ts: "2026-05-23T02:33:00Z", event: "blocked", tool: "cursor", reason: "policy_error" },
      ],
    });
    const state = await loadAuditReport("/tmp/project", {}, async (_path, options) => {
      requests.push(options);
      return report;
    });

    expect(requests).toEqual([{ limit: 10 }]);
    expect(state.status === "done" && blockedRecentRows(state.data)).toHaveLength(1);
  });

  it("keeps every row of the blocked-only page", async () => {
    const policyError = {
      ts: "2026-05-23T02:33:00Z",
      event: "blocked",
      tool: "cursor",
      reason: "policy_error",
    };
    const state = await loadAuditReport("/tmp/project", {}, async (_path, options) =>
      options.reason === "blocked"
        ? sampleReport({ recent: [policyError] })
        : sampleReport({ recent: [] }),
    );

    expect(state.status === "done" && state.data.recent).toEqual([policyError]);
  });

  it("returns error state when fetch fails", async () => {
    const state = await loadAuditReport("/tmp/project", {}, async () => {
      throw new Error("audit failed");
    });
    expect(state).toEqual({ status: "error", message: "audit failed" });
  });
});
