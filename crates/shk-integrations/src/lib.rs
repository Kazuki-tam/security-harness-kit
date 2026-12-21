//! Optional integrations for external tools (dotenvx, AI hooks, etc.).

pub const MANAGED_MARKER_JSON: &str = "\"_shk_managed\": true";
pub const MANAGED_MARKER_SH: &str = "# shk-managed-start";

pub mod action_guard;
pub mod ai_hooks;
pub mod codex;
mod hook_payload;

pub use action_guard::{
    ActionGuardConfig, ActionGuardMatch, ProtectedConfigMode, ProtectedConfigWrite,
    antigravity_recommended_deny_entries, claude_deny_entry_covers, claude_recommended_ask_entries,
    claude_recommended_deny_entries, detect_dangerous_action, detect_dangerous_action_in,
    detect_dangerous_action_with_config, detect_opencode_code_mode_egress,
    detect_protected_config_write, is_protected_config_path, normalize_claude_deny_entry,
    path_is_secret_file, payload_command_hints, payload_path_hints,
    payload_repository_context_hints,
};
pub use ai_hooks::{
    AiHookTool, HookBody, HookSegment, RedactionMarkerWrite, USER_PROMPT_HOOK_FAIL_ON,
    extract_user_prompt, hook_body_from_stdin, stdin_to_hook_body, user_prompt_text,
};
pub use codex::{
    CONFIG_REL_PATH, HOOKS_FEATURE_KEY, LEGACY_HOOKS_FEATURE_KEY, RECOMMENDED_APPROVAL_POLICY,
    RECOMMENDED_SANDBOX_MODE, RISKY_APPROVAL_POLICY, RISKY_DEFAULT_PERMISSIONS, RISKY_SANDBOX_MODE,
};
