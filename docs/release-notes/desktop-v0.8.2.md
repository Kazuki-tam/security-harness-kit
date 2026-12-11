## Highlights

- **Security fix: `serde_json` 1.0.157** (RUSTSEC-2026-0650, RUSTSEC-2026-0649). The app parses the same JSON the CLI does. ([#525](https://github.com/Kazuki-tam/security-harness-kit/pull/525))
- **Tauri 2.13.** The Linux GTK stack moves to glib 0.22, and the patched glib 0.18 copy for RUSTSEC-2024-0429 is gone. ([#545](https://github.com/Kazuki-tam/security-harness-kit/pull/545))

## Read before upgrading

### Grok Build hooks installed from the app fail closed

Installing or refreshing AI hooks for Grok Build from the app writes `failClosed: true` on the `PreToolUse` and `UserPromptSubmit` handlers, as it already did for Cursor, and points those hooks at `${GROK_WORKSPACE_ROOT:-${CLAUDE_PROJECT_DIR:-.}}`. `PostToolUse` is written without `failClosed`, because Grok ignores it there. If `shk` is not on `PATH`, Grok denies the gated actions instead of letting them through. Reinstall the Grok hooks from the app to pick this up.

On the CLI, `failClosed` is written only with `--fail-closed` or `--apply-sandbox`. ([#529](https://github.com/Kazuki-tam/security-harness-kit/pull/529))

### Building the app from source needs Rust 1.94

The workspace `rust-version` is 1.94 (was 1.90), because Tauri 2.13's plugins require it. `Cargo.toml` and the installation docs agree. Prebuilt installers are unchanged. ([#545](https://github.com/Kazuki-tam/security-harness-kit/pull/545))

## Fixed

- `serde`, `serde_core`, and `serde_derive` 1.0.230 replace the yanked 1.0.229. ([#528](https://github.com/Kazuki-tam/security-harness-kit/pull/528))
- The desktop binary includes the CLI crate updates from v0.8.2: `walkdir` 2.5.1, `anyhow` 1.0.105, `ureq` 3.6.0, and `sha2` 0.11.3.
