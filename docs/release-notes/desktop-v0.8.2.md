## Highlights

- **Security fix: `serde_json` 1.0.157** (RUSTSEC-2026-0650, RUSTSEC-2026-0649). ([#525](https://github.com/Kazuki-tam/security-harness-kit/pull/525))
- **Tauri 2.13.** The Linux GTK stack moves to glib 0.22, and the patched glib 0.18 copy for RUSTSEC-2024-0429 is gone. ([#545](https://github.com/Kazuki-tam/security-harness-kit/pull/545))

## Read before upgrading

### Grok Build hooks installed from the app fail closed

Installing AI hooks for Grok Build from the app now writes `failClosed: true` on the `PreToolUse` and `UserPromptSubmit` handlers, as it already did for Cursor. If `shk` is not on `PATH`, Grok denies the gated actions instead of letting them through. Reinstall the Grok hooks from the app to pick this up. ([#529](https://github.com/Kazuki-tam/security-harness-kit/pull/529))
