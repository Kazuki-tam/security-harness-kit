## Highlights

- **Hooks managed from the app match the v0.8.3 CLI.** Installing or refreshing AI hooks writes the v0.8.3 hook set, and the audit view names the new block reasons. What the hooks deny is decided by the `shk` CLI they call: the [v0.8.3 CLI notes](https://github.com/Kazuki-tam/security-harness-kit/releases/tag/v0.8.3) list what is newly denied and how to allow a command a project runs on purpose. ([#550](https://github.com/Kazuki-tam/security-harness-kit/pull/550), [#573](https://github.com/Kazuki-tam/security-harness-kit/pull/573))
- **`.env.schema` is no longer treated as a plaintext env file.** The app does not list it under env files and does not offer to encrypt it: encrypting a schema replaces every value in it, resolver calls included, with ciphertext. ([#550](https://github.com/Kazuki-tam/security-harness-kit/pull/550))

## Read before upgrading

Hooks that the app installed keep working, and they apply the new guards as soon as the `shk` CLI on `PATH` is v0.8.3. Refresh the Claude Code and Cursor hooks from the app after updating: Claude Code's `PostToolUse` hook gains `Read`, `Glob` and `Task`, and Cursor gains a `preToolUse` hook that covers the agent's file edits.

Turning the Claude Code deny entries on from the app also adds `permissions.ask` entries for `shk.toml`, `.shk/` and Claude Code's settings files. Turning them off removes those entries again.

## Changed

- The audit view and notifications name three new block reasons: "Proxy or TLS bypass" (`broker_bypass`), "shk configuration change" (`protected_config_write`) and "Redaction marker write blocked" (`redaction_marker_write`, with `[hooks] mask_tool_output`).
- A release build of the app is refused unless its updater public key is an Ed25519 Minisign key. `minisign-verify` 0.3.2 also parses SLH-DSA keys, and the key selects the signature scheme. Released builds already use an Ed25519 key, so updates are unaffected. ([#559](https://github.com/Kazuki-tam/security-harness-kit/pull/559))
- Tauri 2.13.1.
