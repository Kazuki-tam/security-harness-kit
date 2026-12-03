---
name: bump-version
description: >
  Bump the project version across all files (Cargo.toml, package.json, tauri.conf.json, docs, skills).
  Use when the user says "update version to X.Y.Z", "bump to vX.Y.Z",
  "prepare a release", or makes any request to change the project version number.
---

# bump-version

Use the `xtask` `bump-version` command to update the version number across all files.

## Usage

```bash
cargo run -p xtask -- bump-version <new-version>
```

Example:

```bash
cargo run -p xtask -- bump-version 0.3.8
```

The `v` prefix is optional and will be stripped automatically.

## Updated Files

The command updates all of the following files.

**Bare version (`0.3.8` format)**
- `Cargo.toml` — `[workspace.package] version`
- `crates/shk-cli/Cargo.toml` — internal crate dependencies
- `crates/shk-core/Cargo.toml` — internal crate dependencies
- `apps/shk-desktop/package.json`
- `apps/shk-desktop/src-tauri/tauri.conf.json`
- `apps/shk-desktop/src-tauri/Cargo.toml` — internal crate dependencies

**v-prefixed version (`v0.3.8` format)**
- `action.yml`
- `README.md`
- `docs/installation.md`
- `docs/ci.md`
- `docs/commands.md`
- `crates/shk-cli/src/skills/shk.md`
- `.claude/skills/shk/SKILL.md`
- `.agents/skills/shk/SKILL.md`
- `.github/skills/shk/SKILL.md`
- `.windsurf/skills/shk/SKILL.md`

## Pinned lines

Lines containing the exact `<!-- shk-version-pin -->` comment are skipped entirely. Use this for
*historical* statements that must not move with the release — e.g. "signed and
notarized as of `desktop-v0.6.0`" in README.md and docs/installation.md.
Append an invisible HTML comment to the line:

```markdown
notarized as of `desktop-v0.6.0`. <!-- shk-version-pin -->
```

The version string must be on the same line as the marker. When writing a new
sentence that names a specific past release, pin it.

## Notes

- Pins that download a *released* binary are deliberately not bumped here,
  because the release does not exist yet: `.github/workflows/ci.yml`,
  `.github/workflows/shk.yml`, `.cursor/install-shk.sh`, `shk-docs`'s
  `scripts/cloud-install-shk.sh`, and the managed AI hooks in both
  repositories. Tell the user they are updated after the release ships, as
  listed under "Follow-ups" in the `release` skill.
- Do not edit `Cargo.lock` manually. It is updated automatically when `cargo build` runs.
- The command fails if the new version is the same as the current version.
- If a new file starts carrying a version string, add it to `BARE_VERSION_FILES` or
  `V_VERSION_FILES` in `xtask/src/main.rs`.
