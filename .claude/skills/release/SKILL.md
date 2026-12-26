---
name: release
description: >
  Run a shk release end to end: pre-flight checks, tag selection and push,
  workflow monitoring, post-release verification, the CLI mirror for combined
  tags, and follow-up PRs. Use when the user says "release vX.Y.Z", "ship the
  release", "tag a release", "publish the CLI/desktop", or asks how to release.
---

# release

Runbook for releasing the CLI, the desktop app, or both. The release pipeline
is `.github/workflows/release.yml`; maintainer docs live in
[docs/cli-release.md](../../../docs/cli-release.md) and
[docs/desktop-release.md](../../../docs/desktop-release.md).

## 1. Pre-flight (on a clean, up-to-date `main`)

The version bump must already be merged (use the `bump-version` skill).
To lead the release with hand-written notes, add `docs/release-notes/vX.Y.Z.md`
(CLI) or `docs/release-notes/desktop-vX.Y.Z.md` (desktop) in the bump PR. The
publish job puts them above the generated install and change lists. Write them
whenever a release changes behavior for existing users.
If `docs/release-notes/unreleased.md` exists, it holds the notes drafted
since the last release: rename it to `vX.Y.Z.md` in the bump PR. The publish
job only reads `<tag>.md`, so notes left in `unreleased.md` do not ship.
Historical statements — e.g. the `desktop-v0.6.0` signing milestone in
README.md and docs/installation.md — carry a `<!-- shk-version-pin -->` marker
that bump-version respects; pin any new sentence that names a past release.

```bash
RELEASE_COMPONENT=<cli|desktop|both> RELEASE_VERSION=X.Y.Z \
  bash .github/scripts/release/verify-versions.sh
bash .github/scripts/release/test.sh
```

Check that the runner labels in `release.yml` are still listed in
[actions/runner-images](https://github.com/actions/runner-images). PR CI does
not run that workflow, so a retired label only fails once a tag is pushed.

For CLI releases, every npm package the workflow publishes
(`security-harness-kit` and the five `security-harness-kit-<os>-<cpu>`
platform packages) must already exist on npmjs.com with `release.yml` as its
trusted publisher; see
[npm packages](../../../docs/cli-release.md#npm-packages). Check with
`npm view security-harness-kit-linux-x64 name` and so on.
A trusted publisher configuration that has never published **expires 2 days
after it was created**, and it cannot be checked from the CLI. Until the first
release has published the platform packages, ask the maintainer to confirm on
npmjs.com, on the day of the release, that all five configurations exist, are
not expired, and have "Allow npm publish" selected. Only the maintainer can
create them.

For desktop releases while Windows Authenticode is unconfigured, the repo
variable `SHK_ALLOW_UNSIGNED_WINDOWS=true` must exist
(`gh variable list`). Delete it once Authenticode signing lands.

## 2. Choose the tag

| Tag | Publishes | Latest? | Notes |
|-----|-----------|---------|-------|
| `vX.Y.Z` | CLI only | yes | URLs correct by construction |
| `desktop-vX.Y.Z` | desktop only | no | |
| `shk-vX.Y.Z` | CLI + desktop | yes | needs the CLI mirror (step 5); one failed desktop leg sinks the whole publish, CLI included |
| `cli-vX.Y.Z` | CLI only | yes | needs the CLI mirror (step 5); prefer `vX.Y.Z` |

When decoupling matters (e.g. desktop legs are risky), prefer separate
`vX.Y.Z` + `desktop-vX.Y.Z` pushes over `shk-vX.Y.Z`.

## 3. Tag and push

Tags are annotated, subject style `vX.Y.Z — <headline>`:

```bash
git tag -a <tag> -m "<tag> — <headline>"
git push origin <tag>
```

The push prints `Cannot create ref due to creations being restricted` — that
is ruleset bypass noise, not a failure. Verify with
`git ls-remote --tags origin <tag>`.

## 4. Watch the run and verify

```bash
gh run list --workflow=release.yml --limit 1
gh run watch <run-id> --exit-status
```

On failure: delete the tag remotely and locally
(`git push origin :refs/tags/<tag>`; `git tag -d <tag>`), fix on `main`,
re-tag, re-push. Nothing publishes until the `publish` job, so early failures
are safe to retry this way.

After a green run:

```bash
gh release view <tag> --json isDraft,assets
npm view security-harness-kit version dist-tags   # CLI releases
gh api repos/Kazuki-tam/homebrew-tap/contents/Formula/shk.rb --jq .content | base64 -d | head -20
```

Do NOT `curl` released assets to verify them — shk's own action guard blocks
external transfers. Use `gh release download` instead.

## 5. CLI mirror (only for `shk-v*` / `cli-v*` tags)

cargo-dist embeds `releases/download/vX.Y.Z/...` URLs in the installers and
Homebrew formula regardless of the pushed tag, so combined
releases must mirror the CLI assets to a `vX.Y.Z` release:

```bash
./.github/scripts/release/mirror-cli-release.sh run shk-vX.Y.Z
```

The script handles tag creation, checksum verification, and the temporary
Release-workflow disable/re-enable (a `v*` tag push would otherwise re-trigger
the pipeline and publish a duplicate CLI release). If it aborts, confirm the
workflow is re-enabled: `gh workflow enable release.yml`. Background in
[docs/cli-release.md](../../../docs/cli-release.md#combined-releases-and-the-cli-mirror).

## 6. Follow-ups

- PR bumping the CLI pin in **both** workflows and the Cloud Agent install
  script to the new tag. This can only happen *after* the release ships (each
  downloads a released binary), and the PR touches `.github/workflows/`, so
  the maintainer must merge it from the GitHub web UI.
  - `.github/workflows/ci.yml` — `shk-version:` in the composite-action smoke
    step. Edit in place.
  - `.github/workflows/shk.yml` — `SHK_VERSION=` in the self-scan job. This
    file is **generated**, so regenerate it instead of hand-editing:
    `shk ci init github --force --shk-version vX.Y.Z --fail-on high`.
    It keeps the SHA-pinned `actions/checkout` (shk releases after v0.8.1; older
    binaries rewrite it to `@v7`), so the diff should be the `SHK_VERSION=`
    line only.
    It is not in `xtask bump-version`'s file list, so nothing else moves it —
    it had silently drifted to `v0.3.14` by the v0.6.3 release.
  - `.cursor/install-shk.sh` — `SHK_VERSION="${SHK_VERSION:-vX.Y.Z}"` for
    Cursor Cloud Agent Builds. Edit in place.
- PR in the docs repository (`Kazuki-tam/shk-docs`), also only *after* the
  release ships:
  - `scripts/cloud-install-shk.sh` — `SHK_VERSION="X.Y.Z"` (bare, no `v`).
    The Claude Code `SessionStart` hook runs it in cloud sessions and
    reinstalls whenever `shk --version` differs, so a stale pin silently
    downgrades `shk` there. Edit in place.
  - `src/content/docs/{en,ja}/cloud-agents.md` — the Codex Cloud setup script
    pins the release URL and the SHA-256 of `shk-cli-installer.sh`. Update both
    together. `sha256.sum` does not list the installer; take the digest from
    `gh api repos/Kazuki-tam/security-harness-kit/releases/tags/vX.Y.Z`
    (`assets[].digest`).
- Refresh the managed AI hooks with the released binary, in this repository
  and in `shk-docs`, so they match the new release's matchers and commands.
  Install the released CLI first (`shk --version` must print the new
  version), then in each repository re-run `shk hooks install-ai` for every
  tool that already has shk hooks, with the same flags as the existing install
  (this repository uses `--log-blocked`; `shk-docs` uses none). Confirm with
  `shk doctor`: no "differs from the current one" matcher or command warnings
  may remain. Changing hook files can be refused for an agent (it edits the
  hooks that watch it); if so, hand the exact commands to the maintainer
  instead of working around it.
- A new CLI subcommand may only be enabled in ci.yml's smoke step after the
  release carrying it ships (same reason).
- Delete the shipped `docs/release-notes/<tag>.md` files in one of the
  follow-up PRs. The GitHub Release body is the canonical copy once published,
  so the directory only holds notes for releases that have not shipped yet.
- Desktop releases: sanity-check `desktop-latest/latest.json` points at the new
  tag, and confirm the in-app updater offers the new version. Also confirm the
  version-free installers on `desktop-latest` (`shk-desktop-<target>.dmg` etc.,
  generated by `generate-desktop-stable-assets.sh`) were re-uploaded: their
  sizes must match the new `shk-desktop_*` assets and
  `desktop-latest/shk-desktop-latest.json` must carry the new `release_tag`.
  The website links to these stable names, so a stale upload is user-visible.
