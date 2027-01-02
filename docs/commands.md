# Commands

This page describes the implemented `shk` CLI commands and options.

## Global options

| Option | Behavior |
|--------|----------|
| `--project-root <DIR>` | Resolve `shk.toml` and project-relative paths from `DIR` instead of the current working directory. Works with every command, so `shk --project-root /path/to/project mask < prompt.txt` uses the project policy even when invoked from elsewhere. |
| `--no-color` | Disable colored human-readable output. |

## `shk init`

Interactive first-run setup: the starter `shk.toml` policy, package-manager hardening, the Git pre-commit hook, AI editor hooks, and bundled agent skills.

```bash
shk init
shk init --strict
shk init --force
shk init --yes
shk init --yes --no-npm-hardening
shk init --yes --tool claude-code,cursor --log-blocked
shk init --yes --no-git-hook --no-ai-hooks --no-skills
```

In a terminal, `shk init` prompts for the policy profile and asks which steps to run. The policy file is written first because the hook steps require `shk.toml`. When stdin is not a terminal and no setup flags are passed, `shk init` falls back to writing only `shk.toml`.

Options:

| Option | Behavior |
|--------|----------|
| `--strict` | Use the strict starter policy profile (medium fail thresholds). |
| `--force` | Overwrite existing managed files where supported, including an existing `shk.toml`. |
| `-y, --yes` | Accept the recommended defaults without prompting. Without `--tool`, all supported AI tools are configured. |
| `--audit` | Install AI hooks in audit-only mode. Mutually exclusive with `--log-blocked`. |
| `--log-blocked` | Install blocking AI hooks that append metadata-only block entries to `.shk/audit.log`. |
| `--tool <tool>` | AI tools to configure: `claude-code`, `codex`, `cursor`, `copilot`, `antigravity`, `grok`, `opencode`, `windsurf`. Repeat the flag or separate values with commas. |
| `--no-git-hook` | Skip Git pre-commit hook setup. |
| `--no-ai-hooks` | Skip AI editor hook setup. |
| `--no-skills` | Skip bundled agent skill setup. |
| `--no-npm-hardening` | Skip package-manager supply-chain hardening, including in `--yes` mode. |
| `--global` | Write AI hooks and skills to user-level config directories. |
| `--apply-sandbox` | Apply supported AI-tool sandbox hardening while installing hooks. |

When `package.json` is detected, `shk init` can apply package-manager supply-chain hardening. For npm projects it writes project `.npmrc` settings such as `ignore-scripts=true` and `min-release-age=7`. For pnpm, Yarn, or Bun projects it writes the corresponding age-gate setting to `pnpm-workspace.yaml`, `.yarnrc.yml`, or `bunfig.toml`. An existing age gate that is already at least as strict as the default is left untouched (including its trailing comment); a weaker value is raised to the default. Repeated `.npmrc` keys are evaluated the way npm reads them (the last occurrence wins) and the shadowed earlier lines are removed on apply. Pass `--no-npm-hardening` to skip this step, including in `--yes` mode.

`shk policy init` writes only the starter `shk.toml` and skips the other setup steps:

```bash
shk policy init
shk policy init --strict
shk policy init --force
```

## `shk status`

Show a concise project health summary.

```bash
shk status
```

The status command reports whether `shk.toml` exists, whether the Git pre-commit hook and managed AI hooks are installed, whether bundled AI skills are installed, and whether a newer `shk` release is available.

Update checks are limited to `shk status` and `shk doctor version`; scan and hook commands do not contact the network for version notices.

## `shk audit`

Preview metadata-only entries from `.shk/audit.log`.

```bash
shk audit
shk audit --json
shk audit --since 7d
shk audit --tool cursor
shk audit --reason action-guard
shk audit --limit 20
shk audit --no-paths
```

The audit command summarizes local hook and secret-manager audit entries without printing raw matched values, prompt bodies, or command text. Human output includes a summary, rule/tool/reason/action-category counts, and recent events. JSON output emits the same report structure for automation.

Options:

| Option | Behavior |
|--------|----------|
| `PATH` | Project path whose `.shk/audit.log` should be read. Defaults to `.`. |
| `--json` | Print the audit preview as JSON. |
| `--since <duration>` | Limit entries to a relative duration such as `30m`, `24h`, `7d`, or `1w`. |
| `--tool <tool>` | Limit entries to `claude-code`, `codex`, `cursor`, `copilot`, `antigravity`, `grok`, `opencode`, or `windsurf`. |
| `--reason <reason>` | Limit entries to `blocked` (every block, including invalid-policy and oversized-payload blocks), `finding-threshold`, or `action-guard`. |
| `--limit <n>` | Limit the recent event rows. Defaults to `10`. |
| `--no-paths` | Omit `display_path` from recent event rows. |

`shk audit` is read-only. If the log is missing, it exits successfully and prints setup guidance. Invalid JSON lines are skipped and counted as parse warnings.

## `shk mcp audit`

Statically inspect MCP server configuration files without starting servers, resolving commands, expanding variables, or making network requests.

```bash
shk mcp audit
shk mcp audit path/to/project
shk mcp audit --json
shk mcp audit --sarif
shk mcp audit --global
shk mcp audit --fail-on medium
```

The default scan is limited to project-local files. `--global` additionally reads user-level files under the current user's home directory. Missing files are silently skipped.
Configuration reads are capped at 1 MiB and 1,000 server entries per file, and must remain inside the selected project or home scope after path resolution. Escaping symbolic links, oversized files, excessive server maps, and non-regular files produce `mcp.config_unreadable` instead of being read. On Unix, hard-linked configuration files are also rejected. Such a file exists but was not audited (and a client may still load it), so for a project-scope file the finding is `high` and fails the default `--fail-on high` threshold; padding a repository's configuration past the limits does not make the audit pass. For a user-scope file read with `--global` (for example a large `~/.claude.json`) the same finding is `low`, because the file is not repository content and can legitimately exceed the limits. The message names the cause (too large, too many server entries, hard-linked, outside the audited scope, not UTF-8, not a regular file). A file that is simply not valid JSON/TOML stays `low`.

Project configuration locations:

| Client | File | Server map |
|--------|------|------------|
| Claude Code | `.mcp.json` | `mcpServers` |
| Cursor | `.cursor/mcp.json` | `mcpServers` |
| VS Code / Copilot | `.vscode/mcp.json` | `servers` |
| Codex | `.codex/config.toml` | `mcp_servers` |
| Grok Build | `.grok/config.toml` | `mcp_servers` |

Additional locations with `--global`:

| Client | File |
|--------|------|
| Claude Code | `~/.claude.json` |
| Claude Desktop (macOS) | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Cursor | `~/.cursor/mcp.json` |
| Codex | `~/.codex/config.toml` |
| Grok Build | `~/.grok/config.toml` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |

Rules:

| Rule | Severity | Detects |
|------|----------|---------|
| `mcp.npx_auto_install` | medium | Automatic package installation with `npx -y` / `npx --yes` (also `npm exec -y`) |
| `mcp.unpinned_package` | medium | `npx`, `npm exec`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, or `pipx run` packages without an exact version |
| `mcp.shell_wrapper` | medium | Shell wrappers using `-c` or `/c` |
| `mcp.local_unpinned_executable` | low | Relative or non-system executable paths without integrity verification |
| `mcp.broad_filesystem_scope` | high / medium | Filesystem servers exposing `/` or the user's home directory |
| `mcp.http_no_tls` | high | Non-loopback remote endpoints using `http://` |
| `mcp.secret_in_url` | high | Sensitive query parameter names in a URL |
| `mcp.unknown_transport` | info | Entries with neither a command nor a URL |
| `mcp.config_unreadable` | high / low | `high`: an existing project-scope file skipped by the read limits (oversized, too many servers, hard-linked, escaping or non-regular, not UTF-8, unreadable). `low`: the same for a user-scope (`--global`) file, or a file that cannot be parsed. The message names the cause |
| `mcp.env_file_unreadable` | low | An existing `--env-file` target that escapes the selected scope or cannot be safely read |

The package-runner rules compare the executable name without a `.cmd`, `.exe`, `.bat`, or `.ps1` suffix and look through `cmd /c`, `sh -c`, PowerShell `-Command`, and `env` wrappers. Known value-taking runner options (for example `--registry <url>` or `uvx --python <version>`) are skipped when locating the package argument.

Configured argument, process-variable, header, and URL values also pass through the existing secret rule engine. References such as `${VAR}`, `$VAR`, and `${input:token}` are not treated as plaintext values. Existing `[[allowlist]]` entries apply. Reports contain no process-variable values, header values, or raw matches.

Files named by a server's `--env-file <path>`, `--env-file=<path>`, or `--envfile` argument are also read and scanned with the secret and dotenv rules. Those findings keep their normal `secret.*` / `env.*` rule ids, with the message rewritten to name the server and client. Relative paths resolve against the config file's directory, `~/` is expanded, `${VAR}`-style references are not followed, and a missing file is skipped. See [MCP Configuration Audit](detection-model.md#mcp-configuration-audit).

`--json` returns `findings`, `summary.by_severity`, and a redacted `servers` inventory. `--sarif` emits SARIF 2.1.0 using the same rule metadata shape as `shk scan --sarif`. The two output flags are mutually exclusive. Human output hides informational findings unless `--verbose` is passed.

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | No finding meets the active threshold (default `high`). Parse failures below the threshold remain findings and do not abort the audit. |
| `1` | At least one finding meets the active threshold. |
| `2` | Runtime or argument error, such as an invalid audit path. |

## `shk deps`

> **Experimental.** Rule ids, setting names and output details may still change. Only Cargo (`Cargo.lock`) is supported.

Check the packages pinned in `Cargo.lock` against known vulnerabilities, malicious-package reports and RustSec informational advisories. The audit itself is offline: it matches the lockfile against a local advisory index. Only `shk deps update` and `shk deps audit --update` use the network, and they download the whole public advisory dump, so nothing about your dependencies is sent anywhere.

```bash
shk deps update
shk deps audit
shk deps audit path/to/project
shk deps audit --update --sarif
shk deps audit --json --fail-on medium
```

### `shk deps update`

Downloads the [OSV](https://osv.dev) crates.io dump (RustSec and GitHub advisories, and OpenSSF malicious-package reports), builds the index from it and replaces the existing one. It prints one line:

```text
osv:crates.io  updated  3,099 records
```

When records in the dump could not be read, the line ends with ` (N unreadable skipped)`; an update in which more than 1% are unreadable fails.

The download is HTTPS only, does not follow redirects, is limited to 64 MiB and times out after 60 seconds. On any failure the command exits `2` and the existing index stays in use.

The index lives in the user cache directory (`~/.cache/shk/deps` on Linux, `~/Library/Caches/shk/deps` on macOS, `%LOCALAPPDATA%\shk\deps` on Windows), not in the project.

| Environment variable | Purpose |
|----------------------|---------|
| `SHK_DEPS_CACHE_DIR` | Use another cache directory, for example one a CI cache restores. |
| `SHK_DEPS_OSV_URL` | Base URL of a mirror of the OSV dumps (HTTPS only, without a query or fragment). The dump is fetched from `<base>/crates.io/all.zip`. |
| `SHK_DEPS_NOW` | Fix the current time (RFC 3339), for tests. |

A value these variables do not accept is an error (exit `2`), also for `shk deps audit --update`.

Whoever can write the cache directory decides what the audit sees: the index is not signed. Share `SHK_DEPS_CACHE_DIR` only between jobs you trust, or run `--update` in the job that audits.

### `shk deps audit`

| Option | Behavior |
|--------|----------|
| `PATH` | Directory to look for `Cargo.lock` files in. Default `.`. |
| `--json` | Print the JSON report. |
| `--sarif` | Print SARIF 2.1.0. Mutually exclusive with `--json`. |
| `--fail-on <severity>` | Override the threshold: `info`, `low`, `medium`, `high`, `critical`. |
| `--update` | Download the advisory data first. If that fails, the audit continues with the existing index and reports `deps.data_stale`. |
| `--verbose` | Also show `info` findings in human output. |

```text
Dependency audit: 1 lockfile, 676 packages (8 skipped), data checked 2026-11-28 02:38 UTC

8 findings

LOW   deps.unmaintained  Cargo.lock:3617    proc-macro-error 1.0.4: RUSTSEC-2024-0370 proc-macro-error is unmaintained
...
0 critical, 0 high, 0 medium, 8 low, 0 info
Suppressed 1 finding(s) by [[deps.ignore]].
```

Which lockfiles are audited:

- Every `Cargo.lock` below `PATH` (the name is matched without regard to letter case), found the way `shk scan` lists files: `.ignore` files are not honoured and a tracked file is found even when a `.gitignore` rule matches it.
- A `Cargo.lock` directly in `PATH` is audited even when Git ignores it, as libraries usually do. An ignored, untracked lockfile in a subdirectory is not found; name that directory as `PATH`.
- `[scan].exclude` applies; `[scan].include` does not. `target/` and `node_modules/` are always skipped.
- The policy (`shk.toml`) is read from the working directory when `PATH` is inside it, and from `PATH` otherwise, as for `shk scan`. A local `[[deps.ignore]]` never applies to another project.

Which packages are audited:

| `source` in `Cargo.lock` | Audited | Counted as |
|--------------------------|---------|------------|
| crates.io (`registry+https://github.com/rust-lang/crates.io-index`, `sparse+https://index.crates.io/`) | yes | `audited` |
| `git+...` | no | `skipped.git` |
| another registry | no | `skipped.registry` |
| none (workspace member, path dependency, crate `[patch]`ed to a path) | no | `skipped.local` |

A crate replaced by a path through `[patch]` is not reported even when the crates.io version has an advisory: the replacement is taken to carry the fix. `cargo audit` reports such a crate.

Rules:

| Rule | Severity | Detects |
|------|----------|---------|
| `deps.malicious` | critical | A version reported as malicious (an OpenSSF `MAL-` record or a RustSec advisory in the `malicious` category) |
| `deps.vulnerable` | from CVSS | A version with a known vulnerability. Without a CVSS score in any record of the advisory, the severity is `high` |
| `deps.source_unreadable` | high | A lockfile that could not be audited: not valid, an unsupported lockfile version, larger than 8 MiB, or a symbolic link while `[scan].follow_symlinks` is off |
| `deps.unsound` | medium | RustSec `informational = "unsound"` |
| `deps.unmaintained` | low | RustSec `informational = "unmaintained"` |
| `deps.data_stale` | low | The advisory data was last fetched more than `[deps].stale_after_hours` ago, has no recorded fetch time, or `--update` failed |
| `deps.notice` | info | RustSec `informational = "notice"` |
| `policy.deps_ignore_expired` | low | A `[[deps.ignore]]` entry past its `expires` date, or with one that is not a date. It no longer suppresses |
| `policy.deps_ignore_invalid` | low | A `[[deps.ignore]]` entry without `expires` matched a `deps.malicious` finding, which it does not suppress |
| `policy.deps_unknown_key` | low | An unknown key in `[deps]` or `[[deps.ignore]]`, which is ignored |

See [Dependency Audit](detection-model.md#dependency-audit) for how advisories are matched and merged, and [Dependency Audit Settings](configuration.md#dependency-audit-settings) for the threshold and exceptions.

`--json` returns `findings`, `summary` (`total`, `by_severity`, `suppressed`), the `inventory` per lockfile and the `data` freshness. Findings tied to an advisory carry a `dependency` object (`package`, `version`, `advisory_id`, `aliases`, `fixed`, `url`). `--sarif` puts the same object in `properties.dependency`.

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | No finding meets the threshold. Also when no `Cargo.lock` is found. |
| `1` | At least one finding meets the threshold. |
| `2` | The audit could not run: `PATH` is not a directory, `shk.toml` or an option is invalid, or there are crates.io packages to audit and no usable index (run `shk deps update`). Nothing is written to standard output. |

Stale data does not fail a run by default: `deps.data_stale` is `low`. A CI job that must not pass on old data can use `--update` together with `--fail-on low`, or check `data` in the JSON report.

GitHub Actions, with SARIF uploaded to code scanning:

```yaml
- name: shk deps audit
  id: audit
  shell: bash
  run: |
    set +e
    shk deps audit --update --sarif > deps-audit.sarif
    code=$?
    set -e
    echo "code=$code" >> "$GITHUB_OUTPUT"
    if [ "$code" -gt 1 ]; then exit "$code"; fi

- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: deps-audit.sarif
    category: shk-deps

- if: steps.audit.outputs.code != '0'
  run: exit 1
```

The upload needs `security-events: write`. Keep the `category`: the SARIF tool name is `shk`, the same as for `shk scan --sarif`, and two uploads without distinct categories replace each other. In SARIF, `deps.vulnerable` is split into one rule per severity (`deps.vulnerable/high`, …) because code scanning takes an alert's severity from its rule. Each result carries a fingerprint (`partialFingerprints.primaryLocationLineHash`) made from the lockfile, the package and the advisory, without line or version, so that an alert can stay the same alert when the lockfile shifts. Two versions of one package under the same advisory share that fingerprint; GitHub still lists them as two alerts. A pull request from a fork cannot upload: its token has no `security-events: write`.

Run the audit on a schedule as well as on pull requests: a new advisory can affect a lockfile that has not changed.

## `shk completions`

Generate shell completion scripts.

```bash
shk completions bash > /usr/local/etc/bash_completion.d/shk
shk completions zsh > "${fpath[1]}/_shk"
shk completions fish > ~/.config/fish/completions/shk.fish
```

Supported shells are `bash`, `zsh`, `fish`, `powershell`, and `elvish`.

## `shk scan`

Scan a repository or path for secrets, PII, and configured custom rules. Text is also extracted from supported document formats: `.docx`, `.xlsx`, `.pptx`, and text-layer `.pdf` files.

```bash
shk scan
shk scan ./src
shk scan . --json
shk scan . --json --with-value-hash
shk scan . --sarif
shk scan . --sarif --audit
shk scan . --verbose
shk scan . --fail-on medium
shk scan . --include-binary
shk scan . --follow-symlinks
shk scan --artifacts dist
shk scan customers.csv --table
shk scan --staged
shk scan . --changed-since origin/main
shk scan --git-history
shk scan --git-history --preview
shk scan --git-history --ref HEAD~50..HEAD
shk scan --git-history --since 30.days.ago
shk scan . --no-color
```

Options:

| Option | Behavior |
|--------|----------|
| `PATH` | Path to scan. Defaults to `.`. |
| `--json` | Print a JSON report. |
| `--sarif` | Print SARIF 2.1.0 for GitHub code scanning and compatible tools. Cannot be combined with `--json`. |
| `--audit` | Report findings but always exit `0` for findings. Runtime and configuration errors still fail. In hook mode, also append metadata-only audit entries. |
| `--with-value-hash` | Include deterministic value hashes in JSON/SARIF output. Use only when reports are handled as sensitive artifacts. |
| `--verbose` | Include informational skip findings in human-readable output. |
| `--fail-on <severity>` | Override the configured failure threshold. Valid values: `info`, `low`, `medium`, `high`, `critical`. |
| `--include-binary` | Scan binary-looking files instead of reporting `scan.binary_skipped` info findings. |
| `--follow-symlinks` | Follow symlinks during traversal. |
| `--artifacts` | Scan build output (bundles, source maps) for secrets embedded at build time. See [Scanning build output](#scanning-build-output). Cannot be combined with `--staged`, `--changed-since`, `--git-history` (or its `--preview`, `--ref`, `--since`, `--max-commits` options), or `--hook-mode`. |
| `--table` | Also report which columns of `.csv`, `.tsv`, and `.xlsx` files look sensitive. See [Finding sensitive columns](#finding-sensitive-columns). Works with `--staged` and `--changed-since`. Cannot be combined with `--artifacts`, `--git-history` (or its options), `--sarif`, or `--hook-mode`. |
| `--no-header` | With `--table`, treat the first row as data. |
| `--delimiter <char>` | With `--table`, the delimiter of all `.csv` and `.tsv` files: one ASCII punctuation character, or `tab`. By default a comma, or a tab in `.tsv` files. |
| `--staged` | Scan Git-staged files. Intended for pre-commit usage. |
| `--changed-since <rev>` | Scan files changed on the current branch since the merge base with `<rev>`, using `git diff <rev>...HEAD`. Intended for PR/CI scans. |
| `--git-history` | Scan committed Git history reachable from refs. Reports paths as `<commit>:<path>`. |
| `--preview` | With `--git-history`, print candidate commit/path/blob counts and sample paths without scanning blob contents. |
| `--ref <rev>` | With `--git-history`, scan a Git revision or revision range instead of `--all`, e.g. `main` or `HEAD~50..HEAD`. |
| `--since <date>` | With `--git-history`, limit history to commits newer than a Git date expression, e.g. `30.days.ago` or `2026-01-01`. |
| `--max-commits <n>` | With `--git-history`, limit history traversal to the most recent `n` commits in the selected scope. |
| `--no-color` | Disable colored human-readable output. This is a global option. |

Traversal notes:

- Hidden files and directories (`.env`, `.envrc`, `.npmrc`, …) are scanned. The `.git` directory itself is always skipped.
- `.gitignore` and `.git/info/exclude` rules are honored inside Git repositories for untracked files. Because `shk doctor` recommends keeping `.env` in `.gitignore`, a gitignored, untracked `.env` in a Git repository is not part of a directory scan — pass it explicitly (`shk scan .env`) to scan it anyway.
- A file that Git tracks is scanned even when a `.gitignore` rule matches it (`git add -f`). The tracked files come from `git ls-files`; when Git is unavailable or the listing fails, only the ignore rules apply. Tracked files with non-UTF-8 names and the contents of submodules are not added this way. `.ignore` files (a ripgrep convention) are not honored: the scanned tree cannot switch the scan off with one. Use `[scan].exclude` in `shk.toml` to leave paths out.
- When every file in a scan target is left out, by `[scan]` include/exclude patterns (for example `shk scan dist` under the default excludes) or, for a directory target, by Git ignore rules or symlinks that are not followed, the scan reports an info finding `scan.target_excluded` instead of a bare "No findings.". The message names every cause, and an excluded file target is not listed in `scanned_paths`. It is shown without `--verbose`. JSON includes it in `findings`. SARIF reports it as `level: note` with security-severity `0.0`. It fails the scan only with `--fail-on info` (or `scan_fail_on = "info"`). `--hook-mode`, `--staged`, `--changed-since`, and `--git-history` do not emit it. Hook mode still scans the contents of an excluded path and still blocks when that content meets the hook threshold.
- With `--follow-symlinks` (or `[scan].follow_symlinks`), a symlink to a directory above the scan root is a filesystem loop. `shk` reports `scan.walk_error` and does not descend into it, so the scan does not continue through that link into the rest of the filesystem. A symlink to a directory outside the root that does not contain the root is still followed.

`--git-history` scans committed blobs from Git history, not the working tree or index. By default it uses `git log --all`, so local branches, tags, and remote-tracking refs are considered. Deleted secrets can still be detected because the older blob is read from the commit where the file existed. Uncommitted changes and unreachable objects are not scanned.

`--changed-since` scans the current working-tree content for files listed by Git in the selected branch diff. Deleted files are skipped, and untracked files are not included. Use a stable base such as `origin/main` in pull request CI.

Use `--preview` before a broad history scan to see the selected scope, candidate commit/path counts, unique blob count, policy-filtered blob count, and up to 10 sample `<commit>:<path>` labels. With `--json`, preview emits the same metadata as machine-readable JSON and exits `0`.

Document scan notes:

- Office findings are labelled as `<file>:<internal-entry>`, for example `report.docx:word/document.xml` or `workbook.xlsx:xl/sharedStrings.xml`. Use the same label in `[[allowlist]].path` when suppressing a finding by path.
- PDF findings are labelled with the PDF file path itself, for example `report.pdf`.
- PDF support uses the embedded text layer. Image-only PDFs are not OCRed; they produce `scan.document_text_empty` when no extractable text is found.

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | No findings at or above the active threshold, audit mode reported findings, or command completed successfully. |
| `1` | Scan findings met or exceeded the active threshold. |
| `2` | Blocking AI pre-hook triggered, or a scan runtime or configuration error occurred. |

### Scanning build output

A regular scan leaves build output out: the default excludes cover `dist/`, `build/`, and `coverage/` at the project root, build directories are usually gitignored, and bundles often exceed the 1 MiB file limit (nested build directories such as `packages/web/dist/` are scanned, but large bundles there are skipped as `scan.file_too_large`). Secrets that a bundler inlined into shipped JavaScript or into a source map's `sourcesContent` are therefore not checked. Run a separate scan of the build output after the build:

```bash
npm run build
shk scan --artifacts dist
```

With `--artifacts`:

- `.gitignore`, `.git/info/exclude`, global Git excludes, and `.ignore` files are not honored. A `shk.toml` inside the build directory is not loaded unless that directory is the policy root.
- `[scan].include` and `[scan].exclude` do not apply. `[scan].artifact_exclude` is used instead and is matched against paths relative to the scanned directory (by default `.git/`, `node_modules/`, media, and fonts are left out). Directories named by a pattern of the form `**/<name>/**`, such as `**/node_modules/**`, are not descended into. A file target (`shk scan --artifacts dist/app.js`) is matched by its file name, as a scan of its directory would match it; its findings are still reported as `dist/app.js`.
- The per-file size limit is the larger of `[scan].max_file_size_bytes` and `[scan].artifact_max_file_size_bytes` (32 MiB by default), and never above 128 MiB (134217728). `artifact_max_file_size_bytes` of `0` uses the 32 MiB default. A value above 134217728 is clamped to that cap. Either case adds a low finding `policy.artifact_max_file_size_bytes` and does not fail policy load. A file over the limit is `scan.file_too_large`, and the message names the key that set the limit. Office and PDF documents keep the regular `max_file_size_bytes`, because text extraction can use far more memory than the file's size; larger ones are `scan.file_too_large`.
- Symlinks inside the tree are not followed unless `--follow-symlinks`. When a directory scan leaves symlinked files unread, it reports one info `scan.symlink_skipped` for the directory with their count. Naming a symlink file whose target is outside that file's directory reports info `scan.symlink_skipped` for the link (not listed in `scanned_paths`) and does not read it. A symlink in PATH itself, the directory or a parent directory of a file target, is canonicalized and followed, the same way `shk scan` canonicalizes any target.
- Allowlist entries, inline suppressions, thresholds, and finding paths are unchanged: paths are still reported relative to the project root, such as `dist/assets/index.js`.

`shk scan --artifacts .` scans the whole tree, build output included, without honoring `.gitignore`, so other ignored directories (for example a Rust `target/`) are read too. Point `--artifacts` at the build directory where you can.

Context lines in JSON output are redacted and cut to 200 characters, so a minified bundle does not copy whole multi-megabyte lines into the report. A line up to 32 KiB is redacted in full. For a longer line only the start is redacted, cut at a separator, and it is shown only when a 16 KiB and a 32 KiB start give the same display; otherwise it is shown as `[REDACTED: long line]`. A reported match of 16 KiB or more on such a line is redacted by its position, so a value that only matches past the start is not shown.

### Finding sensitive columns

The detection rules look at values, so a column of contract amounts or diagnoses says nothing to them. `--table` answers a different question before you hand a table to an AI tool or anyone else: which columns should I look at?

```bash
shk scan customers.csv --table
```

```text
MED   pii.email  customers.csv:2 (F2, +11 more)    Email address detected
MED   confidential.customer_name  customers.csv:1 (column B)    Column of customer names (顧客名)
HIGH  pii.health_information  customers.csv:1 (column D)    Column of health information (健康情報)

Table customers.csv: 120 records, 7 columns, with a header
  Free text, check by eye: E
  Unknown, check by eye or name them in [table.columns]: G
```

Everything is local and deterministic; no model is involved. A column is classified by the first of these that applies:

1. `[table.columns]` in `shk.toml` (see [Table settings](configuration.md#table-settings)).
2. Its name, if it is in the built-in dictionary of Japanese and English column names. Letter case, full or half width, spaces, `_`, and `-` do not matter; otherwise the whole name has to match.
3. Its values, if at least 80% of the first 100 (and at least 3) are email addresses or phone numbers.

| Category | Severity | Example names |
|----------|----------|---------------|
| `pii.person_name` | medium | `氏名`, `担当者`, `first_name` |
| `pii.address` | medium | `住所`, `所在地`, `billing address` |
| `pii.email` | medium | `メール`, `email` |
| `pii.phone` | medium | `電話番号`, `tel` |
| `pii.employee_id` | medium | `社員番号`, `emp_no` |
| `pii.customer_id` | medium | `顧客ID`, `会員番号` |
| `pii.health_information` | high | `病歴`, `診断名`, `diagnosis` |
| `pii.financial_information` | high | `年収`, `給与`, `annual_income` |
| `secret.credential_column` | high | `暗証番号`, `パスワード`, `password` |
| `confidential.customer_name` | medium | `顧客名`, `取引先` |
| `confidential.contract_amount` | medium | `契約金額`, `受注金額` |
| `free_text` | not a finding | `備考`, `メモ`, `notes` |

- **A clean result is not proof.** It means that no column was recognized. Look at the free text and unknown columns yourself.
- **Column findings count.** They are judged by `--fail-on` like any other finding, so a high column makes the scan exit `1` by default. Path and rule `[[allowlist]]` entries apply to them; entries with a `value_hash` do not. In Excel files their path is that of the workbook, without the internal part.
- **Column names are never printed**, because a name such as "review of <person>" can itself be personal data. Reports give the column's letter.
- The first row that is not blank is taken as the header, unless it holds an email address or phone number or looks like the rows below it. In CSV and TSV files a title above the header therefore hides the names. In Excel sheets, the first ten rows that are not blank are searched for the one with the most known names (at least two, below the first row), and the rows above it are left out.
- Columns without any value are not reported.
- Rows whose cells are uncertain (see [Cells in tables](detection-model.md#cells-in-tables)) are left out, and `table.ambiguous_structure` (low) and `table.irregular_row` (info) become findings.
- `.csv`, `.tsv`, and `.xlsx` files up to 16 MiB are scanned, instead of the regular 1 MiB; `[table].max_file_size_bytes` changes that. For Excel files this is the compressed size. A sheet can hold up to 32 MiB of XML, and all sheets together 256 MiB; larger files are reported as `scan.file_read_error` and not checked. Tables that could not be checked are listed at the end of the output.
- In Excel files, every sheet is a table of its own, hidden sheets included. Sheets are given by number, because their names can hold customer names, and hidden sheets, rows, and columns are marked `hidden`. Formulas are judged by their saved results. Comments, shapes and text boxes, and sheet names are not read. `.xls`, `.xlsm`, and `.xlsb` files are not read at all.

With `--json`, `version` stays `1`. Findings get `engine` (`static` for the detection rules, `table` for columns and table structure), column findings get `classified_by` (`config`, `dictionary`, or `shape`), and `tables` describes every table with all its columns.

## `shk allowlist suggest`

Generate `[[allowlist]]` TOML snippets from a JSON scan report. Suggestions include rule and path metadata, and can include `value_hash` when the report was produced with `--with-value-hash`. Raw matched values are never printed.

```bash
shk scan . --json --fail-on critical > report.json
shk allowlist suggest --from report.json
shk scan . --json --with-value-hash --fail-on critical > report-with-hashes.json
shk allowlist suggest --from report-with-hashes.json --value-hash --reason "Intentional fixture" --expires 2026-12-31
```

Options:

| Option | Behavior |
|--------|----------|
| `--from <file>` | Read a `shk scan --json` report. Use `-` to read from stdin. |
| `--value-hash` | Include `value_hash = "sha256-hmac:..."` when available, for value-specific suppression. |
| `--reason <text>` | Fill the `reason` field in generated entries. |
| `--expires <YYYY-MM-DD>` | Add an expiration date to generated entries. |

`value_hash` is deterministic and keyed by public rule IDs, so low-entropy values such as common email addresses or phone numbers may be recoverable by dictionary attack. Do not upload reports containing value hashes to third-party systems unless that exposure is acceptable.

## `shk scan --hook-mode`

Read an AI tool hook JSON payload from stdin, scan the extracted hook body, and print tool-specific hook output.

```bash
shk scan . --hook-mode cursor < payload.json
shk scan . --hook-mode claude-code --audit < payload.json
shk scan . --hook-mode cursor --log-blocked < payload.json
shk scan . --hook-mode codex < payload.json
shk scan . --hook-mode codex --post < payload.json
shk scan . --hook-mode copilot < payload.json
shk scan . --hook-mode antigravity < payload.json
shk scan . --hook-mode windsurf < payload.json
shk scan . --hook-mode grok < payload.json
```

Supported hook mode tools are `claude-code`, `codex`, `cursor`, `copilot`, `antigravity`, `grok`, `opencode`, and `windsurf` (Windsurf Cascade). Cascade ignores hook stdout, so `--hook-mode windsurf` signals a block via exit code 2 + a stderr message rather than a stdout decision payload. Grok Build `PreToolUse` blocks with `{"decision":"deny","reason":...}` and exit 2. `UserPromptSubmit` blocks with `{"decision":"block","reason":...}` (exit 2 also blocks). `PostToolUse` is non-blocking and reports finding counts via `additionalContext`.

Hook mode notes:

- Candidate file bodies are never skipped as binary, by extension or by content (an ordinary `shk scan` skips files with a NUL in the first 8 KiB). A file is read as UTF-8 with invalid sequences replaced, whatever its encoding, and without its NUL bytes: a NUL that is the empty part of a UTF-16 or UTF-32 code unit (a lone NUL, or a run of three, with the same one code unit away) is dropped, which recovers such text, and any other run of NUL bytes is read as a line break, so NUL-separated values (such as `/proc/<pid>/environ`) are not joined into one word. UTF-16 with a byte order mark is decoded. A file without a NUL in its first 8 KiB is scanned whole. If a file with one is more than 2% undecodable bytes, control codes, and separating NUL bytes (an image, an archive, a compiled object), it is scanned as its runs of at least 6 printable ASCII characters, like `strings`, up to the first 256 KiB of them. So a NUL byte cannot hide a text file, and random data is not read as text. A file outside the repository, or reached through a symlink that leaves it, is scanned too when the call only reads (Cursor `beforeReadFile` counts as a read); its findings are logged under the tool's virtual label, and path-scoped policy matches it by absolute path with forward slashes (for example `[[allowlist]] path = "/home/me/.cargo/registry/**"` or `path = "C:/Users/me/.cargo/registry/**"`, with a `rule_id`). Allowlist entries without a `path`, and globs that start with `**/`, cover such files as they cover files in the repository. An outside file that cannot be read is left to the tool. Of a file larger than 16 MiB, only the first 16 MiB are read when it is outside the repository or looks binary (a NUL in its first 8 KiB); a larger text file inside the repository is read whole. Hook file-body extraction does not perform OCR or document text extraction; use ordinary `shk scan` for supported documents.

- Tool-argument text taken from a hook payload is limited to 2 MiB per event (prompts are scanned whole); each distinct string counts once, and files the payload references are read from disk without counting against it. A pre-tool or permission event over the limit is denied with "tool input too large to scan in full" even when the part that fits is clean, and `--log-blocked` records it with reason `payload_too_large`. Post and `--audit` scans never block on it.
- `--hook-mode` cannot be combined with `--staged`, `--changed-since`, or `--git-history`.
- `--audit` appends metadata-only JSON lines to `.shk/audit.log`, always exits `0`, and requires a project `shk.toml`.
- `--log-blocked` keeps pre-hook blocking behavior, appends metadata-only blocked entries to `.shk/audit.log`, and requires a project `shk.toml`. Combined with `--post`, it writes non-blocking post audit entries.
- `--post` is non-blocking and always exits `0`. It reports findings in tool output for review. With `[hooks] mask_tool_output = true`, it also replaces values at or above `[mask] min_severity` in the tool output with `[REDACTED]` for Claude Code, Codex, and Copilot CLI, and pre hooks block a write that puts a `[REDACTED]` marker back into a file (`hook.redaction_marker_write`); see [Hooks Settings](configuration.md#hooks-settings). Claude Code `Read` is scanned by the post hook only while that setting is on, as the pre hook has already judged the file.
- Cursor pre-hook scans use the pre-commit threshold by default.
- Codex `UserPromptSubmit` payloads are scanned when `hook_event_name` is `UserPromptSubmit`; blocks return `{"decision":"block","reason":...}`.
- Claude Code `UserPromptSubmit` blocks exit `0` with `{"decision":"block","reason":...,"hookSpecificOutput":{"suppressOriginalPrompt":true}}` on stdout: Claude Code only parses that JSON on exit 0, the `reason` (rule ids, severities, prompt line numbers, and how to fix) is displayed to the user, and `suppressOriginalPrompt` keeps the sensitive prompt text out of the block message. The prompt is still blocked and erased.
- Project-local Codex hooks installed by `shk hooks install-ai --tool codex` scan `$(git rev-parse --show-toplevel)` instead of `.` so subdirectory starts still resolve the repo root.
- Each file a pre-hook payload names is scanned under its own repository-relative path. When the tool is a local write tool, matched by name per editor (Claude Code `Write` / `Edit` / `MultiEdit` / `NotebookEdit` and the filesystem MCP server as `mcp__filesystem__write_file` / `mcp__filesystem__edit_file`; Copilot CLI `create` / `edit`; Copilot in VS Code file edit tools; Grok Build `search_replace`; OpenCode `write` / `edit` / `multiedit`; Antigravity `write_to_file` / `replace_file_content` / `multi_replace_file_content`; Windsurf `pre_write_code`; Cursor `beforeReadFile`, whose `content` is the file being read), the text it writes to that file is scanned with it (`content`, `new_source`, `file_text`, `newCode`, `code`, `CodeContent`, and edit text). A write that creates a new file is scanned under the virtual label, because there is no file to match yet. All other payload text, including everything an MCP or other tool sends alongside a path, is scanned under the tool's virtual label (for example `<claude-hook>`), so a path-scoped `[[allowlist]]` entry or rule path filter for a file only covers that file and what a local write tool writes to it. The audit log names the file whose text caused a block, or the virtual label when payload text or several files did. Post hooks scan the tool's output under the file's path when the call read exactly one file, otherwise under the virtual label.
- File edits are scanned as the file will look after the edit. For local write tools, pre hooks apply replace-style edits (Claude Code, Windsurf, and Grok Build `search_replace` `old_string` / `new_string`, including `MultiEdit` `edits[]`; Copilot CLI `old_str` / `new_str`; Copilot in VS Code `oldString` / `newString`, including `replacements[]`; OpenCode `edit` and `multiedit` `edits[]` `oldString` / `newString`; the filesystem MCP server's `edit_file` `oldText` / `newText`; Antigravity `TargetContent` / `ReplacementContent`, including `ReplacementChunks[]`) to the target file body and scan the result, so inserted text keeps the file's inline `shk-ignore` comments, and an edit that removes a finding is not blocked by it. On a file with CRLF line endings, a multi-line `old` text written with `\n` is matched with CRLF line endings, as the editors do. When the target is not read (outside the repository or missing), the `old` text is empty or not found, the edit names more than one path, applying it would grow the file by more than the 2 MiB hook text budget, or earlier edits to the same file already used the edit work budget (128 MiB of file text searched and rewritten), only the new text is scanned; any other tool's edit (for example an MCP tool editing a remote document) is scanned as payload text, `old` text included. Codex `apply_patch` sends its patch as `command`, which is already scanned.
- Pre hooks decode tool-argument envelopes sent as a JSON-encoded string (Copilot CLI `toolArgs`; `tool_input` from Cursor MCP hooks or Copilot's VS Code-compatible format when it is a string), so file paths, edits, and action-guard commands inside them are checked like object payloads. Every string in a pre-hook argument envelope (`tool_input`, Copilot CLI `toolArgs`, Grok Build `toolInput`, and Antigravity `toolCall.args` through the `args` text key), whether sent as an object or a string, is scanned, except path arguments that named a file read for the scan and edit pairs, which are handled as edits (applied to the file for local write tools, otherwise scanned as payload text). As a result, Copilot CLI `view` of a file with a blocking finding is denied like Claude Code `Read`, and Cursor MCP calls whose arguments name such a file are denied too. Post hooks read the payload as sent.
- Copilot `preToolUse` and `permissionRequest` denials are returned through stdout JSON with exit `0`, matching Copilot's hook contract. `userPromptSubmitted` output is not processed by Copilot, so prompt scan blocks are advisory warnings.
- Antigravity `PreToolUse` payloads (`{"toolCall":{"name":...,"args":{...}}}`) are parsed with their PascalCase argument names (`CommandLine`, `TargetFile`, `CodeContent`, `Url`, ...). Blocks return `{"decision":"deny","reason":...}`; allows return `{"decision":"allow"}`. Antigravity post hooks always print `{}` because that is the PostToolUse output schema; post scans can still log runtime error text when present.
- Windsurf Cascade payloads use `agent_action_name` plus nested `tool_info` (`command_line`, `user_prompt`, `mcp_tool_arguments`, `mcp_result`, `file_path`, and edit strings). Blocks use exit `2` with the message on stderr; stdout is `{}` because Cascade does not consume a decision payload.
- OpenCode payloads are produced by the managed plugin: `{"hook_event_name":"PreToolUse","tool_name":...,"tool_input":{...},"cwd":...}` (post hooks add `tool_output`, prompt hooks send `prompt`). Built-in tool arguments keep OpenCode's camelCase names (`filePath`, `command`, `content`, `oldString`, `newString`, `url`); every string in `tool_input` is scanned, so MCP arguments are covered. OpenCode 2.x uses `path` instead of `filePath`, names its shell and subagent tools `shell` and `subagent`, and runs MCP tools only inside its Code Mode `execute` tool (`tool_input.code`, JavaScript): each `tools.*` call that code makes reaches the hook as its own tool call, while its `fetch` requests do not, so the action guard blocks `execute` code that uses `fetch` (see the action guard note below). `edit` (`oldString` / `newString`, honouring `replaceAll`) and `multiedit` are applied to the target file like other replace-style edits. Blocks return `{"decision":"deny","reason":...}` (prompt: `block`) with exit 2 and the reason on stderr; allows return `{"decision":"allow"}`.

## `shk mask`

Redact sensitive values from stdin or a file.

```bash
shk mask < prompt.txt
shk mask prompt.txt
shk mask prompt.txt --output out.txt
shk mask report.docx --output report.redacted.docx
shk mask --json < prompt.txt
shk mask --redaction match < prompt.txt
shk mask --redaction partial < prompt.txt
shk mask --min-severity medium < prompt.txt
shk mask --hook-mode cursor < payload.json
```

Options:

| Option | Behavior |
|--------|----------|
| `FILE` | Optional input file. If omitted, stdin is used. |
| `--json` | Print masked content and findings as JSON. |
| `--output <path>` | Write masked content to a file. Requires `shk.toml`. |
| `--redaction full` | Replace any line containing a finding with `[REDACTED_LINE]`. |
| `--redaction match` | Replace only matched values with `[REDACTED]` (default). |
| `--redaction partial` | Replace matched values and preserve the configured prefix/suffix. |
| `--min-severity <severity>` | Override `[mask].min_severity` for this run. Defaults to `medium`. |
| `--hook-mode <tool>` | Read a hook payload from stdin and print tool-specific masked hook output. |
| `--post` | Post-tool hook mode. Requires `--hook-mode <tool>`. Replaces the tool output with a masked copy in its own shape, as `shk scan --hook-mode <tool> --post` does with [`[hooks] mask_tool_output`](configuration.md#hooks-settings), for the tools and Claude Code tools listed there; for any other, it only reports the count. It does not read `mask_tool_output`: running `shk mask` is the request to mask. |
| `--pseudonymize` | Replace selected PII with deterministic HMAC tokens instead of `[REDACTED]`. Requires `--output` unless `--dry-run`. Supports CSV/TSV, xlsx table mode, and text mode (stdin, `.txt`, `.md`, `.docx`, `.pptx`, or `--mode text`). |
| `--columns <SPEC>` | Table mode: set `Name:kind` pairs (example: `Email:email,Phone:phone,Name:name`). Names are matched case-insensitively against the header; an entry that matches no header exits 2. `[pseudonymize.columns]` entries that do not apply to the file are ignored. |
| `--yes` | With `--pseudonymize`, skip confirmation prompts (required in non-TTY environments when a key must be created or columns are inferred). |
| `--dry-run` | With `--pseudonymize`, print the plan and do not write files or create a key. |
| `--no-header` | Table mode: treat the first row as data and address columns as `0`, `1`, … |
| `--no-create-key` | With `--pseudonymize`, fail if this project has no key yet. |
| `--mode table\|text` | Override input classification. `.xlsx` defaults to table mode; `--mode text` scans string cells only; numeric values and formulas are left untouched. |
| `--format csv\|tsv` | Force CSV/TSV table parsing (stdin, or files without a `.csv`/`.tsv` extension). Not valid for xlsx input or text mode. |
| `--sheet <NAME\|N>` | xlsx table mode: sheet name or 1-based index. Defaults to the first sheet. |
| `--map <PATH>` | Write or merge an encrypted restore map. Path must end with `.shk-map`. Requires `shk.toml`. |
| `--check-remaining` | After writing output, scan it and exit 1 if `pii.*` or `secret.*` detections remain. This is a leftover check, not a sufficiency guarantee. |

Cannot be combined with `--pseudonymize`: `--hook-mode`, `--min-severity`, `--redaction`.

When no `FILE` is provided, `shk mask` reads stdin until EOF. In an interactive
terminal, run it with input redirection (`shk mask < prompt.txt`) or provide a
file path (`shk mask prompt.txt`).

`mask --output` refuses sensitive env files and protected home configuration files. Input that is not UTF-8 text is masked as well and written back in its own encoding: UTF-16 with a byte order mark is decoded and re-encoded, anything else is masked byte by byte, so every byte outside a redacted value is unchanged and input with nothing to mask comes back as it was. In that case text in other encodings (Shift-JIS, UTF-16 without a mark) is only recognised where it is ASCII, a warning is printed on stderr, and JSON output carries a `mask.non_utf8_input` info finding with the masked bytes decoded lossily as `masked_content`.

Office document masking supports `.docx`, `.xlsx`, and `.pptx` files and always requires `--output` so the original document is left unchanged. JSON output reports `[DOCUMENT_WRITTEN]` as `masked_content` and includes findings from the rewritten document. PDF masking is not supported; use `shk scan` to detect text-layer PDF findings and convert or redact PDFs with a dedicated PDF tool.

Office output is transactional: `shk` finalizes and syncs a sibling temporary archive before replacing `--output`. ZIP entry count and expanded sizes are bounded to prevent compressed documents from exhausting memory or disk.

`--pseudonymize` writes `<output>.shk-meta.json` beside the output. The sidecar records norm version, token width, key fingerprint, column kinds, and counts. It never includes original values or tokens. Tokens are project-local: the same input yields the same token only when the same stored key and salt are used. Rotate or delete the key when a project ends (see [`shk pseudonymize`](#shk-pseudonymize)).

`--json` with `--pseudonymize` prints that metadata only (`masked_content` and findings are omitted).

Table mode replaces whole cells (`email`, `phone`, `name`, `custom:<label>`). A non-missing value that cannot be parsed as its declared email or phone kind becomes `[UNPARSED]`; it is counted in metadata and is not recoverable from a restore map. Text mode ignores severity and allowlists: `email` / `phone` / `name` matches become tokens, `secret.*` and unmapped detections become `[REDACTED]`. Name labels such as `氏名:` or `Name:` stay in place and only the name is tokenized, so the token matches the table-mode token for the same person. In xlsx table mode, blank rows above the table are skipped, phonetic (`rPh`) guides are ignored, and cells without an `r` attribute are positioned after their predecessor. Selected formula cells are rejected rather than converted to constants. A workbook that would keep a raw copy of a pseudonymized value is refused as a whole, in dry runs too: any pivot cache, and a chart part or a formula cell (on any sheet) whose cached result equals or contains the value of a selected cell, ignoring case and values shorter than three characters (replace the formula with its value, remove the chart or pivot table, or export the sheet as CSV, first). Formulas and charts over other data, such as a `SUM` of an amount column, are copied as they are. In CSV/TSV table mode an unbalanced quote merges the following rows into one field, which would be copied raw if its column is not selected. A copied field with a line break is therefore refused, in dry runs too, when it looks like swallowed rows: its record does not have the table's number of fields, its double quotes do not pair up, or its delimiters sit where a swallowed row would put them (the first line holds at least as many as there are columns behind the field and the last line at least as many as there are columns before it; in a two-column table, a delimiter on the last line of a cell in the second column); a tab inside a copied TSV field is refused as well. Fix the quoting, or select the column to have the whole field replaced. A well-formed quoted multi-line cell, such as a notes column, is copied unchanged. A first row is kept as a header only when it holds no address or phone number; when no selected column confirms it by name and its selected cell repeats a value below it (or is a number over a column of numbers) it is treated as data, and otherwise the CLI warns that the first row was copied unchanged (`--no-header` forces data). In text mode a Japanese name written as family and given name separated by one space is one token, and a trailing honorific (`様`, `さん`, …) stays in place. xlsx table mode rewrites selected value cells on the selected sheet as inline strings and removes unreferenced shared-string contents. Values still referenced by other cells or sheets remain unchanged. Table mode is not a whole-workbook sanitization pass. XLSX processing rejects archives above 10,000 entries or 256 MiB expanded size, XML entries above 64 MiB, and grids above 1,000,000 cells. `--map` writes ciphertext only; there is no plaintext map export, and restore maps are limited to 64 MiB. Restore uses the first-seen original when one token maps to several inputs and only replaces complete known tokens. When `--map` is used, the output extension must preserve the restore format: `.csv`/`.tsv` must match the effective delimiter, xlsx must remain `.xlsx`, Office text output must keep its input extension, and plain-text output must not use a table or Office extension. CSV/TSV restore escapes each field so original delimiters, quotes, and newlines do not alter the table structure. Input, output, map, and metadata paths must be distinct; existing regular-file destinations are atomically replaced. Pseudonymize mutations are serialized per project; recovery material and metadata are committed before the output becomes visible. `key import` refuses to replace an existing key; delete the existing key explicitly first. `--check-remaining` forces secret/PII rules on and bypasses allowlist and inline suppression; it exits 2 instead of passing when the scanner would skip the output (a `[scan]` exclude / include pattern, or a file above `max_file_size_bytes`). With `--json`, metadata is printed before an exit 1 leftover result. Every other failure (usage, I/O, key store, invalid `[pseudonymize]` settings) exits 2, so exit 1 always means leftover detections. CSV/TSV files are streamed, so table mode does not load the whole file into memory; stdin input is buffered:

```bash
shk mask orders.csv --pseudonymize --columns "Email:email,Phone:phone" --output orders.pseudo.csv
shk mask book.xlsx --pseudonymize --sheet 顧客 --columns "Email:email" --output book.pseudo.xlsx
shk mask notes.md --pseudonymize --output notes.pseudo.md --map notes.shk-map
shk mask --pseudonymize --format csv --columns "Email:email" --output stdin.pseudo.csv < rows.csv
shk mask orders.csv --pseudonymize --dry-run
shk mask out.pseudo.csv --pseudonymize --columns "Email:email" --output checked.csv --check-remaining
shk pseudonymize restore --file notes.pseudo.md --map notes.shk-map --output notes.restored.md
shk pseudonymize key show
shk pseudonymize key export --instructions
```

UTF-8 is required for text and CSV/TSV. Non-UTF-8 input (including Shift_JIS) exits 2 with a conversion hint. Output is still personal data for anyone who holds the key; confirm the receiving AI service's retention and training terms before upload. Keep `.shk-map` files out of git (default `doctor.ignore` includes `*.shk-map`). Do not treat `--check-remaining` as legal or completeness proof.

Office text mode processes the DOCX main document, XLSX worksheet/shared-string text, and PPTX slide, notes, and comment text. Other package parts such as DOCX headers/footers and PPTX charts or masters are outside the current scope and are also not covered by `--check-remaining`.

## `shk pseudonymize`

Manage the project pseudonymization key and restore originals from an encrypted `.shk-map`. Tokens are produced by [`shk mask --pseudonymize`](#shk-mask).

```bash
shk pseudonymize key show
shk pseudonymize key rotate
shk pseudonymize key rotate --yes
shk pseudonymize key delete --yes
shk pseudonymize key export --instructions
shk pseudonymize key import --stdin
shk pseudonymize restore --file notes.pseudo.md --map notes.shk-map --output notes.restored.md
```

| Subcommand | Behavior |
|------------|----------|
| `key show` | Print the key fingerprint and the store backend, never the raw key material. |
| `key rotate` | Replace the project key. Existing tokens become unlinkable. `-y, --yes` skips the confirmation prompt. |
| `key delete` | Delete the project key. `-y, --yes` skips the confirmation prompt. |
| `key export --instructions` | Print team handoff instructions without printing raw material. |
| `key import --stdin` | Import key material from stdin into the configured store. Refuses to replace an existing key; delete it first (`key rotate` leaves a key in place). |
| `restore` | Rewrite tokens in `--file` back to their originals using `--map` and write the result to `--output`. All three options are required. Requires `shk.toml` and the project's pseudonymize key. |

Keys are stored in the backend selected by `[env].secret_store`; see [Env Secret Store](configuration.md#env-secret-store). Restore-map semantics are described under [`shk mask`](#shk-mask).

## `shk clipboard`

Scan or mask the OS clipboard text. The clipboard is treated like any other untrusted input: `clipboard scan` never prints raw matched values, and `clipboard mask` only outputs redacted text.

```bash
shk clipboard scan
shk clipboard scan --json
shk clipboard scan --fail-on critical
shk clipboard mask
shk clipboard mask --json
shk clipboard mask --write
shk clipboard mask --write --redaction partial
```

`shk clipboard scan` options:

| Option | Behavior |
|--------|----------|
| `--json` | Print the JSON report instead of human-readable output. |
| `--verbose` | Show informational skip findings in human-readable output. |
| `--fail-on <severity>` | Override the `[thresholds].scan_fail_on` threshold for this run. |

`shk clipboard mask` options:

| Option | Behavior |
|--------|----------|
| `--json` | Print masked content and findings as JSON. |
| `--write` | Replace the clipboard contents with the masked text instead of printing it. |
| `--redaction full\|match\|partial` | Override `[mask].redaction` for this run. |
| `--min-severity <severity>` | Override `[mask].min_severity` for this run. |

Exit codes follow the shared semantics: `clipboard scan` exits `1` when findings meet the fail threshold, and both subcommands exit `2` when the clipboard is unavailable (for example, no display server on Linux). Non-text clipboard contents (such as images) and an empty clipboard are treated as empty text.

Policy is resolved from `shk.toml` in the current working directory, the same as `shk scan` and `shk mask`.

Note for Linux: after `clipboard mask --write`, X11/Wayland clipboard contents are owned by the writing process; without a clipboard manager the replaced text may not persist after the command exits. macOS and Windows are unaffected.

## `shk doctor`

Run project diagnostics.

```bash
shk doctor
shk doctor --json
shk doctor --strict
```

`shk doctor` runs the available diagnostics for the current directory. The full check includes the running and PATH-resolved `shk` executables, Git hooks, managed AI hooks, ignore coverage, plaintext env files, GitHub Actions checkout hardening, and npm/package-manager supply-chain hardening when `package.json` is present.

Managed AI hooks are also checked for drift: doctor warns when a shk-managed Claude Code `PreToolUse` or `PostToolUse` block in `.claude/settings.json` uses a matcher other than the one `shk hooks install-ai` writes today (for example an install from before `Edit` / `MultiEdit` / `NotebookEdit` coverage or before `Grep` output was scanned, or a hand edit), when a managed `PreToolUse` or `UserPromptSubmit` handler lacks `onFailure: "block"` (unless it was installed with `--audit`), when a managed command in `.grok/hooks/shk-security.json` still embeds only `${CLAUDE_PROJECT_DIR:-.}` and not `GROK_WORKSPACE_ROOT`, and when the managed OpenCode plugin differs from the embedded template. The Grok result is `grokProjectRootDrift` in JSON (`null` when current). Re-run `shk hooks install-ai --tool claude-code` (or `--tool opencode`, or `--tool grok`) to refresh the managed entries, passing `--audit`, `--log-blocked`, or `--fail-closed` again if the hooks were installed that way. The desktop app offers the Claude Code refresh as a recommended fix. The Claude Code results are reported in JSON as `claudePermissions.pre_tool_matcher_ok`, `claudePermissions.post_tool_matcher_ok`, and `claudePermissions.hook_on_failure_ok`.

When `.claude/settings.json` has the recommended `permissions.deny` entries but lacks the `permissions.ask` entries for protected configuration (an install from before they were added), doctor lists the missing entries and counts one warning; rerun `shk hooks install-ai --tool claude-code --apply-deny`. JSON output reports them as `claudePermissions.ask_ok` and `claudePermissions.missing_ask_entries`. Doctor also warns when `[action_guard] protected_config` is not `ask`, `deny` or `allow` (it is then read as `ask`); JSON output reports that as `protectedConfigWarning` (`null` when the value is known).

Doctor also prints a "Tool output masking" section: whether `[hooks] mask_tool_output` is on and, while it is, the severity it masks from, the blocking threshold, and for each tool with shk-managed hooks whether it masks tool output or only warns. It warns when `[mask] min_severity` is at or above the blocking threshold, so nothing is left to mask on a file read, and when the managed Claude Code `PostToolUse` matcher predates `Read`, `Glob`, and `Task`. JSON output reports this as `toolOutputMask` (`enabled`, `minSeverity`, `blockThreshold`, `noMaskRange`, and `tools` with `tool` and `masksOutput`).

When distinct `shk` executables are present on PATH (for example, separate installer, Homebrew, and npm installations), doctor reports the first executable PATH would select and the shadowed locations. Paths that resolve to the same binary through symlinks are deduplicated, and shadowed executables are never run.

Advisory warnings remain non-blocking by default. `shk doctor --strict` exits `1` when any advisory warning is present, making the full suite suitable for CI; runtime or configuration errors retain their error exit behavior. JSON output includes `ok`, `strict`, `warningCount`, `shkExecutable`, `envSchema` (`null` without a `.env.schema`, otherwise `{ "name", "findingCount" }` for the on-disk file name and the number of `secret` and `env` findings), and metadata-only `envSecretStore` fields. `envFiles` does not include `.env.schema`. Consumers that still read that file from `envFiles` should follow [Migrating to deny-by-default credential guards](migration/deny-by-default.md#2-doctor-json-envschema). Configuration failures are also emitted as valid JSON and exit `2`. The full suite performs static 1Password configuration checks only; use `shk doctor env` when an explicit live `op --version` / `op whoami` check is wanted. `--strict` is only accepted by the full suite; `shk doctor --strict <subcommand>` exits with an error.

### `shk doctor ignore`

Check ignore coverage across Git and AI-oriented ignore files.

```bash
shk doctor ignore
shk doctor ignore ./path
shk doctor ignore ./path --fix
```

The ignore diagnostic checks `.gitignore`, `.cursorignore`, `.cursorindexingignore`, `.codeiumignore`, `.clineignore`, `.aiderignore`, `.continueignore`, `.tabnineignore`, `.ignore`, and `.aiignore` when present.

It also reports on Claude Code `.claude/settings.json` (whether `permissions.deny` contains the recommended action-guard deny entries and whether the recommended sandbox settings are present) and Codex `.codex/config.toml` hook/sandbox settings when those files exist.

`--fix` requires `shk.toml` and appends missing required patterns to `.gitignore`.

### `shk doctor env`

Check plaintext `.env` files at the project root and report the configured env secret store backend.

```bash
shk doctor env
shk doctor env --dotenvx
shk doctor env ./path
```

`.env.example`, `.env.sample`, `.env.vault`, dotenvx-encrypted env files, and `shk env encrypt` output files are excluded from the plaintext env file warning; a plaintext `.env.keys` file is reported like any other env file. If an encrypted env file contains newly added or edited plaintext values, `doctor env` reports the plaintext key names and recommends re-running `shk env encrypt <file> --in-place`. With `--dotenvx`, the diagnostic also reports known dotenvx artifact files such as `.env.keys` and `.env.vault`.

A dotenv schema named exactly `.env.schema` (Varlock) is not an env file to encrypt: tools read it as written, and `shk env encrypt` would replace every value in it, resolver calls included, with ciphertext. `doctor env` and `shk doctor` scan it instead and warn only when it holds values that look like secrets (findings of the `secret` or `env` kind, see [Dotenv schemas](detection-model.md#dotenv-schemas)); `shk scan .env.schema` lists them. A plugin or lookup resolver such as `pass("…")`, `exec("…")` or `awsSecret("…")` is one of those findings unless its exact name is in `[rules] trusted_resolvers`, which is empty by default. `shk scan` of the file still follows the threshold, so the medium finding does not fail a default `high` scan; a pre-hook read blocks on it at every `--fail-on`, and the doctor's `findingCount` includes it. An invalid, empty, duplicate or reserved name in that list is a low `policy.trusted_resolver` finding and does not fail policy load. `shk doctor --json` reports that scan as `envSchema`: `null` when the project root has no schema, otherwise `{ "name", "findingCount" }` where `name` is the file's name on disk and `findingCount` is the number of `secret` and `env` findings. `envFiles` does not include that file. A symlink named `.env.schema` whose target is not a file named `.env.schema` is an env file again, not `envSchema`. A schema is meant to be committed, so when an ignore file carries `.env.*`, add `!.env.schema` after it. `shk doctor ignore` accepts the extra line.

When `[env].secret_store = "1password"`, the diagnostic also checks `env.project_id`, `env.onepassword.vault`, `op` resolution (`SHK_OP_PATH`, known paths, or `PATH`), CLI version (minimum `2.24.0`), and sign-in state (`op whoami`). When `secret_store = "keyring"`, it reports that the OS keyring is the active backend.

### `shk doctor workflows`

Check GitHub Actions workflows for credential persistence on checkout steps.

```bash
shk doctor workflows
shk doctor workflows ./path
shk doctor workflows --fix
```

The diagnostic scans `.github/workflows/*.yml` and `*.yaml` and reports any `actions/checkout` step that does not set `persist-credentials: false`. Without it, `actions/checkout` leaves the workflow's GitHub token in a Git credential file that later steps can read, so a compromised or injected later step can exfiltrate the token.

`--fix` requires `shk.toml` and adds `persist-credentials: false` to flagged checkout steps (creating a `with:` block when needed, or flipping an explicit `true`), preserving existing formatting and comments. A flow-style `with: { ... }` mapping is read for detection but never rewritten: such steps stay reported (marked `manual_fix` in JSON) and must be edited by hand. Line endings are kept as CRLF when the file contains any CRLF and as LF otherwise. It is a project-only hardening aid, not a full GitHub Actions linter.

### `shk doctor version`

Check the latest GitHub release version.

```bash
shk doctor version
shk doctor --json version
```

This command reports whether an update is available. It does not modify the installed binary.

## `shk env encrypt` / `shk env decrypt`

Encrypt and decrypt dotenv payloads with `shk` native encryption. This is separate from the external dotenvx command integration: dotenvx support remains available under `shk env dotenvx`, while native encryption lets `shk` operate without an external dotenv encryption tool.

```bash
shk env encrypt .env --in-place
shk env run -- npm test
shk env key import
shk env key export --instructions
shk env decrypt .env --output .env.local
shk env encrypt .env --output .env.shk
shk env encrypt .env.production --env production --output .env.production.shk
shk env run -f .env.production --env production -- npm start
shk env decrypt .env.production.shk --env production --output .env.production.local
```

The encryption key pair is generated per project and environment label, with the public key written to the `.env` file as `DOTENV_PUBLIC_KEY*` and the private key stored in the configured env secret store (`[env].secret_store` in `shk.toml`) as `DOTENV_PRIVATE_KEY*`. By default the OS keyring is used; teams can opt in to 1Password. Values are written as `KEY="encrypted:..."`, preserving key names and the dotenv file shape. Use `--in-place` on `encrypt` to keep the `.env` filename while replacing plaintext values with encrypted values. Use `--output` to write a separate encrypted file instead. Existing output files are refused unless `--force` is passed. `decrypt` always requires `--output` so plaintext is not written to stdout accidentally. Prefer `shk env run` for day-to-day use: it decrypts values in memory and injects only the resulting application variables into the child process.

Files written by `shk env encrypt` include a comment-only `[SHK_NATIVE_ENV]` header before the `DOTENV_PUBLIC_KEY*` block. This makes native `shk` output recognizable when reading the file, while preserving the existing encrypted dotenv value shape.

To add or update a variable in an encrypted env file, edit the line as plaintext, then immediately re-run encryption:

```bash
# Add or edit lines in .env, for example NEW_API_KEY=...
shk env encrypt .env --in-place
shk doctor env
```

Existing `encrypted:` values are left encrypted, and only plaintext values are encrypted on the next `encrypt` run. `doctor env` warns when an encrypted env file still contains plaintext keys, which helps catch a missed re-encryption step before commit or release.

For existing dotenvx users, import keys once and then switch the runtime command:

```bash
shk env dotenvx import-keys .env.keys
shk env run -f .env -- npm test
```

`shk env run`, `decrypt`, and `encrypt` first use native `shk` keys. If none exist, they can reuse imported dotenvx `DOTENV_PRIVATE_KEY*` values from the configured env secret store, derive the public key when needed, and attempt to adopt the key into the native store. This keeps existing dotenvx-encrypted files usable while removing the external `dotenvx` binary from the normal execution path. After a native command reports that the imported key was adopted, the imported dotenvx copy can be removed with `shk env dotenvx delete --all` if the project no longer needs `shk env dotenvx run`. If adoption prints a warning, keep the imported dotenvx copy or import the key with `shk env key import`.

| Option | Meaning |
|--------|---------|
| `-o, --output <file>` | Destination file. Required unless `encrypt --in-place` is used. |
| `--in-place` | Encrypt only: replace the source file contents with encrypted data. |
| `--env <name>` | Use `DOTENV_PRIVATE_KEY_<NAME>` and `DOTENV_PUBLIC_KEY_<NAME>`. Use `default` for `DOTENV_PRIVATE_KEY` / `DOTENV_PUBLIC_KEY`. Defaults to `default`. |
| `--key <DOTENV_PRIVATE_KEY*>` | Use an exact private key variable name instead of deriving one from `--env`. |
| `--force` | Overwrite an existing output file. |
| `--remove-source` | Encrypt only: delete the plaintext source file after successful encryption. |

`shk env run` accepts `-f, --file <file>` repeatedly and defaults to `.env` when no file is provided. It uses the default project key unless `--env` or `--key` is supplied. Unlike `shk env dotenvx run`, it does not invoke an external `dotenvx` binary and does not pass `DOTENV_PRIVATE_KEY*` into the child process.

| `shk env run` option | Meaning |
|--------|---------|
| `-f, --file <file>` | Encrypted dotenv file to load. Repeat as needed. Defaults to `.env`. |
| `--env <name>` | Only use `DOTENV_PRIVATE_KEY_<NAME>` (`default` for `DOTENV_PRIVATE_KEY`). Repeat as needed. |
| `--key <DOTENV_PRIVATE_KEY*>` | Only use this exact private key variable. Repeat as needed. |
| `--redact` | Redact decrypted values in the command's stdout and stderr, even on a terminal. |
| `--no-redact` | Do not redact. Prints a warning on stderr; the action guard denies it when an AI agent runs it. |
| `-- <command>` | Command to run. Required. |

### Output redaction

`shk env run` keeps decrypted values out of the command's output when that output goes to a pipe, a file, or an AI coding agent. Every value that was `encrypted:` in the loaded files is replaced with `[REDACTED:<KEY>]` before `shk` forwards the bytes:

```bash
shk env run -- sh -c 'echo "$API_KEY"' | cat
# [REDACTED:API_KEY]
```

Each stream (stdout, stderr) is decided on its own by `[env].redact_output` in `shk.toml` (default `auto`); `--redact` and `--no-redact` override it:

| Setting | A stream is redacted when |
|---------|---------------------------|
| `auto` | it is not a terminal (a pipe or a redirect), or an AI coding agent runs the command: `CLAUDECODE`, `CURSOR_AGENT`, `GEMINI_CLI`, `CODEX_SANDBOX`, or `CODEX_SANDBOX_NETWORK_DISABLED` is set (non-empty and not `0`). Agents may run commands in a pseudo-terminal, which looks like a terminal. For an agent that sets none of these, use `always`. |
| `always` | always (same as `--redact`) |
| `never` | never (same as `--no-redact`) |

- When a run replaced anything, `shk` prints one line on stderr after the command's output with the number of replacements (never the values), so output that was meant as data (`> backup.sql`, `| jq`) is not changed unnoticed. A run without a replacement prints nothing.
- Only values that were encrypted are redacted. Values left in plaintext in the file (`NODE_ENV=development`) pass through, as do values shorter than 8 bytes. `shk` prints how many short values it skipped (never the values) on stderr when that is a terminal or an AI coding agent runs the command; stderr that a script captures or redirects does not get this line.
- Matching is exact on bytes. Every byte of every occurrence is replaced, including occurrences that overlap: a run of overlapping values becomes one marker per value in it (`[REDACTED:A][REDACTED:B]`). It works across read boundaries, on multi-line values (PEM keys), and on non-UTF-8 output. Only a trailing fragment that could still become a value is held back; everything else is forwarded immediately, so progress output does not stall. That fragment is held until the command writes more or closes the stream, however long that takes, because forwarding it early would leak the start of a value that arrives in two writes: a prompt without a newline that ends in the first characters of a value shows without them until then.
- A redacted stream reaches the command as a pipe instead of a terminal. Tools that check for a terminal may then turn off colors and progress bars, buffer their output in larger blocks, or stop showing prompts until a newline. With `auto` this only happens when an agent runs the command on a terminal; otherwise the stream was already a pipe or a file.
- When stdout and stderr lead to the same place (`2>&1`, one terminal), the command gets one pipe for both, so writes reach it in the order the command made them (Unix; on Windows they always get separate pipes). A command that buffers stdout but not stderr can still interleave them differently than on a terminal.
- The values to redact, the bytes `shk` holds back, and its read buffers are zeroized when the run ends (not when `shk` itself is killed). Nothing derived from the values (hashes, lists of values) is written anywhere. The values are also in the command's environment, as they were before redaction existed.
- While a redacted command runs, `shk` does not exit on `SIGINT` or `SIGTERM`; it leaves stopping to the command, so the command's last output is still redacted. `SIGTERM` is forwarded to the command, and so is a `SIGINT` sent by a process (`kill -INT`). A Ctrl-C from the terminal is forwarded unless the command is in the terminal's foreground process group: there the terminal already sent it to the command, and a second copy would look like a second Ctrl-C. A command that moved itself to another process group or session still gets it. A signal sent to the whole process group or control group with `kill` (`kill -TERM -<pgid>`, a service manager stopping the unit) reaches the command twice, its own copy and the forwarded one, because `shk` cannot tell it from a signal sent to `shk` alone. Telling a `SIGINT` sent by a process from a Ctrl-C relies on what the system reports about the signal; Linux reports it. macOS does not, so there a `kill -INT` sent to `shk` alone is not forwarded while the command is in the terminal's foreground, and neither process stops: send `SIGTERM`, which is always forwarded. Ctrl-C reaches the command once on both. If the command then dies of that signal, `shk` ends with the same signal, so a calling shell sees the interrupt (a loop stops); otherwise the exit code is the command's. A signal that `shk` inherited as ignored stays ignored. (Unix. On Windows, Ctrl-C ends `shk` together with the command, and output the command writes after that is lost.)
- After the command exits, `shk` keeps forwarding, and redacting, until every process that holds the pipes has closed them, as the reader at the end of a shell pipeline (`| cat`) does. A background process the command started (`server &`) keeps `shk` running until it exits; redirect its output (`server > server.log 2>&1 &`) to return at once. Returning earlier would close the pipe under that process, which then fails or is killed on its next write. When `shk` is still waiting for output from such a process five seconds after the command exited, it says so on stderr once. `SIGINT` and `SIGTERM` end `shk` as usual during this time. When `shk` received `SIGINT` or `SIGTERM` while the command ran, it waits for the pipes at most 1 second after the command ended, whether the command died of the signal or handled it and exited.

Redaction is defence in depth against accidental leaks such as debug logs, stack traces, and config dumps. It does not stop a command that transforms a value (`base64`) or writes it somewhere other than stdout / stderr, and it is not a boundary against an agent that sets out to read a value: the action guard denies `--no-redact`, but it does not stop an agent from changing `redact_output` in `shk.toml` or from hiding the flag behind a variable. `shk env dotenvx run` does not redact: the external `dotenvx` binary decrypts there, so `shk` never holds the values. Use `shk env run` when output may reach an AI agent.

## `shk env key`

Register local decryption keys and show safe team handoff instructions without committing `.env.keys`.

```bash
shk env key import
shk env key import --env production --stdin
shk env key import --key DOTENV_PRIVATE_KEY_STAGING --force
shk env key list
shk env key delete --env staging
shk env key delete --all
shk env key export --env production --instructions
shk env key migrate --to 1password
shk env key migrate --to keyring
```

`import` stores one `DOTENV_PRIVATE_KEY*` value in the native env secret store for the current project. It refuses to replace a key that is already stored unless `--force` is passed. Without `--stdin`, it prompts for the key without echoing input. With `--stdin`, it can read from a password manager CLI:

```bash
op read "op://Project/prod/DOTENV_PRIVATE_KEY_PRODUCTION" \
  | shk env key import --env production --stdin
```

`list` prints only native key names indexed for the current project, never key material. `delete` removes stored native keys and requires an explicit target: `--all`, `--key <DOTENV_PRIVATE_KEY*>`, or `--env <name>`. Keys created by older versions that are not indexed can still be removed with an exact `--key` or `--env` target.

`export` requires `--instructions` and intentionally does not print raw key material. It prints the key name, whether a key is already present on this machine, and a recommended local handoff flow: store the key in a team password manager, share vault access with the teammate, and have the recipient run `shk env key import`.

### `shk env key migrate`

Copy env private keys, and the project's pseudonymize key if it has one, from the backend configured in `shk.toml` to another backend and update `env.secret_store` on success. The pseudonymize key follows `env.secret_store` like the env keys, so tokens keep matching earlier output and existing `*.shk-map` restore maps stay usable after the switch. If the destination already holds a different pseudonymize key for the project, the migration stops before copying anything. That happens when a project was migrated by `shk` 0.7.7 or earlier and pseudonymize was run afterwards, which created a second key in the new backend. To resolve it, first decide which key the project's existing outputs and `*.shk-map` files were made with: `shk pseudonymize restore` of an existing map succeeds only with the key that wrote it, and it uses the key in the backend `env.secret_store` currently names. Then remove the other key and run the migration again; there is no command that prints or exports the key itself (`shk pseudonymize key export --instructions` only prints handoff guidance). If the key to keep is in the current backend, remove the destination's copy by hand (the project's entry under the `security-harness-kit/pseudonymize` service in the OS credential store, or the project's pseudonymize item in the 1Password vault); the migration then copies the current key over. If the key to keep is the destination's, run `shk pseudonymize key delete`, which acts on the backend `env.secret_store` currently names; the migration then has no pseudonymize key to copy and leaves the destination's in place. Removing a key is permanent: maps and tokens made with it can no longer be restored or reproduced.

Migrating to or using the 1Password backend requires the [1Password CLI (`op`)](https://www.1password.dev/cli/get-started), version `2.24.0` or later, and an authenticated `op` session. Run `op --version`, `op whoami`, and `shk doctor env` to verify the prerequisite before migration. Migrating to the keyring does not require `op` for the destination, but `op` must still be available to read keys when the current source backend is 1Password.

```bash
# Typical keyring → 1Password rollout
# 1. Set project_id and vault in shk.toml while secret_store stays "keyring"
# 2. Run migrate (updates shk.toml to "1password" after copying keys)
shk env key migrate --to 1password

# Verify the destination, then remove source copies explicitly.

# Roll back to the OS keyring when 1Password is configured
shk env key migrate --to keyring
```

| Option | Behavior |
|--------|----------|
| `--to <keyring\|1password>` | Destination backend. Must differ from the current `env.secret_store`. |

Migration copies indexed keys plus keys referenced by `.env` / `.env.keys` files throughout the project tree (for example via matching `DOTENV_PUBLIC_KEY*` names). `.git`, `node_modules`, and `target` directories are excluded. On macOS, `shk env key list` and `shk env dotenvx list` also show stored keys that have no index entry, for example when macOS refused an earlier deletion. Migration and `shk env dotenvx run` leave those out unless they are named or referenced, and `delete --all` deletes them. Keys that exist only in the source backend with no index entry and no project env reference are not discovered automatically; remove them with an explicit `shk env key delete --key …` before migrating, or import them into the destination manually.

The command does not open the destination backend before migration starts when the current config already points at a broken backend; it reads keys from `env.secret_store` and writes to `--to`. Re-running migrate to the backend already configured in `shk.toml` is rejected.

Flow on success:

1. Copy keys to the destination backend.
2. Update `shk.toml` to set `env.secret_store` to `--to` when a policy file exists.
3. Retain source keys for rollback.

After verifying the destination, remove source keys explicitly. Migration does not automatically delete them because the supported backends do not provide a portable conditional-delete operation.

See [Configuration](configuration.md#env-secret-store) for `[env]` / `[env.onepassword]` settings and the 1Password threat model notes in the README.

## `shk env dotenvx`

Store dotenvx private keys in the configured env secret store and inject them only when running a command through dotenvx.

```bash
shk env dotenvx import-keys .env.keys
shk env dotenvx list
shk env dotenvx run -- npm test
shk env dotenvx run -f .env.production -- npm start
shk env dotenvx run --env production -- npm start
shk env dotenvx run --key DOTENV_PRIVATE_KEY_PRODUCTION -- npm start
shk env dotenvx delete --env production
shk env dotenvx delete --key DOTENV_PRIVATE_KEY_PRODUCTION
shk env dotenvx delete --all
```

This command group stores dotenvx private keys in the env secret store configured by `[env].secret_store` in `shk.toml`. The default backend is the OS keyring (macOS Keychain, Windows Credential Manager, or the Linux Secret Service). When `secret_store = "1password"`, the same keys are stored as tagged 1Password items in the configured vault.

`import-keys` reads only `DOTENV_PRIVATE_KEY` and `DOTENV_PRIVATE_KEY_<ENV>` entries from a `.env.keys`-style file. Raw key values are never printed. `run` reads the stored keys for the current project and invokes `dotenvx run -- <command>` with those values present only in the child process environment. Its output is not redacted; [`shk env run`](#output-redaction) redacts decrypted values. `delete` requires an explicit target: `--all`, `--key <DOTENV_PRIVATE_KEY*>`, or `--env <name>`.

There is intentionally no raw-key export under `shk env dotenvx` because printing or writing raw private keys defeats the purpose of moving `.env.keys` into the configured secret store. Use `shk env key export --instructions` for safe handoff guidance that does not print key material.

Run options:

| Option | Behavior |
|--------|----------|
| `--dotenvx-bin <bin>` | dotenvx executable to invoke. Defaults to `dotenvx`. |
| `-f, --file <file>` | Pass one or more dotenvx env files to `dotenvx run`. |
| `--key <DOTENV_PRIVATE_KEY*>` | Inject only the named stored private key. Repeatable. |
| `--env <name>` | Inject `DOTENV_PRIVATE_KEY_<NAME>`. Use `default` for `DOTENV_PRIVATE_KEY`. Repeatable. |
| `-- <command>` | Command to run through `dotenvx run`. Required. |

Delete options:

| Option | Behavior |
|--------|----------|
| `--all` | Delete every stored dotenvx private key for the current project. |
| `--key <DOTENV_PRIVATE_KEY*>` | Delete one exact stored private key. |
| `--env <name>` | Delete `DOTENV_PRIVATE_KEY_<NAME>`. Use `default` for `DOTENV_PRIVATE_KEY`. |

## `shk secrets push`

Push a dotenv payload into AWS Secrets Manager or GCP Secret Manager without printing raw secret values.

```bash
# Store the whole dotenv file as one secret.
shk secrets push --provider aws --target app/prod/dotenv --from .env.production

# Store each dotenv key as a separate secret under a target prefix.
shk secrets push --provider gcp --mode per-key --target-prefix app/prod/ --from .env.keys

# Preview writes and target names without invoking provider CLIs.
shk secrets push --profile prod --dry-run
```

Options:

| Option | Behavior |
|--------|----------|
| `--profile <name>` | Read defaults from `[secrets.profiles.<name>]` in `shk.toml`. CLI flags override profile values. |
| `--provider <aws|gcp>` | Secret manager provider. Required unless configured by profile. |
| `--target <name>` | Blob mode target secret name. Cannot be combined with `--target-prefix`. |
| `--target-prefix <prefix>` | Per-key mode target prefix. Cannot be combined with `--target`. |
| `--from <file>` | Source dotenv file. Required unless configured by profile. |
| `--mode <blob|per-key>` | `blob` stores the full file as one payload. `per-key` stores each dotenv key separately. Defaults to `blob`. |
| `--dry-run` | Print planned writes, target names, and metadata without calling AWS or GCP. |
| `--audit` | Append metadata-only entries to `.shk/audit.log`. Raw values are not logged. |
| `--confirm` | Prompt before writing. In non-interactive environments, pass `--yes` or use `--dry-run`. |
| `--yes` | Skip confirmation prompts. |
| `--create-if-missing` | Create provider secrets when they do not already exist. |
| `--strict` | Treat dotenv lint warnings as failures. |
| `--no-scan` | Skip the pre-push PII scan. Use only for an explicit exception. |
| `--region <region>` | AWS region. Otherwise AWS CLI environment/config is used. |
| `--project <project>` | GCP project. Otherwise gcloud environment/config is used. |
| `--location <location>` | GCP location. Defaults to `global`. |
| `--expected-env <name>` | Lint hint for values such as `NODE_ENV`. |

Behavior notes:

- `shk secrets push` requires a project root and reads `shk.toml` from that root.
- The source file is scanned for PII before push unless `--no-scan` is passed.
- Blob mode requires `--target`; per-key mode requires `--target-prefix`.
- Per-key mode accepts dotenv-style `KEY=value` lines, rejects duplicate keys, and validates keys as `[A-Z_][A-Z0-9_]*`.
- AWS and GCP writes are performed through the official `aws` and `gcloud` CLIs. Arguments are passed directly, not through a shell.

## `shk hooks install`

Install a Git pre-commit hook that runs `shk scan --staged`.

```bash
shk hooks install
shk hooks install --pre-commit
```

The command requires a Git repository and a project `shk.toml`. The hook uses managed markers and can be re-run.

## `shk hooks install-ai`

Install managed AI tool hooks for supported tools.

```bash
shk hooks install-ai
shk hooks install-ai --dry-run
shk hooks install-ai --audit
shk hooks install-ai --log-blocked
shk hooks install-ai --tool cursor
shk hooks install-ai --tool claude-code --global
shk hooks install-ai --tool claude-code --apply-deny
shk hooks install-ai --apply-sandbox
shk hooks install-ai --tool cursor --fail-closed
shk hooks install-ai --tool grok --fail-closed
shk hooks install-ai --tool copilot
shk hooks install-ai --tool antigravity
shk hooks install-ai --tool windsurf # Windsurf (Cascade)
shk hooks install-ai --tool opencode # OpenCode (managed plugin)
```

Options:

| Option | Behavior |
|--------|----------|
| `--dry-run` | Print planned changes without writing config files. |
| `--audit` | Add `--audit` to installed hook commands. Hooks log metadata and never block. |
| `--log-blocked` | Add `--log-blocked` to installed hook commands. Pre hooks still block and append metadata-only block entries to `.shk/audit.log`; post hooks stay non-blocking and append post audit entries. Mutually exclusive with `--audit`. |
| `--global` | Write user-level config files under the user's home directory. |
| `--tool <tool>` | Limit installation to one of `claude-code`, `codex`, `cursor`, `copilot`, `antigravity`, `grok`, `opencode`, or `windsurf`. |
| `--fail-closed` | Cursor and Grok Build hooks only. Sets `failClosed` on managed entries, so a hook that crashes, times out, or returns unreadable output denies the action instead of letting it proceed. Grok Build honors it only on `PreToolUse` and `UserPromptSubmit`, so the `PostToolUse` handler is written without it. The [Grok hooks reference](https://docs.grok.com/build/features/hooks) documents `failClosed` and does not reject the hooks file for that key; on every other event it ignores the key and logs it. A handler Grok cannot load does not run, and an unrun hook fails open, so after installing with this flag confirm the handlers appear in `/hooks`. Install `shk` on `PATH` first: without it, every gated action is denied. The desktop app's fail-closed setting writes this key for Grok Build as well as Cursor. |
| `--apply-deny` | Claude Code: merges recommended `permissions.deny` entries for sensitive files and dangerous actions, and `permissions.ask` entries (`Edit(shk.toml)`, `Edit(**/.shk/**)`, `Edit(**/.claude/settings.json)`, `Edit(**/.claude/settings.local.json)`, `Edit(~/.claude/settings.json)`) so that file-tool edits of [protected configuration](configuration.md#protected-configuration) need approval even where the hook does not run. Antigravity: prints recommended permission Deny list entries in the `action(target)` format (e.g. `command(rm -rf)`, `read_file(**/.env)`) for manual entry — Antigravity's Allow/Ask/Deny lists are managed in its settings UI, not a documented project file. |
| `--apply-sandbox` | Applies supported sandbox hardening. Claude Code gets `sandbox.enabled`, hard-fail, and no unsandboxed escape hatch. Project installs also add a home-read deny with project read re-allow; global installs skip those project-relative read rules. Codex gets `sandbox_mode = "workspace-write"` and `approval_policy = "on-request"` when absent or risky. Cursor and Grok Build have no sandbox setting `shk` can write, so their managed hooks are set fail-closed instead (same as `--fail-closed`). |

Without `--tool`, the command targets Claude Code, Codex, Cursor, Copilot, Antigravity, Grok Build, OpenCode, and Windsurf. Non-dry-run installation requires a project `shk.toml`.

Project installs keep managed hook commands portable so committed config files work on every teammate's machine: Claude Code commands scan `"${CLAUDE_PROJECT_DIR:-.}"`, Grok Build commands scan `"${GROK_WORKSPACE_ROOT:-${CLAUDE_PROJECT_DIR:-.}}"` (Grok sets `GROK_WORKSPACE_ROOT` on every hook; `CLAUDE_PROJECT_DIR` is a fallback for older Grok builds), Cursor commands scan `"${CURSOR_PROJECT_DIR:-.}"` (all expanded by the editor's hook shell at run time, degrading to `.` when the variable is absent), and Codex commands scan `$(git rev-parse --show-toplevel)`. Copilot, Antigravity, and Windsurf commands take no path argument; `shk scan --hook-mode` resolves the project root from the hook process working directory. The OpenCode plugin passes the directory OpenCode loaded it for, so the committed file contains no machine-local path. Claude Code, Grok Build, and Cursor hook commands whose path argument is omitted or `.` (global installs or hand-edited entries) read the same variables from the hook environment (`CLAUDE_PROJECT_DIR`, `GROK_WORKSPACE_ROOT` then `CLAUDE_PROJECT_DIR`, or `CURSOR_PROJECT_DIR`). A `GROK_WORKSPACE_ROOT` that is empty or whose path does not exist is treated as unset, so hook mode tries `CLAUDE_PROJECT_DIR` and then the process cwd. A path that exists is kept, including a file and a `../` path; when that path names a different checkout, cwd still wins. For these tools, when the session's working directory moves into a repository nested inside the project (a worktree under `.claude/worktrees/`, a submodule, or a nested clone) that has no `shk.toml` of its own, the project's `shk.toml` governs scanning and logging, with paths matched relative to the project root; a nested repository with its own `shk.toml` keeps using it. Whenever the project policy scans a file inside a linked worktree of the project's own repository (`git worktree add`, including `.claude/worktrees/<name>/`), path-based policy (path-scoped `[[allowlist]]` entries and rule path filters) matches the path relative to that worktree, because it is a checkout of the same repository, while the audit log keeps the project-relative path; the worktree must be registered under the project's `.git/worktrees/` and link back to it, and submodules, nested clones, and projects whose `.git` is a file (`--separate-git-dir`) keep project-relative paths. Each file a hook payload names is matched under its own path, and other payload text under the tool's virtual label (see the hook mode notes under `shk scan`). Action guard inherits the project policy, including its allow rules and enabled setting, when the nested repository has no `shk.toml`; when it has its own policy, both policies apply. When an embedded path is missing or points at a different checkout (for example an unexpanded variable or a moved clone), hook mode falls back to cwd-based project-root discovery. That includes the nested Grok argument when a shell does not expand nested `${VAR:-default}` — Windows `cmd`, or PowerShell when Grok's own expander does not rewrite it — because the literal text is not a directory. An empty `GROK_WORKSPACE_ROOT`, or one whose path does not exist, is treated as unset, so an older build that only sets `CLAUDE_PROJECT_DIR` still resolves, and both missing falls back to cwd. `shk doctor` warns when a managed command in the project's `.grok/hooks/shk-security.json` still embeds only `${CLAUDE_PROJECT_DIR:-.}` and not `GROK_WORKSPACE_ROOT` (counted by `--strict`); it does not read global hooks or other files in that directory. Re-run `shk hooks install-ai --tool grok` to refresh the command. `failClosed` on an otherwise current handler is not drift. Project Grok hooks stay inactive until the folder is trusted with `/hooks-trust` or `grok --trust`.

Installed entries:

| Tool | Config file | Managed entries |
|------|-------------|-----------------|
| Claude Code | `.claude/settings.json` | `UserPromptSubmit`; `PreToolUse` for `Read|Write|Edit|MultiEdit|NotebookEdit|Bash|Grep|Glob|WebFetch|WebSearch|Agent|Task|mcp__.*`; `PostToolUse` for `WebFetch|WebSearch|Bash|Grep|Glob|Read|mcp__.*|Skill|Agent|Task`. |
| Cursor | `.cursor/hooks.json` | `preToolUse` (file edits and every other tool call), `beforeReadFile`, `beforeShellExecution`, `beforeMCPExecution`, `beforeSubmitPrompt`, plus non-blocking post scans on `afterShellExecution` and `afterMCPExecution`. Prompt hooks use `--fail-on medium`. |
| Codex | `.codex/config.toml` | `PreToolUse`, `PermissionRequest`, `UserPromptSubmit`, and `PostToolUse` blocks; also ensures `features.hooks = true`. Project-local commands scan `$(git rev-parse --show-toplevel)` so Codex can start from a subdirectory. |
| Copilot | `.github/hooks/shk-security.json` (global: `~/.copilot/hooks/shk-security.json`) | Command hooks for `preToolUse`, `PermissionRequest`, `UserPromptSubmit`, `postToolUse`, and `postToolUseFailure`. Pre-tool and permission denials use Copilot's stdout JSON contract. |
| Antigravity | `.agents/hooks.json` (global: `~/.gemini/config/hooks.json`) | A managed `shk-security` entry with blocking `PreToolUse` and non-blocking `PostToolUse` hooks matching all Antigravity tools (`.*`). This covers commands, file operations, searches, scheduled prompts, subagents, permission requests, and future tool names by default. Post hooks run with `--post` and return `{}`. |
| Grok Build | `.grok/hooks/shk-security.json` (global: `~/.grok/hooks/shk-security.json`) | Schema-clean `UserPromptSubmit`, `PreToolUse`, and `PostToolUse` groups with a 30-second timeout. Matchers are omitted so every tool is covered, including MCP tools named `server__tool`. Managed groups are identified by `--hook-mode grok`. `PreToolUse` denies with `decision: deny` and exit 2. `UserPromptSubmit` blocks with `decision: block`. `PostToolUse` reports finding counts via `additionalContext` without blocking. Grok also runs hooks from `.claude/settings.json` and `.cursor/hooks.json`, so projects with managed Claude Code or Cursor hooks are scanned by those entries too. |
| OpenCode | `.opencode/plugins/shk-security.js` (global: `~/.config/opencode/plugins/shk-security.js`, or `$XDG_CONFIG_HOME/opencode/plugins/shk-security.js` when `XDG_CONFIG_HOME` is set) | A managed plugin file (plain ES module, no dependencies) that OpenCode auto-discovers; `opencode.json` is not edited. It registers `execute.before` (blocking), `execute.after` (non-blocking) and prompt hooks on the OpenCode 2.x API (`setup`) and the equivalent `tool.execute.before` / `tool.execute.after` / `chat.message` hooks on the 1.x API (`server`, OpenCode 1.18.29 or newer; older 1.x releases ignore the file), and runs `shk scan <project> --hook-mode opencode` for each event with the tool name and arguments on stdin. Every tool is covered, including MCP tools (on 2.x, the calls made from Code Mode's `execute` tool) and subagent calls (`task` on 1.x, `subagent` on 2.x). Pre-tool and prompt hooks fail closed: exit 2, a timeout (30 s), a missing `shk` executable, unparseable output, or a hook payload the plugin does not recognize blocks with a metadata-only reason; post hooks never block. A blocked prompt is replaced by a notice with its attachments (and on 2.x, skill selections) removed, and OpenCode sends that notice in its place; a draft the plugin cannot replace is rejected instead, which 1.x reports only as an unexpected server error. With `shk` missing every prompt is blocked too. OpenCode 2.x discards plugin console output and gives plugins no log API, so the plugin's warnings (a missing `shk` at load time, non-blocking post-hook findings) are not shown anywhere; blocks still appear in the session as tool errors and prompt notices. Install with `--log-blocked` to keep a record of blocks and post-hook findings in `.shk/audit.log`. On 1.x the warnings go to the OpenCode log. The file is wholly owned by shk: re-running overwrites it, an unmanaged file at that path is never touched, and `shk doctor` warns when it differs from the embedded template. The plugin resolves `shk` from `SHK_BIN` (an absolute path; a relative value is ignored and every blocking hook denies), the absolute entries of `PATH`, then an absolute `$CARGO_HOME/bin`, `~/.cargo/bin`, `~/.local/bin`, and on macOS / Linux `/opt/homebrew/bin` (macOS), `/home/linuxbrew/.linuxbrew/bin` (Linux), `/usr/local/bin` (GUI-launched OpenCode does not inherit the shell `PATH`). On Windows with the npm package, only a `shk.cmd` shim is on `PATH`, which cannot be spawned without a shell; set `SHK_BIN` to the `shk.exe` path. |
| Windsurf | `.windsurf/hooks.json` (global: `~/.codeium/windsurf/hooks.json`) | Cascade hook commands for `pre_read_code`, `pre_write_code`, `pre_run_command`, `pre_mcp_tool_use` (blocking), `pre_user_prompt` (`--fail-on medium`), plus non-blocking post scans on `post_run_command` and `post_mcp_tool_use`. Cascade ignores hook stdout, so a block travels via exit code 2 + the stderr message; managed entries are identified by their `--hook-mode windsurf` command. |

Antigravity also has a unified permission engine (`Deny > Ask > Allow`, resources formatted as `action(target)`), but those lists are managed in the Antigravity settings UI and internal per-project config. Use `shk hooks install-ai --tool antigravity --apply-deny` to print recommended Deny entries to paste there; the shk PreToolUse hook provides equivalent runtime blocking regardless.

OpenCode prompt scanning covers text; it does not inspect attached file contents or selected skills before OpenCode resolves them. Post-hook findings are warnings, not output redaction. Global managed writes must remain under the home directory without passing through a symlink: an absolute `XDG_CONFIG_HOME` outside it, or a symlinked `~/.config` / `~/.config/opencode` (common with dotfile managers), is refused for an explicit OpenCode install and reported as skipped during an all-tools install or a desktop configure.

Managed entries are tagged with `"_shk_managed": true` or `# shk-managed-start` / `# shk-managed-end`. Copilot, Grok Build, and Windsurf instead keep a schema-clean config and identify managed entries by their `--hook-mode <tool>` command string. The OpenCode plugin file starts with a `// shk-managed:` header. Re-running replaces managed entries and leaves non-managed entries in place.

The Claude Code `PreToolUse` hook covers `Edit`, `MultiEdit`, and `NotebookEdit`, and the target file is scanned as it will look after the edit (see the hook mode notes under `shk scan`). An edit is therefore denied when the edited file would contain a blocking finding, including one already in the file outside the edited text; an edit that removes the finding is allowed. Projects installed before this coverage was added keep the narrower matcher until `shk hooks install-ai --tool claude-code` is re-run; `shk doctor` reports an advisory warning (counted by `--strict`) while a managed `PreToolUse` matcher differs from the current one.

The Claude Code `PostToolUse` matcher includes `Read`, `Glob`, and `Task` so that [`[hooks] mask_tool_output`](configuration.md#hooks-settings) can mask what those tools return. Installs made before they were added need `shk hooks install-ai --tool claude-code` again, and `shk doctor` warns until then. With the setting off, the post hook returns `{}` for `Read` without scanning, as the pre hook has already judged the file.

Managed Claude Code `PreToolUse` and `UserPromptSubmit` handlers set `"onFailure": "block"`, so tool calls and prompts are blocked when `shk` is missing, cannot start, or times out, instead of proceeding without a scan. `PostToolUse` handlers and `--audit` installs do not set it. The field requires Claude Code v2.1.295 or later; older versions ignore it and let the action proceed, and `shk doctor` does not check the Claude Code version.

`shk` must be on the `PATH` of every Claude Code that loads these hooks:

- **Committed settings:** a committed `.claude/settings.json` also applies to teammates, single-repository cloud sessions, and CI runners. For images, see [Containers And Sandboxes](installation.md#containers-and-sandboxes); for cloud sessions, see [Claude Code Cloud Sessions](installation.md#claude-code-cloud-sessions).
- **Global installs:** `--global` applies to every project on the machine.
- **GUI-launched clients:** these may not inherit your shell `PATH`, for example when `shk` is in `~/.cargo/bin`.

To recover from a block, install `shk` or fix its `PATH`, or remove the entries tagged `"_shk_managed": true` from the settings file. To keep blocking on findings but let actions proceed when `shk` cannot run, change `"block"` to `"continue"` by hand; `shk doctor` keeps warning, and re-running `shk hooks install-ai` restores `"block"`. `--audit` is a different trade-off: it never blocks at all.

Projects installed before this behavior keep their fail-open handlers until `shk hooks install-ai --tool claude-code` is re-run; `shk doctor` reports an advisory warning (counted by `--strict`) until then. `shk doctor` only reads the project's `.claude/settings.json`, so it does not report this for `--global` installs.

See [Uninstall](installation.md#uninstall) for removing managed hooks, skills, generated workflows, and stored dotenvx keys.

In pre-hook mode, `shk` also runs an action guard before content scanning. It blocks sensitive file access, environment dump commands, reads from credential stores, destructive filesystem operations, direct database mutation commands, privilege or system changes, external transfer commands, commands that turn off a proxy or TLS verification, and package manager operations when they are visible in the hook payload. For `--hook-mode opencode` it also blocks OpenCode 2.x Code Mode `execute` code that uses `fetch` (category `external_transfer`; allow it with `CodeMode(fetch)`). Tune this with `[action_guard]` in `shk.toml`; `--audit` remains non-blocking, while `--log-blocked` records only the action category.

For shell commands the guard goes by arguments as well as command names. A dotenv file other than a template may only be handed to a short list of commands that do not print it (`ls`, `stat`, `test`, `touch`, `rm`, `chmod`, `echo`, `git add`, `git status`, `dotenvx`, `shk`, …); every other command with a dotenv argument is denied (including `git log -- .env`, `git grep .env`, and `tar --exclude=.env`), as is an input redirection from a dotenv file, a `tokens/*.json` file, or a shell history file (`< .env`). `git`, `dotenvx`, and `shk` are only on the list for subcommands that do not print the file (`git diff`, `git add -p`, `dotenvx get`, `shk mask` are denied), and the command behind `dotenvx run --` or `shk env run --` is checked on its own. `shk env run --no-redact` is denied: it leaves decrypted values in the command's output (see [Output redaction](#output-redaction)). This also covers the npm package's name and `shk` behind a package runner (`security-harness-kit …`, `npx security-harness-kit …`, `npx shk …`, `pnpm exec shk …`, `bun x …`), for `shk env decrypt` and `--reveal` as well. The flag is looked for as a whole word anywhere in the command, with quotes and backslashes removed, so a `--no-redact` meant for the command behind `--` is denied too. Writing to a dotenv file through an output redirection (`> .env`) is not a read. A dotenv schema named exactly `.env.schema` (Varlock) is not treated as a dotenv file by these rules, so commands may read it, and so may a file tool (`Read`). A file tool that writes it (`Write`, `Edit`) is denied as `secret_file_access`: the schema says which values a credential broker keeps from the agent, and an edit such as `@proxy=passthrough` would hand them over. Whether a call writes goes by the tool's name (`Write`, `Edit`, `search_replace`, `replace_file_content`, …). The entry on disk has to be a schema: a directory of that name, or a symlink to a file of another name, is a sensitive path, and so is every `.env.schema` in a directory that also holds such an entry under another spelling (`.ENV.SCHEMA -> .env`), because a command's text is read in lower case. A relative path is looked up in the project directory, in the working directory the hook payload names (`cwd`, `workdir`), in the hook's own, and in every existing directory the command names (`cd sub && cat .env.schema`, `git -C sub …`, `find sub …`), so a disguised entry in any of them denies the read. A path whose directory only the shell can work out is denied as well, since where it leads cannot be told from the text: a variable other than `$PWD`, `$CLAUDE_PROJECT_DIR`, `$HOME` and `~` (`$dir/.env.schema`), a command substitution other than `$(pwd)`, or a glob, a brace list or a parenthesis in the directory (`*/.env.schema`, `routes/[id]/.env.schema`), in quotes or not, because a later expansion may still apply it. Name the schema by a literal path instead, read it with a file tool, or change to the directory first (`cd 'routes/[id]' && cat .env.schema`). That includes a pattern that only a program reads (`rg -g '**/.env.schema'`, `git log -- '*/.env.schema'`): which commands only filter by it is not worked out. Give the name alone (`rg -g .env.schema`, `git log -- .env.schema`) or use the search tool, whose own `glob` is not such a path. A directory the command changes to is followed when it is written out, alone or with `$PWD`, `$(pwd)`, `~+`, `$CLAUDE_PROJECT_DIR`, `$HOME`, `~` or `$(git rev-parse --show-toplevel)` in front, through a chain of `cd`s of any length. The words are split and unquoted the way the shell does it, so a directory with a no-break or full-width space, a `=`, a backslash or a quote in its name, one named `~`, and a name that an escaped line break splits are found. A directory spelled as a pattern (`cd app*`, `cd s[u]b`, `cd {sub,}`, `git -C app* …`) is matched against what is on disk, a brace list and a bracket expression as if they matched anything. Where a `cd`, `pushd` or `chdir` goes somewhere only the shell can work out (`cd "$dir"`, `cd $ROOT/sub`, `cd "$(mktemp -d)"`, `cd -`, `cd ~other`), a relative schema path in the same call may lead anywhere and is denied, a real schema included: name the schema by its absolute path there, read it with a file tool, or run the `cd` in a call of its own. The same holds when a call names more than 256 existing directories or more than 4,096 different words, or when finding them takes more than 65,536 directory lookups, and when a call changes to the home directory (`cd`, `cd ~/project`) while the hook's environment names none (`HOME`, `USERPROFILE`). A `cd` inside a command substitution or a quoted command string (`echo "$(cd sub && cat .env.schema)"`, `bash -c 'cd sub && …'`) is read the same way, four levels deep; a relative schema path behind deeper nesting is denied. A directory handed to one program (`git -C sub …`, `env --chdir=sub …`) is followed when it is written out or a pattern. One that only the shell can work out (`git -C "$dir" …`, `tar -C "$tmp" …`) is left aside, unless the same program is also handed a schema path that is not absolute (`env -C "$dir" cat .env.schema`): that is denied. A schema path is also read as the whole shell word it is part of: the directory in front of the name is looked up as the shell reads it, and so is what stands behind an option letter, an `@`, a `=`, a `:` or a comma in that word (`xargs -asub/.env.schema`, `gcc @sub/.env.schema`, `pip install -rsub/.env.schema`). Not followed: `CDPATH`, a directory a function or an alias changes to behind a name of its own, zsh glob qualifiers, and a directory another program changes to by itself. The lookup keeps a planted look-alike of the schema from being read by its name; it is not a boundary, and a symlink to `.env` under any other name is not recognised by the guard at all. A directory in the schema's path that cannot be listed is taken to hold a disguise, and so is one the command names elsewhere (`cd locked && cat .env.schema`) when it can be entered; one that cannot be entered either is left aside (`ls /root; cat .env.schema`). Every schema path beyond the first 256 of one call is denied. A search that walks the tree itself (`find . -name .env.schema -exec cat {} +`) is judged by the directories it names. Allow edits with `allow = ["Write(.env.schema)", "Write(*/.env.schema)"]`. `*` matches any characters, including `/`, and may be empty, so `Write(*.env.schema)` also allows `prod.env.schema`. `Write(.env.schema)` is the relative name (`./` is removed before the comparison). `Write(*/.env.schema)` requires a slash immediately before `.env.schema`, which covers a nested or absolute path and does not match `prod.env.schema`. When a file tool reads a schema, its content is scanned like any file that is read, so a plaintext secret in it still blocks the read; what the scan leaves out in a schema is described under [Dotenv schemas](detection-model.md#dotenv-schemas). The output of a shell command that prints the schema (`cat .env.schema`) is checked by the post hook like any other command output, which reports findings and does not block, and which does not know the output came from a schema. A `Write` allow entry applies only to file-tool actions. Shell command text is a separate check: the reader does not treat an in-place edit or an output redirection as a file-tool write, and it does not deny every shell command that can change the file. That is a limit of the reader, not a second allow path. An agent's own deny list is separate from the guard: the Claude Code `permissions.deny` entries that `--apply-deny` merges include `Read(.env.*)`, which Claude Code applies to `.env.schema` and `.env.example` as well. A project tool that loads the file itself, such as `docker compose --env-file .env up`, needs an allow entry: `allow = ["Bash(docker compose --env-file .env up)"]`. A script handed to a shell in a heredoc or here-string is scanned like a `-c` argument. A shell reads its commands from the heredoc or here-string with any option in front of it but `-c`: also with an option that takes a value (`bash -euo pipefail <<EOF`, `-o errexit`, `-O extglob`, `--rcfile file`), with arguments behind `-s` (`bash -s deploy <<EOF`, and also `bash -s bash <<EOF`, `bash -s ~/.bashrc <<EOF`, `bash -s -- -c <<EOF`, where the extra word is a positional parameter), and with an option glued to the operator in front of a quoted delimiter (`bash -x<<'EOF'`, `python3 -<<'PY'`). `--rcfile` and `--init-file` take the next word as a file name (`bash --rcfile ~/.bashrc <<EOF`, `bash --rcfile sh <<EOF`). The command after `-euo pipefail -c`, `-oc pipefail` or `-Oc extglob` is checked as the program `-c` runs. A pipe or a redirected file into `bash -C` or `bash -euo pipefail` is denied, because that shell reads it as its script. A script file or an inline program in front of the operator makes the heredoc its input (`bash -e deploy.sh <<EOF`, `bash -ec 'wc -l' <<EOF`), as before. The string behind `bash -c`, `sh -c`, `eval` or a here-string is also read as the outer shell hands it over: inside double quotes a backslash is removed in front of `"`, `\`, `$`, a backtick and a line break and kept everywhere else, so `bash -c "echo \"\$(cat .env)\""` is checked as `echo "$(cat .env)"`, which is what the inner shell runs, also behind `env`, `nohup`, `xargs`, `sudo` and the like and through several such strings inside each other. This is one more reading, so it denies commands and allows none that was denied without it. A string that only names such a command stays allowed where it would be when typed on its own (`bash -c "git commit -m \"docs: never cat .env\""`, `bash -c "echo \"\$(echo hi)\""`), while one whose substitution is escaped once more, which the inner shell only prints (`bash -c "echo \"\\\$(cat .env)\""`), is denied as in earlier releases (and now behind nested wrappers as well). What an inner shell only gets from its own arguments is not followed (`sh -c "cat \"\$1\"" sh .env`). The body of a heredoc that a shell reads (`bash <<EOF`, `sh -s <<EOF`, `cat <<EOF | sh`, `. /dev/stdin <<EOF`, `eval "$(cat <<EOF` … `)"`) is read as handed over as well. Behind an unquoted delimiter, the shell that opens the heredoc removes a backslash in front of `$`, a backtick, `\` and a line break before the reader gets the body (a `"` is ordinary text there, and a backslash in front of it or of anything else stays), so `bash <<EOF` / `echo "\$(cat .env)"` / `EOF` is checked as `echo "$(cat .env)"`, which is what the reading shell runs; a heredoc inside that body takes off one more (`\\\$`). Behind `<<-` the body is also read without the tabs at the start of its lines, quoted delimiter or not, so that a line break the reader joins leaves the word it leaves in the shell (`cat .e\` / tab `nv`). A body behind a quoted delimiter is otherwise handed over as written (`bash <<'EOF'` / `echo "\$(cat .env)"` / `EOF` prints the text and is allowed), and a heredoc that no shell reads is text (`cat > notes.md <<EOF` / `run \$(cat .env) yourself` / `EOF`). `watch` hands its words, joined by blanks, to `sh -c` (procps-ng) or `system` (BusyBox), so its string is read like the one behind `sh -c`: `watch -n1 "cat \${x:-.env}"` and `watch 'ls; cat .env'` are denied like `watch -n1 "cat .env"`. With `-x` / `--exec` the words run as they are and are read as the command of a wrapper such as `timeout`. A heredoc's body starts behind the whole command line, so a line joined by a trailing backslash (`cat <<EOF | \` / `  sh`) is still read as the command. Where a body starts or ends can be read in more than one way (a quote or a substitution left open on the line that opens the heredoc, a delimiter that a trailing backslash splits, which bash and zsh take for the end of the body and dash and ash do not, a heredoc opened inside a `$(…)` or backtick substitution that ends before the heredoc's delimiter), the whole command is read each way and denied when any reading finds something to deny. One of those readings is the one earlier releases took, so a command they denied is still denied. A shell command is then read once more the way each of bash, dash, zsh and BusyBox `sh` nests it, and denied when any of them would run a command the guard denies: quotes inside a quoted substitution (`echo "$(echo "it's")"; …`), backticks inside backticks, a heredoc opened inside backticks, inside a `case` clause in `$(…)` or inside a process substitution, a script with CRLF line ends, the forms a heredoc delimiter may take in one shell and not in another (`<<E$'x'`, `<<E$(x)`, `<<E${x<y}`, a backtick substitution that runs on into the next line), and `<<`, `((` or `$[` inside `${…}`, which open nothing there. This reading is for shell commands only: a file body or a message that a tool call carries is read line by line as before. It follows substitutions 64 levels deep; a command that nests them deeper is denied as `opaque_execution`. Inside a backtick substitution, a pair of escaped backticks on one line of a heredoc body the shell expands is the substitution it is in every one of these shells (``msg=`cat <<EOF`` / ``Run \`date\` first`` / `EOF` / `` ` ``): what stands between the pair is checked as a command, and the text around it is text. A line there with a backtick that is not escaped, or with an odd number of escaped ones, is read as command text as well, because the shells disagree on where such a substitution ends. The work per hook call is bounded, and a command that needs more is denied as `opaque_execution`: 1 MiB of text read again behind the first pass (the string of a `bash -c`, a substitution, what a wrapper runs), or four times the payload's length when that is more, counted for each reading on its own, so a long script is not denied for a first line that calls for several readings; and, behind a wrapper with an option the guard does not know (`nice --zz …`, `xargs --zz …`), where every later word may be the command, 256 words that can start a denied command and 512 such re-readings per call. A command longer than 64 KiB that holds more than 4,096 backticks is denied as `opaque_execution`. A word that is only denied together with others (`git`, `npm`, `export`, `declare`, `op`, `aws`, `vault`, …) counts there only when the words behind it hold what the guard looks for (`credential`, `strict-ssl`, a proxy or TLS variable, `read`, `get-`, …), so a long list of `git status`-like words behind such a wrapper is not denied. An expansion is read as far as its text shows what it turns into. A word is read the way the shell leaves it when no variable is set: the default of `${x:-…}`, `${x-…}`, `${x:=…}` and `${x=…}` stands for the expansion (so do zsh's `${x::=…}` and `${:-…}`), the text of `${x:+…}` is read both as given and as nothing, and every other expansion as nothing. So `cat ${x:-.env}`, `cat .env$c`, `cat .env${x:-}`, `cat .e${x:-n}v` and `cat < ${x:-.env}` are denied like `cat .env`. `$?`, `$$`, `$#`, `${#x}` and `$((…))` are never empty and `${x:?…}` stops the command, so `cat .env$?` names another file. What such a word is denied goes by the command, as for a name that is written out: `echo ${x:-.env}`, `test -f "${ENV_FILE:-.env}"`, `ENV_FILE=${ENV_FILE:-.env}` and `export ENV_FILE=${ENV_FILE:-.env}` only pass the name on and are allowed, while `cp .env.example ${target:-.env}`, `source ${ENV_FILE:-.env}` and `docker compose --env-file ${ENV_FILE:-.env} up` are denied like the same commands with `.env` written out and take the same kind of allow entry, which is matched against the command as it is written: `allow = ["Bash(cp .env.example *)"]`. A command substitution in an argument (`$(…)` or backticks) is denied when a word inside it names such a file, whatever prints it there: `cat $(echo .env)`, `cat $(ls .env)`, `cat < $(echo .env)`, `docker compose --env-file $(echo .env) up`. Inside a substitution that goes for dotenv files, `tokens/*.json` and shell history, the files that are secret whatever they are called; the wider name patterns a file-reading command is denied (`credentials.json`, `config/api_key`) only count where the name is written in the word itself or in a default, so `cat ${x:-credentials.json}` is denied and `cat $(echo credentials.json)` is not. An ANSI-C quoted string in a substitution is read as the text it spells (`cat $(echo $'\x2eenv')`). What an unquoted substitution prints is split into words; inside a quoted one a quoted word is kept whole, so `git commit -m "$(echo 'never cat .env')"` and `echo "$(echo cat .env)"` are allowed, and `git commit -m "$(echo fix .env loading)"` is not: quote the text, or write the message as a heredoc (`"$(cat <<'EOF'` … `EOF` / `)"`), whose body is read for a file name only where the substitution is handed to a command that reads files (`cat $(cat <<EOF` / `.env` / `EOF` / `)`). Other commands that read nothing are denied the same way when the name stands as a word of its own in a substitution (`make X=$(test -f .env && echo a)`, `cat $(find . -name '*.txt' ! -name .env)`). A substitution or a default where the command stands is read as the command: the arguments of `echo`, `printf` and `print` in it and the body of a heredoc in it are taken for what it prints, each word of that may be the command, text glued to the substitution is one word with what it prints (`c$(echo url)` is `curl`), and so is an expansion that adds no characters (`c${x}url`, `c${x:-}url`, `curl${x}`, `c$(echo)url`, `c$(echo -n)url` and `c$(true)url` are `curl` when the variable is not set or the substitution prints nothing; an unquoted empty leading expansion such as `${x} curl …` or `$(true) curl …` vanishes and leaves the following word as the command, while a quoted one such as `"$x" curl …` stays an empty command word). The words behind the substitution follow it. So `$(echo cat .env)`, `` `echo cat .env` ``, `$(printf "%s " cat; echo .env)`, `$(case x in x) echo "cat .env";; esac)`, `c$(echo at .env)`, `${x:-cat .env}`, `$(echo curl) https://example.com` and `${SUDO:-sudo} apt-get update` are denied like the commands they run, in every place a command may stand (`if $(…); then`, `x=1 $(…)`, `eval "$(…)"`, `sh -c "$(…)"`); so is `"$(echo cat .env)"`, which runs nothing, because the quotes are not told apart there, and any substitution in that place that holds a dotenv name as a word (`$(tr a a <<< "cat .env")`). `$(echo ls) -la`, `$(which python3) script.py`, `e${x}cho hello`, `c${x}at notes.txt`, `eval "$(ssh-agent -s)"` and `${PYTHON:-python3} -m pytest` are allowed. In the text of `bash -c`, `sh -c` and `eval` the same is read once more with the backslash taken off every escaped `$` and backtick (`bash -c "cat \${x:-.env}"`, `eval cat .env\$c`). That reading does not go by the quotes the text stood in, so a string in single quotes whose escaped substitution names such a command is denied as well, although the inner shell only prints it (`bash -c 'echo "\$(cat .env)"'`). An unquoted default handed to `sh -c` or `bash -c` is read as one word, which is how zsh hands it over (`sh -c ${x:-cat .env}` is denied; bash, dash and BusyBox `sh` would run `cat` alone). Substitutions are followed 16 levels deep in such a word, and a `${…}` is read 16 levels deep inside others; a command that nests either deeper is denied as `opaque_execution`. What the text does not show stays out of reach, and these are allowed: a value assigned earlier and expanded later (`x='cat .env'; $x`, `: ${x:=.env}; cat $x`), because the guard reads one command at a time and keeps no variables; a value in front of the dot of the name, which is taken to be the stem of the name, since `cat $STAGE.env` and `--env-file $STAGE.env` are common and `prod.env` is no dotenv file to the guard (the same word reads `.env` when the variable is empty); a name that is not written out in one piece (`cat $(echo .e)nv`, `cat .e$(echo n)v`, `cat $(printf '.%s' env)`, `cat $(ls -a | grep '^.env$')`), because no word of the command is the name; and a command or a name put together by a program other than `echo` and `printf` (`$(echo tac .vne | rev)`, `base64 -d`), because the guard would have to run it. More of what the guard does not follow is under [Hook Action Guard](detection-model.md#hook-action-guard). One handed to Python, Node, Ruby, Perl, or PHP that way (with no script file or `-m` / `-c` / `-e` on the command line, so the heredoc is the program and not its input) is denied when it names a dotenv file or prints the whole environment in a plain form (`print(os.environ)`, `console.log(process.env)`); reading, copying, or testing variables is allowed. A shell without a script that sits directly behind a pipe or reads a redirected file (`… | bash`, `… | (bash)`, `bash < file`) cannot be analysed and is denied. A tool call that names a target path (`path`, `file_path`, `paths`, a search tool's `glob` / `include`) counts as a read unless the payload looks like a write; when the payload does not say that it reads, only dotenv files, `tokens/*.json`, and shell history are denied, not the broader name patterns. The body of a patch tool call (Codex `apply_patch`) is file content and is not read as a command.

The guard also denies commands that print a secret from the place it is stored, in every profile (category `secret_dump_command`). An agent is meant to use such a secret through `shk env run` or a credential broker, not to read it:

| Store | Denied |
|-------|--------|
| 1Password CLI | `op read`, `op inject`, `op item get`, `op document get`, `op run --no-masking` |
| macOS Keychain | `security find-generic-password` and `find-internet-password` with `-w` or `-g`, `security dump-keychain -d` |
| Secret Service, Python keyring, pass | `secret-tool lookup`, `secret-tool search`, `keyring get`, `pass show NAME`, `pass NAME` |
| Varlock | `varlock reveal`, `varlock printenv`, `varlock load --format …` (or `-f`) without a plain `--agent`, `varlock run --no-redact-stdout` |
| AWS | `aws secretsmanager get-secret-value`, `batch-get-secret-value`, and `aws ssm get-parameter`, `get-parameters`, `get-parameters-by-path`, `get-parameter-history` with `--with-decryption` |
| Google Cloud | `gcloud secrets versions access`, `gcloud auth print-access-token`, `print-identity-token`, `print-refresh-token`, `gcloud auth application-default print-access-token` |
| Azure | `az keyvault secret show`, `az keyvault secret download`, `az account get-access-token` |
| Vault, Doppler, Infisical | `vault read`, `vault kv get`, `doppler secrets get`, `doppler secrets download`, `infisical export`, `infisical secrets get` |
| GitHub CLI, Git | `gh auth token`, `gh auth status --show-token`, `git credential fill`, `git credential-<helper> get` |
| Kubernetes | `kubectl get secret … -o <format>` or `--template=…` (also `oc`), except `-o name` and `-o wide`; `kubectl get --raw` with the path of a secret, percent-escaped or not |

Commands that list, create, or update entries are allowed (`op item list`, `aws secretsmanager list-secrets`, `vault kv put`, `gh auth status`), as are commands that hand the values to a program without printing them (`op run -- …`, `doppler run -- …`, `varlock run -- …`). Allow a read that a project needs with an entry such as `allow = ["Bash(op read op://dev/*)"]`. Behind a wrapper whose options the guard does not know (`xargs -n 20 grep -n pass src`), the word `pass` is only read as the password store when `show` follows it.

In the `recommended` and `strict` profiles the guard denies commands that take what runs after them off the proxy, or that turn off TLS verification (category `broker_bypass`). A credential broker is a proxy that adds the real credential to a request, so that the agent only holds a placeholder. It depends on both settings, and an agent that meets a certificate or connection error tends to switch them off instead of reporting the error:

- **Proxy variables:** `unset HTTPS_PROXY` (also `HTTP_PROXY` and `ALL_PROXY`, in upper or lower case), `export -n HTTPS_PROXY` (with or without a value), `declare +x HTTPS_PROXY`, `env -u HTTPS_PROXY …` (also inside the string of `env -S`), an empty assignment (`HTTPS_PROXY= node app.js`, `export HTTPS_PROXY=`), and `NO_PROXY=*`.
- **TLS verification:** `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY` set to any value, `npm_config_strict_ssl=false`, `YARN_ENABLE_STRICT_SSL=false`, `git -c http.sslVerify=false …`, `git clone --config http.sslVerify=false …`, `git config http.sslVerify false`, and `strict-ssl` turned off for npm, pnpm, or Yarn (`npm config set strict-ssl false`, `--strict-ssl=false`, `--no-strict-ssl`, `yarn config set enableStrictSsl false`). A command that only names a setting, such as a commit message or a search pattern, is not denied, and neither are words behind `--` that a package manager hands to a script.

Pointing a proxy variable at an address, exempting named hosts (`NO_PROXY=localhost,.internal`), and adding a certificate authority (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`) are allowed. `curl -k` and `curl --noproxy` need no rule of their own in these profiles: `curl` and `wget` are denied there as `external_transfer`. What the two checks do not see is listed in [Hook Action Guard](detection-model.md#hook-action-guard). Projects that already run one of these commands should add an `[action_guard].allow` entry and check the result with `shk doctor`, as described in [Migrating to deny-by-default credential guards](migration/deny-by-default.md).

Action guard allow patterns apply to individual shell segments by default. A pattern for the first command does not implicitly allow later `&&`, `||`, pipe, or semicolon-separated commands; a compound allow must include the separators and cover the complete trusted command.

## `shk ci init github`

Generate a GitHub Actions workflow that installs a verified `shk` release archive (`gh release download`, `sha256sum -c`, and `gh attestation verify`) and runs `shk scan` on every pull request and push to `main`.

```bash
shk ci init github
shk ci init github --dry-run
shk ci init github --mode audit
shk ci init github --fail-on critical
shk ci init github --upload-sarif
shk ci init github --shk-version v0.8.5
shk ci init github --output .github/workflows/security.yml --force
```

Options:

| Option | Behavior |
|--------|----------|
| `--mode <blocking|audit>` | `blocking` (default) fails the workflow when findings meet `--fail-on`. `audit` always exits `0` and is intended for non-blocking adoption. |
| `--fail-on <severity>` | Severity threshold for blocking mode. Valid values: `info`, `low`, `medium`, `high` (default), `critical`. Ignored under `--mode audit` (a warning is printed). |
| `--path <path>` | Path passed to `shk scan`. Defaults to `.`. |
| `--repo <owner/name>` | GitHub repository hosting `shk` releases. Defaults to `Kazuki-tam/security-harness-kit`. |
| `--shk-version <version>` | Release version to install. Defaults to the generating `shk` release (`v` + crate version). Also accepts `latest` or a SemVer-ish tag such as `v0.3.0`. |
| `--upload-sarif` | Emit SARIF, upload it with `github/codeql-action/upload-sarif@v4`, and add `security-events: write` plus `actions: read` permissions. The scan exit code is applied after upload. |
| `--output <path>` | Workflow destination path. Defaults to `.github/workflows/shk.yml`. |
| `--dry-run` | Print the workflow YAML to stdout without writing it, including any commit SHA pins `--force` would keep from the existing file. |
| `--force` | Overwrite an existing workflow file. If that file pins `actions/checkout` or `github/codeql-action/upload-sarif` to a full commit SHA, the pin and its trailing `# vN` comment are kept instead of the generated major tag. |

Generated workflows include `permissions: contents: read` and a `concurrency` block with `cancel-in-progress: true` so reruns on the same ref supersede in-flight jobs. With `--upload-sarif`, the generated workflow also grants `security-events: write` and `actions: read`; private repositories require GitHub Code Security. The CLI rejects unsafe values for `--repo` and `--shk-version` to keep the generated release download commands well-formed.

See [GitHub Actions integration](ci.md) for a full guide covering the generated YAML, blocking vs audit rollout, pinning a release, and PR Required Check setup.

## `shk skills`

Manage Claude Code / Codex / Cursor / Copilot / Antigravity / Grok Build / OpenCode / Windsurf skills bundled with `shk`. Skills are embedded in the binary and deployed to project directories on demand.

```bash
shk skills list
shk skills status
shk skills install
shk skills install --tool claude-code
shk skills install --tool codex
shk skills install --tool cursor
shk skills install --tool copilot
shk skills install --tool antigravity
shk skills install --tool windsurf
shk skills install --tool opencode
shk skills install --tool all --global
shk skills install --dry-run
shk skills install --force
```

### `shk skills list`

Print the built-in skills available for installation.

### `shk skills status`

Show the installation status for all supported tools (project and global paths).

### `shk skills install`

Install the `shk` skill to the current project's skill directories.

Options:

| Option | Behavior |
|--------|----------|
| `--tool <tool>` | Target: `claude-code`, `codex`, `cursor`, `copilot`, `antigravity`, `grok`, `opencode`, `windsurf`, or `all` (default: `all`). |
| `--global` | Write to user-level directories (`~/.claude/skills/`, `~/.agents/skills/`, `~/.grok/skills/`, `~/.copilot/skills/`, `~/.gemini/config/skills/`, or `~/.codeium/windsurf/skills/`) instead of the project. |
| `--dry-run` | Print planned paths without writing files. |
| `--force` | Overwrite an existing skill file. |

Install destinations:

| Tool | Project path | Global path |
|------|-------------|-------------|
| `claude-code` | `.claude/skills/shk/SKILL.md` | `~/.claude/skills/shk/SKILL.md` |
| `codex` / `cursor` / `opencode` | `.agents/skills/shk/SKILL.md` | `~/.agents/skills/shk/SKILL.md` |
| `copilot` | `.github/skills/shk/SKILL.md` | `~/.copilot/skills/shk/SKILL.md` |
| `antigravity` | `.agents/skills/shk/SKILL.md` (shared with codex/cursor/opencode) | `~/.gemini/config/skills/shk/SKILL.md` |
| `grok` | `.grok/skills/shk/SKILL.md` | `~/.grok/skills/shk/SKILL.md` |
| `windsurf` | `.windsurf/skills/shk/SKILL.md` | `~/.codeium/windsurf/skills/shk/SKILL.md` |

All destinations use the directory-plus-`SKILL.md` layout from the [open agent skills standard](https://agentskills.io), which is also the layout Claude Code loads skills from. The skill file is embedded in the `shk` binary at build time and requires no network access.

Versions up to 0.3.17 wrote the Claude Code skill as a flat `.claude/skills/shk.md` file, which Claude Code does not load. Re-running `shk skills install` writes the new layout and removes the legacy flat file.
