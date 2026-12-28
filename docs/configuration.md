# Configuration

`shk` reads project policy from `shk.toml` in the current working directory. If the file is absent, read-only commands use built-in defaults. Commands that write project or tool configuration require `shk.toml`. Pass the global `--project-root <DIR>` flag to resolve the policy from another directory.

Create a starter policy as part of the interactive first-run setup, or write only the policy file:

```bash
shk init
shk policy init
```

Create a stricter starter policy that fails on medium-severity findings:

```bash
shk init --strict
shk policy init --strict
```

## Policy Reference

Default policy shape, plus an optional `secrets push` profile example:

```toml
[scan]
include = ["**/*"]
exclude = [
  ".git/**",
  "node_modules/**",
  "dist/**",
  "build/**",
  "coverage/**",
  "**/*.svg",
  "**/*.png",
  "**/*.jpg",
  "**/*.jpeg",
  "**/*.gif",
  "**/*.webp",
  "**/*.ico",
  "**/*.icns",
  "**/*.avif",
  "**/*.bmp",
  "**/*.tif",
  "**/*.tiff",
  "**/*.mp4",
  "**/*.m4v",
  "**/*.mov",
  "**/*.webm",
  "**/*.mkv",
  "**/*.avi",
  "**/*.ogv",
  "**/*.mp3",
  "**/*.m4a",
  "**/*.wav",
  "**/*.flac",
  "**/*.aac",
  "**/*.ogg",
  "**/*.opus",
  "**/*.woff",
  "**/*.woff2",
  "**/*.ttf",
  "**/*.otf",
  "**/*.eot"
]
max_file_size_bytes = 1048576
binary_detection_bytes = 8192
follow_symlinks = false
include_binary = false
# artifact_exclude applies only to `shk scan --artifacts`, matched relative to
# the scanned directory. Omit it for the built-in defaults (.git/, node_modules/, media, fonts).
# artifact_exclude = ["**/*.map"]
artifact_max_file_size_bytes = 33554432

[rules]
secrets = true
pii = true
pii_languages = ["en", "ja"]
env = true
internal_terms = false
ai_context = true
# .env.schema resolvers whose arguments are entry names, not values.
# Case-sensitive. Empty reports pass("…"), exec("…"), awsSecret("…").
trusted_resolvers = []

[thresholds]
default_fail_on = "high"
scan_fail_on = "high"
pre_commit_fail_on = "high"

[mask]
mode = "strict"
min_severity = "medium"
redaction = "match"
# preserve_prefix = 4
# preserve_suffix = 4

[hooks]
mask_tool_output = false

[action_guard]
enabled = true
profile = "recommended"
allow = []
deny = []
# AI agent writes to shk.toml, .shk/ and AI hook settings: ask | deny | allow.
# Applies even when the action guard is disabled.
protected_config = "ask"

[doctor.ignore]
required_patterns = [
  ".env",
  ".env.*",
  "!.env.example",
  "secrets/**",
  "credentials/**",
  "*.pem",
  "*.key",
  "*.p12",
  "*.mobileprovision",
  "*.log",
  "*.shk-map"
]

# Optional profiles for `shk secrets push`.
[secrets.profiles.prod]
provider = "aws"
mode = "blob"
target = "app/prod/dotenv"
source = ".env.production"
audit = true
confirm = true

# Optional env secret store (default: OS keyring).
# [env]
# secret_store = "keyring" # keyring | 1password
# project_id = "acme/backend-api" # required when secret_store = "1password"
# redact_output = "auto" # auto | always | never: redact decrypted values in `shk env run` output
# [env.onepassword]
# vault = "shk-project-keys" # required when secret_store = "1password"
```

`shk init --strict` uses the same structure but sets `default_fail_on`, `scan_fail_on`, and `pre_commit_fail_on` to `medium`.

## Scan Settings

| Key | Default | Behavior |
|-----|---------|----------|
| `include` | `["**/*"]` | Glob patterns included in scans. |
| `exclude` | Built-in generated file and media exclusions | Glob patterns excluded from scans. |
| `max_file_size_bytes` | `1048576` | Files larger than this limit are skipped. |
| `binary_detection_bytes` | `8192` | Number of leading bytes inspected for binary detection. |
| `follow_symlinks` | `false` | Whether scanner traversal follows symlinks. A symlink to a directory above the scan root is reported as a walk error and is not descended into. |
| `include_binary` | `false` | Whether binary-looking files are scanned instead of skipped. |
| `artifact_exclude` | `.git/`, `node_modules/`, media, and font exclusions | Glob patterns excluded from `shk scan --artifacts`, matched relative to the scanned directory. `include` and `exclude` do not apply in that mode. Directories named by a `**/<name>/**` pattern are not descended into. |
| `artifact_max_file_size_bytes` | `33554432` | Per-file size limit consulted by `shk scan --artifacts`. The scan uses the larger of this and `max_file_size_bytes`, capped at 134217728 (128 MiB). `0` is clamped to the 32 MiB default 33554432. A value of this key above 134217728 is clamped to that cap. Both cases add a low `policy.artifact_max_file_size_bytes` finding and do not fail policy load. |

Only an absent key falls back to the default. `include = []` scans nothing and `exclude = []` disables the built-in exclusions. There is no JSON schema for `shk.toml`. Unknown keys under `[scan]` are ignored, so `artifact_exclude` and `artifact_max_file_size_bytes` have to be spelled exactly. `shk policy init` writes `artifact_max_file_size_bytes` and leaves `artifact_exclude` commented. `shk doctor ignore` checks gitignore patterns, not these keys.

Supported document formats (`.docx`, `.xlsx`, `.pptx`, and text-layer `.pdf`) are text-extracted before binary skipping. Office findings are labelled with internal entry paths such as `report.docx:word/document.xml`; PDF findings use the PDF path itself. Image-only PDFs are not OCRed and produce `scan.document_text_empty` when no text can be extracted.

## Rule Settings

| Key | Default | Behavior |
|-----|---------|----------|
| `secrets` | `true` | Enables built-in secret rules. |
| `pii` | `true` | Enables built-in PII rules. |
| `pii_languages` | `["en", "ja"]` | Enables language-gated PII rules. Universal PII rules run when `pii = true`. |
| `env` | `true` | Enables env-related rules such as `env.sensitive_assignment` (dotenv-style assignments of sensitive variable names with non-placeholder values). Env rules only apply to dotenv-style files (`.env`, `.env.local`, `dev.env`, ...); `.env.example` and `.env.sample` files are always skipped. |
| `internal_terms` | `false` | Enables custom rules with `kind = "internal"`. |
| `ai_context` | `true` | Enables high-signal AI context safety rules for Unicode controls and unsafe URI schemes. |
| `trusted_resolvers` | `[]` | Names of resolvers in a file named `.env.schema` whose arguments are entry names, commands or settings, not the value (`pass("work/smtp")`, `exec(…)`, `awsSecret("prod/db")`). Empty means none of those calls are exempt: each one under a sensitive name is `env.sensitive_assignment`. Names are case-sensitive; surrounding whitespace is removed. An empty entry, a duplicate, a name that is not an identifier (an ASCII letter or `_`, then letters, digits or `_`, at most 64 characters), and the built-in calls that already follow reference rules (`op`, `env`, `ref`, `varlock`, `fallback`, `concat`, `if`, `remap`, `cache`, `generateOtp`) are ignored. Each ignored entry is a low `policy.trusted_resolver` finding and does not fail policy load. Shaped references (`op("op://…")`, `env("VAR")`, `varlock("local:…")`, a call with no arguments) do not use this list. See [Dotenv schemas](detection-model.md#dotenv-schemas) and [Registered Varlock resolvers](migration/deny-by-default.md#4-registered-varlock-resolvers). |

Unknown keys under `[rules]` are ignored, the same way as under `[scan]`, `[thresholds]`, `[mask]`, and `[action_guard]`, so `trusted_resolvers` has to be spelled exactly. A misspelling such as `trusted_resolver` leaves the list empty and the calls stay findings. A policy that failed to load would make every blocking hook deny. `[env]` and `[pseudonymize]` reject unknown keys instead. `trusted_resolvers = []` is the same as omitting the key. A value that is not an array of strings fails policy load. Listing `exec` does not turn off format rules inside the command (`Bearer`, `ghp_`, `sk_live_`); a passphrase with no format is not reported. Prefer store resolvers such as `awsSecret` and `pass`. See [Dotenv schemas](detection-model.md#dotenv-schemas).

## Thresholds

Valid severity values are `info`, `low`, `medium`, `high`, and `critical`.

| Key | Default | Behavior |
|-----|---------|----------|
| `default_fail_on` | `high` | Fallback threshold. |
| `scan_fail_on` | `high` | Threshold for normal scans. |
| `pre_commit_fail_on` | `high` | Threshold for `shk scan --staged` and Cursor pre-hook scans. |
| `deps_fail_on` | none | Threshold for the experimental `shk deps audit`; falls back to `default_fail_on`. See [Dependency Audit Settings](#dependency-audit-settings). |

The `--fail-on` CLI option overrides the configured threshold for that command invocation.

## Mask Settings

| Key | Default | Behavior |
|-----|---------|----------|
| `mode` | `strict` | Only `strict` is supported. Other values are rejected. |
| `min_severity` | `medium` | Minimum finding severity to redact. Use `info`, `low`, `medium`, `high`, or `critical`. |
| `redaction` | `match` | `match` redacts only matched values; `full` redacts entire lines; `partial` preserves configured matched-value edges. |
| `preserve_prefix` | `4` | Characters preserved at the start of a matched value when `redaction = "partial"`. A value is redacted whole when `preserve_prefix + preserve_suffix` would keep more than half of it, so short values (phone numbers) and large settings do not leave most of a value visible. |
| `preserve_suffix` | `4` | Characters preserved at the end of a matched value when `redaction = "partial"`. |

## Hooks Settings

| Key | Default | Behavior |
|-----|---------|----------|
| `mask_tool_output` | `false` | Post-tool hooks replace values at or above `[mask] min_severity` in tool output with `[REDACTED]` before the model reads it, for the tools that let a hook replace tool output. Pre hooks then block a write that puts such a marker back into a file. |

Without `[hooks]`, AI hooks behave as before: post hooks report findings in tool output and never change it. `mask_tool_output` is read on every hook call, so turning it on or off needs no reinstall. Blocking is unchanged: `[thresholds]` (and a `--fail-on` in the hook command) still decide what a pre hook blocks, so with the defaults a file read with a `high` finding is blocked, one with a `medium` finding is read with that value masked, and what the agent writes, runs, or sends to an MCP tool is warned about at `medium` and blocked at `high`. Prompts are not masked, as no tool lets a hook rewrite them.

What each tool can do:

| Tool | Tool output | How |
|------|-------------|-----|
| Claude Code | Masked | `hookSpecificOutput.updatedToolOutput`, with the output in its own shape. Masked for `Bash`, `Read`, `Grep`, `Glob`, `Agent` (`Task`), and MCP tools (`mcp__*`, which also get `updatedMCPToolOutput`). Other tools, `WebFetch`, `WebSearch`, and `Skill` among them, get a warning: a replacement that does not match a tool's output shape can leave Claude with the original output, so a tool is only masked once a replacement has been seen to reach the model. |
| Codex | Masked | A blocking `PostToolUse` result, which Codex shows the model in place of the output; its reason holds the masked output. |
| GitHub Copilot CLI | Masked | `modifiedResult`, a masked copy of `toolResult`. |
| Cursor | Warning only | The post hooks shk installs (`afterShellExecution`, `afterMCPExecution`) cannot change what the agent reads, and file reads only have a pre hook (`beforeReadFile`). |
| OpenCode, Grok Build, Windsurf | Warning only | No way for a hook to replace tool output. |
| Antigravity | Not covered | Its post hooks receive no tool output. |

Where output cannot be masked, the hook does not pass it silently: each call with findings at or above `min_severity` reports "This tool cannot replace tool output, so shk only warns", and `--log-blocked` records it.

How output is masked:

- Only the output the tool returned is replaced, never the files a post hook reads from disk for its scan. Every string and object key in it is masked on its own; types and array order stay as they were. A number cannot be masked and stay a number, so a number with a finding is left in place, and the user and the model are told about it.
- The output of a call that read one file is masked under that file's path, so path-scoped `[[allowlist]]` entries and the file's own `# shk-ignore` comments apply, as they do in the scan. A `shk-ignore` comment in tool output or in a payload does not count, so a tool result cannot exempt itself.
- `redaction = "full"` replaces each line with a finding by `[REDACTED_LINE]`; `match` and `partial` replace the whole value by `[REDACTED]`, so no part of a value reaches the model. `shk mask` itself keeps `partial` as configured.
- Tool output beyond 2 MiB (the hook text budget) is cut: short values (field names, types, paths) are always masked whole, and the longest values are cut at the last line break that fits, with the rest replaced by `[shk: output too large to check; omitted]`. The user and the model are told that part of it was left out.
- The model gets a note next to the masked output saying how many values were replaced and that `[REDACTED]` is not the original value. The user sees `shk: masked 2 value(s) in tool output (pii.email x2)`. Findings below `[mask] min_severity` stay in the output; when a call has both, the same note and message also count those left in place, as the hook reports them when it masks nothing.

A file that the agent edits after reading it masked holds `[REDACTED]` where it cannot see the value. To keep such a marker from replacing the real value, pre hooks block a write that leaves more `[REDACTED]` or `[REDACTED_LINE]` markers than the text it replaces: an edit whose new text has more markers than its old text, a whole-file write with more markers than the file on disk (a new file has none), or a Codex `apply_patch` section that adds more than it removes. This covers the file tools of every editor (Claude Code `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and the other local write tools listed under [`shk scan --hook-mode`](commands.md#shk-scan---hook-mode)) and `apply_patch`, not shell commands such as `sed` or a redirect. The rule id is `hook.redaction_marker_write`; allow a path that is meant to hold markers (documentation about masking, test fixtures) with an `[[allowlist]]` entry such as `rule_id = "hook.redaction_marker_write"` and `path = "docs/**"`. `--log-blocked` records the block with reason `redaction_marker_write`. The rule only applies while `mask_tool_output` is on.

Notes:

- Claude Code: what `Read`, `Glob`, and `Task` return is masked only once the managed `PostToolUse` matcher includes those names. Installs made before they were added keep the old matcher until `shk hooks install-ai --tool claude-code` is rerun; `shk doctor` warns about it. The Claude Code release needs `updatedToolOutput` support; this was checked with Claude Code 2.1.353.
- Masking changes only what the model reads. The tool has already run, and Claude Code telemetry (OpenTelemetry tool spans, analytics events) captures the original output before the hook runs.
- When `[mask] min_severity` is at or above the blocking threshold, a file read is either blocked or passed unmasked. `shk doctor` warns about this while `mask_tool_output` is on.
- A false positive (a name rule matching ordinary text) hides that text from the model. Use `[[allowlist]]` or raise `[mask] min_severity` if it gets in the way.
- `--audit` hooks only record: they never mask, and `--log-blocked` post entries add `output_mask` (`masked`, `not_supported`, or `none`), `masked_count`, `output_unmasked_numbers`, and `output_omitted` / `output_unscanned`, never a value.
- Releases of shk before this setting ignore `[hooks]` without an error. `shk doctor` prints a "Tool output masking" section on releases that support it.

## Action Guard Settings

`action_guard` applies only to blocking pre-hook scans such as `shk scan --hook-mode claude-code`. It checks operation intent before content scanning, and it is skipped in `--audit` mode and in `--post` hooks.

| Key | Default | Behavior |
|-----|---------|----------|
| `enabled` | `true` | Enables action guard blocking in pre-hook mode. |
| `profile` | `recommended` | Built-in coverage level: `minimal`, `recommended`, or `strict`. Any other value falls back to `recommended`. |
| `allow` | `[]` | Action patterns that bypass action guard, for project-approved operations. |
| `deny` | `[]` | Extra project-specific action patterns to block. |
| `protected_config` | `ask` | What an AI agent's write to shk's own configuration leads to: `ask` (the user approves each write; tools without an approval prompt deny it), `deny`, or `allow`. Not affected by `enabled`, `profile`, `allow` or `deny`. See [Protected configuration](#protected-configuration). |

Action patterns use tool-like strings with `*` wildcards, such as `Bash(psql:*)`, `Bash(kubectl delete:*)`, `Read(.env)`, or `Write(tokens/*.json)`. `*` matches any characters, including `/`, and it may match an empty span. It does not stop at a path separator, so `Write(*.env.schema)` also matches `prod.env.schema`; `Write(*/.env.schema)` keeps the final component exact. A shell pattern's `:*)` is rewritten to `*)` before matching, so `Bash(psql:*)` matches a command that starts with `psql`. `allow` is checked before built-in and custom deny rules.

Shell commands are evaluated segment by segment. A single-command allow such as `Bash(echo:*)` does not allow a later segment in `echo ok && curl ...`; allow the complete compound command explicitly only when every segment is trusted. This prevents a broadly allowed first command from hiding a dangerous later command.

OpenCode 2.x Code Mode (the `execute` tool, which runs model-written JavaScript) is checked for `fetch` with a lexical scan, not a parser: code that names `fetch` is blocked as `external_transfer` in the `recommended` and `strict` profiles. Properties and object keys (`tools.web.fetch(...)`, `{ fetch: true }`) are not matched, since each MCP call reaches the hook as its own tool call; strings and comments are skipped too, unless the code has a `/` that is not a comment (division or a regular expression) or an HTML-like comment, in which case a `fetch` inside them counts as well (prose such as `'fetch the docs'` still does not). A local variable, function, or method named `fetch` is blocked too; rename it, or call the MCP tool as `tools.<server>.fetch(...)`. Use `CodeMode(fetch)` in `allow` to permit it, or in `deny` to block it under the `minimal` profile.

Commands that print a secret from a credential store (`op read`, `aws secretsmanager get-secret-value`, `gh auth token`, …) are denied as `secret_dump_command` in every profile. Commands that turn off a proxy or TLS verification (`unset HTTPS_PROXY`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `git -c http.sslVerify=false`, …) are denied as `broker_bypass` in the `recommended` and `strict` profiles, not in `minimal`. Both lists are under [`shk hooks install-ai`](commands.md#shk-hooks-install-ai). Allow what a project needs, for example `allow = ["Bash(op read op://dev/*)"]`. The upgrade steps, including `shk doctor` checks, are in [Migrating to deny-by-default credential guards](migration/deny-by-default.md).

The `strict` profile also blocks opaque execution forms such as `bash -c`, `sh -c`, `zsh -c`, `python -c`, `python3 -c`, `node -e`, `node --eval`, `ruby -e`, and `perl -e` instead of trying to fully interpret embedded scripts.

### Protected configuration

The files that decide what the guard blocks can be changed by the agent the guard watches: an `allow` entry added to `shk.toml`, `enabled = false`, or a hook taken out of `.claude/settings.json` would switch the guard off for the rest of the session. Blocking pre hooks therefore treat a write to these files as a change the user has to approve:

- `shk.toml`, in any directory;
- anything under a `.shk/` directory (the audit log);
- the hook configuration `shk hooks install-ai` writes, project and user level: `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/hooks.json`, `.codex/config.toml`, `.github/hooks/shk-security.json`, `~/.copilot/hooks/shk-security.json`, `.agents/hooks.json`, `~/.gemini/config/hooks.json`, `.grok/hooks/shk-security.json`, the OpenCode `plugins/shk-security.js`, `.windsurf/hooks.json`, and `~/.codeium/windsurf/hooks.json`;
- the bundled `shk` agent skill (`skills/shk/` under any of the skill directories `shk skills install` writes), since it tells agents how to treat the guard.

A write is a file tool that writes such a path (`Write`, `Edit`, `NotebookEdit`, an MCP filesystem tool, a copy to one, a move whose source or destination is one; not an editor's `view`), a patch (`apply_patch`) that adds, updates, deletes or moves one, `shk hooks install-ai` (except with `--dry-run`), `shk init` (except with `--no-ai-hooks` and no `--force`), `shk policy init --force`, `shk skills install`, and a shell command that names one. A shell command that only reads is not a write: `cat`, `less`, `head`, `tail`, `grep`, `rg`, `jq`, `yq` (without `-i`), `awk`, `sort`, `cut`, `diff`, `ls`, `stat`, `mkdir`, `find` (without `-delete` or `-exec`), `sed` (without `-i` or a `w` command that names a protected file), `git diff`, `git log`, `git show`, `git status`, `git add`, `git commit`, `git rm --cached`, `tar -t` / `tar --list`, `shk scan`, `shk doctor` and the like. A shell keyword, a variable assignment or a wrapper in front of a command does not change what the command is (`if [ -f shk.toml ]; then …`, `LC_ALL=C sort shk.toml`, `env cat shk.toml` and `timeout 5 cat shk.toml` are reads, `env rm shk.toml` is a write), and a `for` or `select` loop is judged by what its body does with each protected path in its list (`for f in *; do wc -l "$f"; done` is a read, `for f in *; do rm "$f"; done` is a write). Behind `sudo`, `doas`, `xargs`, `busybox`, `builtin` or `env -C`, any command that names a protected path is taken for a write, even one that only reads it, and so is a command that names one after changing directory more than eight times. An output redirection to a protected file (`> shk.toml`, `>> .shk/audit.log`, `>|`, `&>`, `>&`) and an output option (`--output shk.toml`, `--log-file=shk.toml`, `dd of=shk.toml`) are writes whatever the command, and so is a script handed to an interpreter (`python3 -c …`, a heredoc, also behind a runner such as `uv run`) that names a protected file, even one that only reads it (`python3 -m json.tool .claude/settings.json` asks). Creating an archive writes only the archive (`tar -czf out.tgz *`). Comments are not read. Removing, moving or copying over a directory that holds protected files (`rm -rf .claude`, `mv .shk x`, `cp -r other/.claude .`, `cp -r bak/. .claude`, `cp -T bak .claude`, `rm -rf sub` where `sub/shk.toml` exists) is a write too, as is extracting an archive into one (`tar -xf a.tar -C .claude`, `unzip a.zip -d .claude`) and linking a protected file or directory (`ln shk.toml h`, `ln -s .claude cfg`), which would let a later command change it under another name. Paths are read as the command would: after a `cd` earlier in the command line, and with line continuations joined, ANSI-C quoting decoded (`$'\x73hk.toml'`), quotes and backslashes inside a name removed (`sh''k.toml`), unquoted brace lists expanded (`rm s{hk,x}.toml`) and unquoted globs (`rm *.toml`, `rm .claude/*`, `> [s]hk.toml`) matched against the files on disk; a quoted pattern (`find . -name '*.toml'`) is the command's, not the shell's. `uniq IN OUT` writes OUT. Symlinks are followed: a write to a link that leads to `shk.toml` counts. A shell that runs a script shk cannot see (`printf … | sh`) is a write when the command line names a protected file.

`protected_config` decides what a write leads to:

| Value | Claude Code | Other tools |
|-------|-------------|-------------|
| `ask` (default) | The hook answers `ask`: Claude Code shows the reason in its approval prompt, in every permission mode. Under `claude -p` or `dontAsk`, where nobody can answer, the call is denied. | Denied, with a reason that asks the agent to tell the user what it wants to change. Codex and Cursor's `preToolUse` would run the call unconfirmed on an `ask`, so shk does not send one. |
| `deny` | Denied. | Denied. |
| `allow` | Allowed, as before this check existed. | Allowed. |

Any other value counts as `ask`, and `shk doctor` warns about it; it does not fail the policy. The check runs before the content scan and after the rest of the action guard: a policy error or another guard match still denies, and a content finding that blocks still blocks rather than asks. It runs whether or not the action guard is `enabled`, under every `profile`, and `allow` entries do not exempt from it, because the file that holds them is the one being protected. Only the policy of the project the hook runs for (and the process's working directory) can loosen it; a `shk.toml` that only the payload's `cwd` leads to can make it `deny` but not `allow`.

Use `allow` only where agents are meant to maintain shk's configuration on their own, such as a sandbox you rebuild. With `ask`, an approved change goes through; review it as you would review a change to CI configuration. `--audit` hooks do not run the action guard, so this check does not run in audit mode either. `shk hooks install-ai --apply-deny` also adds Claude Code `permissions.ask` entries for `shk.toml`, `.shk/` and Claude Code's settings, which ask for approval of file-tool edits even where the hook does not run.

The check reads the command line, like the rest of the guard. A path put together at run time (`python3 -c "open('shk'+'.toml','w')"`, `xargs`), a script file that writes a protected file (`bash setup.sh`), a patch applied by `git apply` or `patch`, an archive extracted into the working directory without `-C` or `-d` (`tar xzf a.tgz`), a git command that does not name the file (`git checkout other-branch`, `git stash pop`), a link to a protected file made under another name before this check existed, a directory that holds `shk.toml` deeper than one level, a replaced `shk` binary, and the Git pre-commit hook are not covered. Protect these files in review as well, for example with a `CODEOWNERS` entry for `shk.toml` and the hook configuration.

## Pseudonymize Settings

`[pseudonymize]` configures [`shk mask --pseudonymize`](commands.md#shk-mask). Unknown keys are rejected, and invalid settings exit `2` before any file is written.

| Key | Default | Behavior |
|-----|---------|----------|
| `norm` | `"v1"` | Normalization version applied before hashing. Only `v1` is accepted. |
| `token_bits` | `64` | Token width in bits. Must be a multiple of 8 between `64` and `128`. |
| `email_strip_subaddress` | `false` | Drop `+tag` sub-addresses before tokenizing email addresses, so `user+news` and `user` at the same domain share a token. |
| `columns` | `{}` | Table-mode defaults mapping a header name to a kind (`email`, `phone`, `name`, or `custom:<label>`). Entries that match no header are ignored, and `--columns` overrides them. |
| `rules` | `{}` | Text-mode overrides mapping a rule id to a kind, for detections that should become tokens instead of `[REDACTED]`. |

```toml
[pseudonymize]
token_bits = 64
email_strip_subaddress = false

[pseudonymize.columns]
Email = "email"
Phone = "phone"
Name = "name"
```

The project key lives in the same backend as env keys (`[env].secret_store`); see [`shk pseudonymize`](commands.md#shk-pseudonymize).

## Env Secret Store

`shk env` stores dotenv private keys outside the repository. By default it uses the **OS keyring** (macOS Keychain, Windows Credential Manager, or Linux Secret Service / keyutils). Teams can opt in to **1Password** for shared vault distribution, centralized revocation, and Business audit logs.

The 1Password backend requires the [1Password CLI (`op`)](https://www.1password.dev/cli/get-started), version `2.24.0` or later. Install and sign in to `op` before enabling the backend. Confirm the setup with:

```bash
op --version
op whoami
shk doctor env
```

The default keyring backend does not require the 1Password CLI.

```toml
# Default: local OS keyring (no extra dependencies).
[env]
secret_store = "keyring"
```

```toml
# Opt in to 1Password for team vault sharing.
# Keep secret_store = "keyring" until `shk env key migrate --to 1password` succeeds.
[env]
secret_store = "1password"
project_id = "acme/backend-api"   # required; machine-independent identifier

[env.onepassword]
vault = "shk-project-keys"        # required before using or migrating to 1Password
```

| Key | Default | Behavior |
|-----|---------|----------|
| `env.secret_store` | `"keyring"` | Backend for native env keys, imported dotenvx keys, and pseudonymize keys. Supported values: `keyring`, `1password`. |
| `env.project_id` | unset | Required when `secret_store = "1password"`. Stable, machine-independent project label used in 1Password item titles. Must not contain `:` or leading/trailing whitespace. `shk doctor env` can suggest a value from `git remote get-url origin` or the repository directory name. |
| `env.onepassword.vault` | unset | Required when `secret_store = "1password"`. Vault name passed to the 1Password CLI (`op`). |
| `env.redact_output` | `"auto"` | When `shk env run` replaces encrypted values in the command's stdout / stderr with `[REDACTED:<KEY>]`. `auto`: a stream that is not a terminal, and every stream when an AI coding agent runs the command. `always`: every stream. `never`: no stream. `--redact` / `--no-redact` override it. `shk` versions without output redaction reject a `shk.toml` that sets this key, for every command; add it once everyone who uses the file (teammates, CI, pinned agent images) has upgraded. See [Output redaction](commands.md#output-redaction). |

1Password item titles follow `shk:{project_id}:{segment}:{key}` where `{segment}` is `env` for native keys (`shk env encrypt`, `shk env key import`), `dotenvx` for imported dotenvx keys, or `pseudonymize` for `shk mask --pseudonymize` keys. Items are tagged `shk`. Raw key values never appear in `shk.toml`, JSON reports, or `.shk/audit.log`.

Set `SHK_OP_PATH` to an absolute path when the `op` binary is not on `PATH`. Resolution order is `SHK_OP_PATH`, known install paths, then `PATH` (the last option is flagged in `shk doctor env` because it is susceptible to hijacking). The 1Password CLI must be signed in (`op whoami`) and at least version `2.24.0`.

Keyring storage uses three service names in the OS credential store:

| Service | Used by |
|---------|---------|
| `security-harness-kit/env` | Native keys from `shk env encrypt`, `shk env key import`, and adopted dotenvx keys |
| `security-harness-kit/dotenvx` | Keys imported with `shk env dotenvx import-keys` |
| `security-harness-kit/pseudonymize` | Project keys for `shk mask --pseudonymize` and `shk pseudonymize` |

Run `shk doctor env` to check plaintext env files and, when 1Password is configured, `op` resolution, version, and sign-in state.

## Secret Manager Profiles

`[secrets.profiles.<name>]` stores reusable defaults for `shk secrets push`. CLI flags override profile values.

Blob mode stores the whole dotenv file as one provider secret:

```toml
[secrets.profiles.prod]
provider = "aws"
mode = "blob"
target = "app/prod/dotenv"
source = ".env.production"
region = "ap-northeast-1"
audit = true
confirm = true
create_if_missing = false
expected_env = "production"
```

Per-key mode stores each dotenv key under a target prefix:

```toml
[secrets.profiles.prod-keys]
provider = "gcp"
mode = "per-key"
target_prefix = "app/prod/"
source = ".env.keys"
project = "my-gcp-project"
location = "global"
audit = true
```

Supported profile keys:

| Key | Behavior |
|-----|----------|
| `provider` | `aws` or `gcp`. |
| `mode` | `blob` or `per-key` (`per_key` is accepted as an alias). Defaults to `blob` when omitted. |
| `target` | Blob mode target secret name. |
| `target_prefix` | Per-key mode target prefix. |
| `source` | Source dotenv file, resolved relative to the Git repository root (or the current directory outside a repository) when relative. |
| `region` | AWS region. Otherwise AWS CLI environment/config is used. |
| `project` | GCP project. Otherwise gcloud environment/config is used. |
| `location` | GCP location. Defaults to `global`. |
| `audit` | Append metadata-only `.shk/audit.log` entries when `true`. |
| `confirm` | Prompt before writing when `true`. The prompt needs a terminal; non-interactive runs exit `2` unless `--yes` or `--dry-run` is passed. |
| `create_if_missing` | Create provider secrets when missing. |
| `expected_env` | Lint hint used for environment-like values such as `NODE_ENV`. |

Unknown profile fields are rejected. Raw secret values must not be placed in `shk.toml`; keep values in the source dotenv file or provider secret manager.

## Custom Rules

Add `[[custom_rules]]` entries for project-specific confidential words, codenames, or regex patterns:

```toml
[[custom_rules]]
id = "internal.codename"
pattern = "ProjectNebula|CONFIDENTIAL_CLIENT_X"
severity = "high"
kind = "internal"
message = "Internal confidential term detected"
case_insensitive = false
enabled = true
```

Fields:

| Field | Default | Behavior |
|-------|---------|----------|
| `id` | Required | Stable rule identifier. |
| `pattern` | Required | Rust regex pattern. |
| `severity` | `medium` | Finding severity. |
| `kind` | `internal` | Finding kind. |
| `message` | `Custom sensitive term detected` | Finding message. |
| `confidence` | `1.0` | Finding confidence. |
| `case_insensitive` | `false` | Wraps the pattern in case-insensitive matching. |
| `enabled` | `true` | Enables or disables the rule. |

Custom rules participate in scan, mask, hook mode, inline suppression, and `[[allowlist]]`.

## Dependency Audit Settings

> **Experimental.** These keys belong to [`shk deps`](commands.md#shk-deps) and may still change. `shk init` does not write them.

```toml
[thresholds]            # add the key to your existing [thresholds] table
deps_fail_on = "high"

[deps]
stale_after_hours = 24

[[deps.ignore]]
id = "RUSTSEC-2026-0543"
reason = "unmaintained notice only; used for UTC timestamps and date parsing"
package = "chrono"
expires = "2027-05-31"
```

| Key | Default | Behavior |
|-----|---------|----------|
| `[thresholds].deps_fail_on` | none | Threshold for `shk deps audit`. The order is `--fail-on`, `deps_fail_on`, `default_fail_on`. |
| `[deps].stale_after_hours` | `24` | Integer of 1 or more. Advisory data fetched longer ago than this is reported as `deps.data_stale`. |
| `[[deps.ignore]].id` | required | An advisory id or one of its aliases (`RUSTSEC-…`, `GHSA-…`, `CVE-…`). Letter case is ignored. |
| `[[deps.ignore]].reason` | required | Why the exception exists. Must not be empty. |
| `[[deps.ignore]].package` | none | Limit the entry to this package name (exact match). |
| `[[deps.ignore]].expires` | none | `YYYY-MM-DD`. The entry still applies on that day (UTC) and stops suppressing the day after. Required to suppress `deps.malicious`. |

An entry suppresses findings tied to an advisory (`deps.malicious`, `deps.vulnerable`, `deps.unsound`, `deps.unmaintained`, `deps.notice`). It matches when its `id` is the id the finding shows or one of the aliases listed in the finding's `dependency.aliases`. Suppressed findings are counted in `summary.suppressed` and in the last line of human output.

False malicious-package reports are withdrawn upstream, so an exception to one must not be permanent: an entry without `expires` does not suppress a `deps.malicious` finding and is reported as `policy.deps_ignore_invalid`.

`[[allowlist]]` does not apply to `deps.*` findings.

How mistakes are handled:

| Mistake | Result |
|---------|--------|
| `[deps]` is not a table, or `[[deps.ignore]]` is not an array of tables | `shk deps audit` exits `2` |
| An entry without a non-empty string `id` or `reason`; `package` or `expires` that is not a string | exits `2` |
| `stale_after_hours` that is not an integer of 1 or more | exits `2` |
| `deps_fail_on` that is not a severity | exits `2` |
| An unknown key in `[deps]` or `[[deps.ignore]]` | Ignored, reported as `policy.deps_unknown_key` (the key name only) |
| `expires` in the past or not a date | The entry does not suppress; reported as `policy.deps_ignore_expired` |

None of these affect other commands. `shk scan`, the Git hook and the AI hooks do not interpret `[deps]` or `deps_fail_on`, so a mistake there cannot stop a scan or make a hook deny, and `shk` 0.7.x ignores both.

## Table Settings

Used by [`shk scan --table`](commands.md#finding-sensitive-columns) only.

```toml
[table]
max_file_size_bytes = 16777216

[table.columns]
"得意先" = "confidential.customer_name"
"管理メモ" = "free_text"
"商品コード" = "not_sensitive"
"ログインPW" = "secret.credential_column"
```

| Key | Default | Behavior |
|-----|---------|----------|
| `[table].max_file_size_bytes` | `16777216` | Size limit of `.csv`, `.tsv`, and `.xlsx` files with `--table`, from 1 to 134217728 (128 MiB). The larger of this and `[scan].max_file_size_bytes` applies. |
| `[table.columns]` | none | Category of a column by its name. The categories are listed under [Finding sensitive columns](commands.md#finding-sensitive-columns), plus `not_sensitive` for a column that needs no attention. |

Names are compared without regard to letter case, full or half width, spaces, `_`, and `-`.

`shk.toml` is part of the scanned project, so it cannot hide what `shk` recognizes by itself: when a setting disagrees with the built-in dictionary about a sensitive column, both are reported, along with `table.classification_conflict` (low). Values that the detection rules find are reported in any case. Use `[[allowlist]]` to silence a column finding.

An unknown key in `[table]` is reported as `policy.table_unknown_key` (low). Any other mistake makes `shk scan --table` exit `2`. Other scans and the AI hooks do not interpret `[table]`, so a mistake there cannot stop them.

## Suppression

Inline suppression is available in files that support comments:

```text
API_KEY=synthetic-example-value  # shk-ignore secret.generic_api_key
# shk-ignore-next-line secret.generic_api_key
SECRET=synthetic-example-value
<!-- shk-ignore-next-line secret.generic_api_key -->
SECRET=synthetic-example-value
```

Inline markers are honored in file content only. In AI hook mode, text that comes from the tool call itself (a shell command, tool arguments, fetched content) or from a user prompt cannot suppress its own findings with a marker. When a tool call edits or overwrites a file, a marker counts only for text the file on disk (for a patch, the file it updates) already holds under it. A marker on the line it suppresses counts when that whole line is, text for text, already in the file. A `shk-ignore-next-line` marker counts when the file already holds the marker line directly above the line it suppresses. A marker on a line the call adds or rewrites is not honored, a line the call changes under an existing `shk-ignore-next-line` marker is scanned like any new text, and repeating an existing marker line above new text does not suppress it. An agent can therefore not write a new marked fixture or change a marked one: do it yourself, or use an `[[allowlist]]` entry.

A marker without a rule id (`# shk-ignore`, `# shk-ignore-next-line`) suppresses every rule on that line, and `//` comments work the same way as `#`. A `shk-ignore-next-line` marker always targets the following line, also when it trails code.

Policy allowlists can suppress by path and rule:

```toml
[[allowlist]]
rule_id = "secret.generic_api_key"
path = "fixtures/**"
reason = "Intentional test fixture"
expires = "2026-12-31"
```

`path` is optional and defaults to `**/*`. `expires` must be `YYYY-MM-DD`; an entry whose date cannot be parsed is treated as expired (fail-safe), stops suppressing, and emits a `policy.allowlist_expired` warning.

For Office document findings, match the internal entry label shown in reports:

```toml
[[allowlist]]
rule_id = "secret.openai_api_key"
path = "report.docx:word/document.xml"
reason = "Intentional document fixture"
```

Policy allowlists can also suppress by value hash:

```toml
[[allowlist]]
rule_id = "pii.email"
value_hash = "sha256-hmac:a3f1..."
reason = "Public support address"
```

Do not place raw secret values in `shk.toml`. Use `value_hash` for value-specific suppression. A `value_hash` is a deterministic fingerprint for equality checks, not cryptographic secret storage; anyone who knows the candidate value and rule id can compute the same hash.

Expired allowlist entries produce low-severity warning findings.

`shk.toml` is rejected when an `[[allowlist]]` entry has none of `rule_id`, `value_hash`, `path`: it would suppress every finding in every file. Unknown keys are not selectors, so an entry whose only selectors are misspelled (`rule` for `rule_id`) is rejected too. Other unknown keys, such as an `owner` or `ticket` annotation, are ignored and do not fail the load; each one produces a low-severity `policy.allowlist_unknown_key` warning finding that names the key and the entry's position. An entry whose `path` is `**`, `**/*`, `*`, or `**/**` and that has neither `rule_id` nor `value_hash` loads too, but suppresses every finding in every file: while it is in force it produces a low-severity `policy.allowlist_matches_everything` warning finding, and `shk scan` prints how many findings were suppressed. An `expires` value that is not a `YYYY-MM-DD` date does not fail the load either: the entry is treated as expired, so it stops suppressing, and the `policy.allowlist_expired` warning says the date could not be parsed. `path` is a glob, so escape literal metacharacters in file names with a character class, for example `app/[[]id]/page.tsx`; `shk allowlist suggest` does this for you.

## Doctor Ignore Settings

`doctor.ignore.required_patterns` controls the patterns checked by `shk doctor ignore`.

The default required patterns are:

```toml
[
  ".env",
  ".env.*",
  "!.env.example",
  "secrets/**",
  "credentials/**",
  "*.pem",
  "*.key",
  "*.p12",
  "*.mobileprovision",
  "*.log",
  "*.shk-map"
]
```

When `shk doctor ignore --fix` is used, missing required patterns are appended to `.gitignore`.
