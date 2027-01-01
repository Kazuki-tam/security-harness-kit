# Detection Model

`shk` scans text with built-in regex-based rules and optional project custom rules. Findings include a rule id, severity, kind, file label, line, column, message, redacted value, and confidence score.

Raw matched values are not emitted in JSON reports. `redacted_value` is `[REDACTED]`.

## Severity Levels

| Level | Examples |
|-------|----------|
| `critical` | Private key PEM blocks. |
| `high` | OpenAI-style keys, AWS access key IDs, Anthropic keys, Google API keys, GitHub tokens, Slack tokens, Stripe keys, database URLs, dotenvx private keys, every `secret.gitleaks.*` rule, and pseudonymize tokens found next to plaintext PII. |
| `medium` | JWTs, bearer tokens, generic API key assignments, email, credit card numbers, phone numbers, US SSNs, and most Japanese PII rules. |
| `low` | IP addresses, lower-confidence PII patterns (English EINs, postal codes, and passport numbers; Japanese bank account, health insurance, and street address patterns), and policy warnings such as expired allowlist entries. |
| `info` | Skip notices, label-anchored personal names and English street addresses, and other informational findings. |

## AI Context Safety Coverage

AI-context rules run when `ai_context = true` in `[rules]` and report findings with kind `ai-context`.

The default rule set focuses on high-signal syntax that can alter or obscure AI-visible context:

- `ai_context.unicode_tag_chars` (`high`): Unicode tag characters (`U+E0000..U+E007F`).
- `ai_context.bidi_control` (`high` in source-code files, `low` in other text): bidirectional control characters associated with Trojan Source-style visual reordering.
- `ai_context.embedded_bom` (`medium`): byte order marks after the start of a file.
- `ai_context.invisible_format_chars` (`high`): invisible Unicode format characters such as soft hyphen, combining grapheme joiner, Arabic letter mark, Mongolian vowel separator, zero-width space, and word joiner. Zero-width joiner/non-joiner are excluded by default to avoid common emoji and script-shaping false positives.
- `ai_context.variation_selector` (`medium`): Supplemental Unicode variation selectors (`U+E0100..U+E01EF`) that can alter visual presentation. Common emoji presentation selectors (`U+FE00..U+FE0F`) are excluded by default.
- `ai_context.unsafe_uri` (`high`, or `medium` for SVG data URIs): JavaScript-scheme links and executable `data` URI media types such as `text/html`, `text/javascript`, `image/svg+xml`, and JavaScript application types.

Lower-confidence detectors such as Markdown image exfiltration and natural-language prompt-injection phrases are not part of the default rule set.

## Finding Kinds

The rule engine supports these kinds:

| Kind | Usage |
|------|-------|
| `secret` | API keys, tokens, database URLs, private keys, and similar sensitive credentials. |
| `pii` | Personal information patterns. |
| `env` | Env-related rules and hints. The built-in `env.sensitive_assignment` rule flags dotenv-style assignments of sensitive variable names (`*PASSWORD*`, `*PASSWD*`, `*SECRET*`, `*TOKEN*`, `*API_KEY*`, `*APIKEY*`, `*PRIVATE_KEY*`, `*ACCESS_KEY*`, `*CREDENTIAL*`) with non-placeholder values. Env rules only apply to dotenv-style files (file name starting with `.env` or ending in `.env`), so source code reading the environment (e.g. `DB_PASSWORD = os.environ[...]`) is not flagged. `.env.example` and `.env.sample` files are skipped, a resolver call in `.env.schema` is not a value (see [Dotenv schemas](#dotenv-schemas)), and `[rules] env = false` disables the kind. Names that are public or non-secret by construction are excluded: browser build prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `GATSBY_`, `NUXT_PUBLIC_`, `VUE_APP_`, `PUBLIC_`) are inlined into client bundles — unless the name also contains `SECRET`/`PASSWORD`/`PASSWD`/`PRIVATE`, which is reported as a misconfiguration — and `*_PATH`/`*_FILE`/`*_DIR` names hold a location, not the secret itself. Vendor-format `secret.*` rules keep matching values independently of the name; the same public-name exclusions also apply to `secret.generic_api_key`, in any file type. |
| `ai-context` | AI-context-oriented rules. |
| `ignore` | Scanner skip notices and policy warnings. |
| `internal` | Default kind for `[[custom_rules]]` entries, gated by `[rules] internal_terms`. Custom rules may declare any other kind string. |
| `git` | Reserved for Git-related findings. No built-in rule currently emits it. |
| `mcp` | MCP server configuration findings produced by `shk mcp audit`. |
| `dependency` | Findings of the experimental `shk deps audit` about a locked dependency, its lockfile or the advisory data. |
| `supply_chain` | A dependency reported as malicious (`deps.malicious`), from `shk deps audit`. |

Pure-digit values are ignored only for metadata names such as expiry, TTL, port, timeout,
timestamp, or version. All-digit credentials remain reportable.

Not every kind is used by every command or built-in rule set.

### Dotenv schemas

A dotenv schema is a committed file that declares a project's variables and where each value comes from, such as Varlock's `.env.schema`. In a file with exactly that name, two things that its syntax requires are not reported:

- **Filler placeholders.** The value of a `@placeholder=` decorator in a comment, on a line of its own or behind an item, is not a secret finding when it is a key prefix of at most 16 characters followed by 16 or more of one repeated letter or digit (`@placeholder=sk_test_0000…`). A placeholder is what an agent is given in place of the secret, and it is shaped like a key so that an SDK's format check accepts it. Any other placeholder value is still reported, because a real key may have been pasted there; mark a harmless one with `# shk-ignore-next-line <rule id>`.
- **Resolver calls.** The value of an item is read as the whole call, over as many lines as the call runs and without the comments among them, not as one word. An item ends with its line: an item under an empty one (`API_KEY=`) is judged on its own. `env.sensitive_assignment` does not fire when the assigned value is one call whose arguments are references, with nothing behind it but a comment; the rules that take what follows a name for the key (`secret.generic_api_key`, `secret.dotenvx_private_key`) follow the same test. An item without a value (`API_KEY=`) is not a finding. A reference is an `op://` item path (`op("op://dev/stripe/key")`, also with spaces in a quoted vault or item name), an encoded `local:` handle (`varlock("local:…")`, mixed case and a digit or base64 symbol), a variable name passed to `env` or `ref` (`env("VAR_NAME")`), another variable (`$VAR_NAME`), a setting whose value is one of these, a switch or a small number (`allowMissing=true`, `ttl="1h"`, `production=op("op://…")`), the `ttl` and `key` settings of `cache` and the `digits`, `period` and `algorithm` settings of `generateOtp` whatever their value, a 1Password instance id in front of an item path (`op(dev, op://vault/item/field)`), no value (`undefined`, `""`), a nested call of the same kind (`fallback(op("op://…"), env("VAR_NAME"))`), or no argument at all (`plugin()`, `pass()`). A plugin resolver or a built-in function whose arguments name what to look up, rather than being the value, is treated the same way only when its exact name is in `[rules] trusted_resolvers` (`awsSecret("prod/db-password")`, `pass("work/smtp")`, `exec(…)`, `jsonKey($CREDENTIALS, "SessionToken")`, `randomHex(32)`, `eq($APP_ENV, "production")`, `forEnv(production)`). The list is empty by default, so those calls are `env.sensitive_assignment` until a project names the resolvers it uses. Matching is case-sensitive after surrounding whitespace is removed. An empty entry, a duplicate, a name that is not an identifier (an ASCII letter or `_`, then letters, digits or `_`, at most 64 characters), and the names that already follow reference rules (`op`, `env`, `ref`, `varlock`, `fallback`, `concat`, `if`, `remap`, `cache`, `generateOtp`) are ignored; each one is a low `policy.trusted_resolver` finding on `shk.toml` and does not fail policy load. Listing one of those built-in names does not hide a literal. A literal is still reported when it is wrapped in a call that is not named (`DB_PASSWORD=x("correct-horse-battery-staple")`, `DB_PASSWORD=gsm("…")` when `gsm` is not listed), passed to `op` (`op("correct-horse-battery-staple")`), or handed on as the value by `fallback`, `concat`, `if` or `remap`, also when the call runs over several lines; the finding is on the line the item starts at. A literal that `fallback`, `if`, `remap` or `cache` hands on is judged as the item's own value would be, by every rule that goes by the item's name (`env.sensitive_assignment`, `secret.generic_api_key`, `secret.dotenvx_private_key`), so a number, a switch or a short word is no finding there (`TOKEN_EXPIRY_SECONDS=fallback($TTL, 3600)`), as `TOKEN_EXPIRY_SECONDS=3600` is none. An argument that is more than one word or one quoted string (a comma left out) counts as a literal. In a call that is not named in `trusted_resolvers`, a bare number or switch that is not a setting's value counts as a literal (`x(2024)`), and so does a call that is never closed or runs over more than 40 lines. A key in a comment, behind a reference or among the lines of a call, is reported like any other text, and so is an item that starts on a later line of a call (a name in upper case and `=` at the start of the line). What a resolver named in `trusted_resolvers` is given is not judged as the item's value: `env.sensitive_assignment` stays quiet, including `exec("echo a passphrase with no format")`. Format rules still match inside the argument (`Authorization: Bearer …`, `ghp_…`, `sk_live_…`), and those `secret` findings still block a pre-hook read. `exec` is broader than a store resolver such as `awsSecret` or `pass`, because its argument is a command rather than an entry name; list it only when that command cannot carry a secret that has no format rule. `exec("PGPASSWORD=… psql")` is reported only when a format rule matches the text, and only after `exec` is listed. For a resolver that is not listed, or a setting that is reported (`account=acme`), mark the line with `# shk-ignore-next-line env.sensitive_assignment`. `shk scan` still exits by the threshold, so a medium finding does not fail the default `high` threshold. A pre-hook read of the schema blocks on that finding at every `--fail-on`, and `shk doctor` counts it. A secret-shaped value inside a call is still a secret finding.

Everything else in a schema is scanned as in any dotenv file: a plaintext value under a sensitive name, a key outside a `@placeholder=` decorator, and a key-shaped value on an assignment line are reported. `.env.schema.local` and other derived names are ordinary dotenv files. The file name match is case-insensitive and exact, so `.ENV.SCHEMA` is a schema and `.env.schema.` is not.

## Built-In Secret Coverage

The built-in secret rules combine two sources:

- Hand-tuned `shk` rules in `crates/shk-rules/src/lib.rs`.
- Generated `secret.gitleaks.*` rules adapted from the gitleaks default configuration in `crates/shk-rules/src/gitleaks_rules.rs`.

The hand-tuned `shk` rules include patterns for:

- OpenAI-style API keys.
- AWS access key IDs.
- Anthropic API keys.
- Google API keys.
- GitHub tokens.
- Slack tokens.
- Stripe API keys.
- Hugging Face tokens.
- Label-anchored Twilio auth tokens.
- SendGrid API keys.
- Shopify tokens.
- Label-anchored Supabase service role keys.
- Label-anchored Vercel tokens.
- npm tokens.
- GitLab personal access tokens.
- Discord webhook URLs.
- Label-anchored Cloudflare API tokens.
- Label-anchored Notion integration tokens.
- Linear API keys.
- Database URLs with credentials.
- JWTs.
- Bearer tokens.
- Generic API key or secret key assignments.
- Private key PEM block headers.
- dotenvx private keys (`DOTENV_PRIVATE_KEY*` assignments).

The generated gitleaks-derived rules add broader service coverage for provider-specific API keys, access tokens, client secrets, webhook URLs, cloud credentials, package registry tokens, and related secret formats. They preserve key gitleaks rule semantics where practical, including keyword prefilters, path-limited rules, `secretGroup` extraction for the reported secret value, entropy thresholds, and rule-level allowlists. As in upstream gitleaks (Go RE2), `\b` in these patterns is the ASCII word boundary, so a token directly next to non-ASCII text (for example Japanese prose with no spaces) still starts and ends at a boundary. `\w` matches ASCII word characters and any non-ASCII character, which keeps the patterns fast while still accepting non-ASCII text between a service name and its value.

Generated gitleaks rule ids use the `secret.gitleaks.<upstream-id>` namespace so they do not collide with existing `shk` rule ids. A small number of upstream rules are intentionally skipped: `generic-api-key` and `openai-api-key` overlap with tuned `shk` rules, and two others exceed Rust `regex` compiled-size limits. Other overlapping rules are kept, so one value can be reported by both a tuned rule and a `secret.gitleaks.*` rule (for example `secret.jwt` at `medium` and `secret.gitleaks.jwt` at `high`). See `THIRD_PARTY_LICENSES.md` for the gitleaks license and source commit.

These are pattern-based detections. Review findings before treating them as confirmed credentials.

## Hook Action Guard

In pre-hook mode, `shk scan --hook-mode <tool>` checks the AI tool payload for dangerous actions before scanning text content. This guard is separate from secret and PII detection: it looks at operation intent such as file paths and shell commands.

The initial guard blocks sensitive file reads/writes, `.env` dump commands, environment dump commands such as `printenv`, `env`, `export -p`, `set | ...`, shell `-c` environment dumps, and common interpreter environment reads such as Python `os.environ`, Node `process.env`, Ruby `ENV`, and Perl `%ENV`, destructive recursive removal, direct database mutation commands, privilege or system changes, external transfer commands (including `fetch` in OpenCode 2.x Code Mode code), and package manager operations. It also blocks commands that print a secret from a credential store or a secret manager (`op read`, `security find-generic-password -w`, `aws secretsmanager get-secret-value`, `gh auth token`, …), and, in the `recommended` and `strict` profiles, commands that take a program off the proxy or turn off TLS verification (`unset HTTPS_PROXY`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, …); both lists are under [`shk hooks install-ai`](commands.md#shk-hooks-install-ai). Dotenv templates named exactly `.env.example`, `.env.sample`, `.env.template`, or `.env.dist` are not treated as sensitive files, so reading them is allowed; any other `.env.*` name, a glob, or a real dotenv file in the same command is still blocked. A dotenv schema named exactly `.env.schema` (Varlock; case-insensitive) can be read the same way, since it declares variables and where their values come from. The exemption is the file name only: a directory of that name, a trailing dot or space (`.env.schema.`, `.env.schema `), a path under it, and a symlink whose target is not itself a file named `.env.schema` stay sensitive. Writing the schema through a file tool is still denied as `secret_file_access`, because a schema also says which values a credential broker keeps from the agent. A value in the schema that the scan still reports as a `secret` or `env` finding blocks a pre-hook read at every `--fail-on` level, including `critical`: the path exemption would otherwise let a medium passphrase through at the default `high` threshold. `shk scan .env.schema` itself still exits by the normal threshold. That split, and the `shk doctor --json` move from `envFiles` to `envSchema`, is explained in [Migrating to deny-by-default credential guards](migration/deny-by-default.md). Projects can tune it with `[action_guard]` in `shk.toml`, including `profile`, `allow`, and `deny` patterns. In `strict` profile, opaque execution forms such as `bash -c`, `python -c`, and `node -e` are blocked rather than deeply interpreted; see [Action Guard Settings](configuration.md#action-guard-settings) for the full list. Audit mode still records findings without blocking.

Common zsh, bash, sh, fish, and PowerShell PSReadLine history files are treated as sensitive
paths. Supported nested shell payloads are inspected recursively; the strict profile additionally
rejects opaque execution whose contents are otherwise safe.

Dotenv files are protected by argument: in a shell command only a short list of commands that do
not print the file may be handed one, input redirections from a sensitive path are denied, and
scripts passed to a shell or interpreter through a heredoc or here-string are scanned. A shell fed
from a pipe or a redirected file is denied because its script is not visible.

The guard reads the command line, not what the command does. A sensitive path that never appears
on the command line is not seen (`echo NAME | xargs cat`, `find . -exec cat {} +`, a script file
that opens the path itself), nor is one reached through `$_`, or read by a function or alias that
redefines a command on the safe list. An expansion is read as far as its text shows what it turns
into: a dotenv name written as the default of `${x:-…}` or with an expansion glued to it
(`cat ${x:-.env}`, `cat .env$c`), one that a command substitution prints (`cat $(echo .env)`), and a
command that `echo`, `printf` or a heredoc prints where a command stands (`$(echo cat .env)`,
`${x:-cat .env}`) are denied, and so is a command name an empty expansion is glued into or stands unquoted in front of
(`c${x}url`, `curl${x}`, `c$(echo -n)url`, `${x} curl …`). What the text does not show is not seen: a value assigned earlier
and expanded later (`x='cat .env'; $x`), a name put together from pieces (`cat $(echo .e)nv`), text
made by another program (`$(echo tac .vne | rev)`), and a value in front of the name's dot
(`cat $STAGE.env`, which reads `.env` when `STAGE` is empty). The forms and what they cost are
listed under [`shk hooks install-ai`](commands.md#shk-hooks-install-ai). A shell deeper inside a compound command that a pipe feeds (`… | if x; then bash; fi`) or
behind a wrapper there (`… | timeout 5 bash`) is not recognised as reading the pipe, and a script
for an interpreter is only checked for the plain forms of printing the environment. The other sensitive name patterns (`*key*`, `*token*`, …) are only applied to listed reader
commands. For those, a bare data file name counts like a path (`cat credentials.json`,
`cat tokenizer.json`), so an allow entry is needed where such a name is harmless.

Shell-history protection is path- and command-based rather than a complete shell interpreter.
Custom history locations and indirect loading through an unrecognized command remain intentional
limitations. Add project-specific `[action_guard].deny` patterns when those paths or workflows
need to be covered.

Credential store reads and proxy or TLS changes are matched by command and argument, like the rest
of the guard. A read through a tool that is not listed, through a store's SDK or API from a script,
or with a subcommand assembled at run time is not seen. For proxy and TLS settings the guard reads
assignments with a literal value in POSIX shell syntax: a value taken from a variable
(`HTTPS_PROXY=$EMPTY`), `env -i`, a proxy variable pointed at another address, fish and PowerShell
syntax (`set -e HTTPS_PROXY`, `$env:HTTPS_PROXY = ''`), a program's own option (`--insecure` on a
tool other than `curl` and `wget`), and a setting written to a file (`.npmrc`, `.gitconfig`,
`.curlrc`) are not matched.

Writes to shk's own configuration (`shk.toml`, `.shk/`, the AI hook settings `shk hooks install-ai`
manages, and the bundled `shk` skill) are a check of their own, `protected_config_write`. It runs
whatever `[action_guard]` `enabled`, `profile` and `allow` say, and its match asks the user (Claude
Code) or denies (other tools) instead of always denying, as `[action_guard] protected_config` sets.
See [Protected configuration](configuration.md#protected-configuration).

These checks close the routes an agent takes by habit or under prompt injection. They do not make a
secret unreachable for an agent that runs as the same user as the credential broker or the
credential store: a debugger attached to the broker's process still reads it. Run the agent in a
sandbox whose only way out is the broker when that boundary is needed.

## MCP Configuration Audit

`shk mcp audit` uses a separate detection model from content scanning. Instead of matching text in
project files, it parses MCP client configuration files and evaluates how each server entry is
declared. The audit is static: it never starts a server, resolves a command, expands a variable,
or makes a network request.

Findings use kind `mcp` and are reported at line 1, column 1 of the configuration file, because the
subject of the finding is the server entry rather than a text position.

| Rule | Severity | Detects |
|------|----------|---------|
| `mcp.npx_auto_install` | `medium` | Automatic package installation through `npx -y` or `npx --yes` (also `npm exec -y`). |
| `mcp.unpinned_package` | `medium` | `npx`, `npm exec`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, or `pipx run` packages without an exact version. Launcher suffixes (`.cmd`, `.exe`, `.bat`) and `cmd /c`, `sh -c`, `env` wrappers are looked through. |
| `mcp.shell_wrapper` | `medium` | Shell wrappers using `-c` or `/c`, which hide the effective command. |
| `mcp.local_unpinned_executable` | `low` | Relative or non-system executable paths with no integrity verification. |
| `mcp.broad_filesystem_scope` | `high` / `medium` | Filesystem servers exposing `/` or the user's home directory. |
| `mcp.http_no_tls` | `high` | Non-loopback remote endpoints using `http://`. |
| `mcp.secret_in_url` | `high` | Sensitive query parameter names in a server URL. |
| `mcp.unknown_transport` | `info` | Entries declaring neither a command nor a URL. |
| `mcp.config_unreadable` | `high` / `low` | `high` for an existing project-scope file that was skipped by the read limits below or could not be safely read (it was not audited, yet a client may still load it); `low` for a skipped user-scope (`--global`) file and for a file that cannot be parsed. The message names the cause. |
| `mcp.env_file_unreadable` | `low` | An existing `--env-file` target that escapes the selected scope or cannot be safely read (a symlink, oversized, or not a regular file). |

Configured argument, process-variable, header, and URL values additionally pass through the
built-in secret rules, so a plaintext credential in a server definition is reported with its normal
`secret.*` rule id and kind `secret`, with the message rewritten to name the server, client, and
field. References such as `${VAR}`, `$VAR`, and `${input:token}` are recognised as indirection and
are not treated as plaintext values. Existing `[[allowlist]]` entries apply.

A plaintext file named by a server's `--env-file` argument is a credential carrier the config
itself never shows, so the audit follows the reference and scans the file's content with the same
secret and dotenv rules (subject to the same 1 MiB read limit). This local file read is the one
exception to "the audit only reads the configuration files"; the audit still never starts a
server, expands a variable, or touches the network. Relative paths resolve against the config
file's directory, `${VAR}`-style references are not followed, and resolved targets must remain
inside the selected project or home scope. A missing target is skipped — only an existing file
that escapes the scope or cannot be safely read becomes `mcp.env_file_unreadable`.

Reads are bounded before parsing: 1 MiB per file, 1,000 server entries per file, and resolved paths
must stay inside the selected project or home scope. Escaping symbolic links, oversized files,
excessive server maps, non-regular files, and (on Unix) hard-linked configuration files are reported
as `mcp.config_unreadable` instead of being read, with the cause named in the message. For
project-scope files the severity is `high`, so padding a repository's configuration past the limits
fails the default threshold rather than hiding it. For user-scope files read with `--global` the
severity is `low`: a home-directory client file such as `~/.claude.json` is not repository content
and can legitimately exceed the limits. A single unreadable file does not abort the audit.

Reports contain no process-variable values, header values, or raw matches. See
[`shk mcp audit`](commands.md#shk-mcp-audit) for the audited file locations and exit codes.

## Dependency Audit

> **Experimental.** See [`shk deps`](commands.md#shk-deps).

`shk deps audit` matches the crates.io packages in `Cargo.lock` against a local index built from the OSV crates.io dump. It does not read source code, resolve dependencies or contact a registry, and it reports what the lockfile pins, not whether the affected code is reachable.

Findings tied to an advisory point at the `name` line of the package in the lockfile. `deps.source_unreadable` points at line 1 of the lockfile; `deps.data_stale` and the `policy.deps_*` warnings at line 1 of `shk.toml` (of the first lockfile when there is no `shk.toml`).

**Matching.** A package version is affected by an advisory record when it is listed in the record's `versions`, or when it falls inside one of its `SEMVER` or `ECOSYSTEM` ranges. Range events are sorted in semver order and walked: `introduced` switches the range on, `fixed` (that version and later) and `last_affected` (later than that version) switch it off. Pre-releases compare as semver defines. A range holding a value that is not semver is not evaluated, and a locked version that is not semver can only match the `versions` list; `GIT` ranges are ignored. Withdrawn records are not used.

**Classification.** Each record is classified in this order:

| Condition | Rule |
|-----------|------|
| The id starts with `MAL-`, an alias does, or the RustSec categories include `malicious` | `deps.malicious` |
| RustSec `informational` is `unsound` | `deps.unsound` |
| RustSec `informational` is `unmaintained` | `deps.unmaintained` |
| RustSec `informational` is `notice` | `deps.notice` |
| otherwise | `deps.vulnerable` |

**Merging.** RustSec and GitHub often publish the same advisory. Records linked through their `aliases`, including through a shared CVE id, form one group, and a package version gets one finding per group:

- Only the records of the group that match this package version contribute.
- The finding shows one id: a `RUSTSEC-` record if one matched, else a `GHSA-` record, else the smallest id. The other matching ids and their aliases are in `dependency.aliases`.
- The rule is the highest-priority classification among them: malicious, vulnerable, unsound, unmaintained, notice.
- Two versions of the same package under one advisory are two findings.

**Severity of `deps.vulnerable`.** The highest CVSS base score among the matching records decides (CVSS v4 is preferred over v3 within a record): 9.0 and above is `critical`, 7.0 `high`, 4.0 `medium`, 0.1 `low`, 0.0 `info`. Only the base metrics of a vector are scored. When no record has a usable score, the severity is `high`: about half of the RustSec vulnerability advisories carry no CVSS, and `cargo audit` and `cargo deny` fail on all of them too.

**Messages.** `<package> <version>: <id> <summary>`, with ` (fixed: >=X)` for `deps.vulnerable` and `deps.unsound` when the matched range ends in a fix. When `X` is not a compatible update of the installed version but a fixed version in the same release line exists, that version comes first: ` (fixed: 5.19.3, or >=6.12.0)`. The summary is cut at 80 characters, and control characters in anything taken from the lockfile, the advisory or `shk.toml` are shown escaped.

**Freshness.** The audit never fetches data on its own. The first line of human output and `data` in the JSON report say when the index was last fetched; `deps.data_stale` is reported when that is longer ago than `[deps].stale_after_hours`. An advisory reaches the OSV dump some time after RustSec or GitHub publish it, which no update interval can shorten.

**Limits.** Git dependencies, other registries and local packages are counted but not audited. Yanked versions, typosquatting and recently published versions are not detected. The index is not signed: the audit trusts its cache directory.

Findings use kind `dependency`, or `supply_chain` for `deps.malicious`; the `policy.deps_*` warnings use `ignore`.

## PII Coverage

Universal PII rules run when `pii = true`:

- Email addresses.
- Luhn-validated credit card numbers.
- IPv4 addresses.
- IPv6 addresses.
- Pseudonymize tokens (`email_…`, `phone_…`, `name_…`) on the same line as a plaintext email address or phone number (`pii.shk_plaintext_map`, `high`), which indicates a leaked mapping.

English PII rules run when `pii = true` and `pii_languages` includes `en`:

- Phone numbers.
- Label-anchored US Social Security Numbers.
- Label-anchored ZIP or postal codes.
- Label-anchored EINs.
- Label-anchored passport numbers.
- Label-anchored street addresses.
- Label-anchored personal names.

Japanese PII rules run when `pii = true` and `pii_languages` includes `ja`:

- Phone numbers.
- Label-anchored or postal-mark-prefixed postal codes.
- Label-anchored passport numbers.
- Label-anchored My Number values.
- Label-anchored corporate numbers.
- Label-anchored driver license numbers.
- Label-anchored bank account patterns.
- Label-anchored health insurance card patterns.
- Label-anchored personal names.
- Street addresses (prefecture, municipality, and block number; reported at `low`).

Rules described above as label-anchored require a nearby field label, which keeps false positives low for formats that would otherwise match ordinary numbers.

## Binary And Large Files

By default, scanner traversal skips files larger than `scan.max_file_size_bytes` and binary-looking files. Binary detection checks the first `scan.binary_detection_bytes` bytes for NUL bytes.

In human-readable output, informational skip findings are hidden unless `--verbose` is used. In JSON output, skip findings are included.

Use `--include-binary` or `scan.include_binary = true` to opt into scanning binary-looking files.

`shk scan --artifacts` uses the larger of `scan.max_file_size_bytes` and `scan.artifact_max_file_size_bytes` (32 MiB by default), capped at 128 MiB, so JavaScript bundles and source maps in build output are scanned rather than skipped. `artifact_max_file_size_bytes` of `0` uses the 32 MiB default; a value above 128 MiB is clamped to that cap. Either case adds a low finding `policy.artifact_max_file_size_bytes` and does not fail policy load. A file is read only after its size is within that limit (reads stop one byte past the limit, so a file that grows while it is read is still bounded), and parallel workers read at most 256 MiB of files at once (by the size seen before each read; decoding non-UTF-8 text adds a copy), so large bundles are scanned a few at a time. There is no separate per-line cutoff. Context redaction looks at a bounded prefix of a long line, and displayed context is cut to 200 characters, so a minified line is not copied into the report.

## Text Encodings

`shk scan` reads UTF-8, and UTF-16 with a byte order mark. A `.csv` or `.tsv` file that is not valid UTF-8 is read as CP932 (Shift_JIS), the usual encoding of CSV files saved by Japanese spreadsheet software, when the whole file is valid in it and does not look like damaged UTF-8. The scan then reports the info finding `scan.decoded_legacy_encoding`, because the encoding is a guess: a short EUC-JP file, for example, can also be valid CP932 and be read as the wrong characters. The file is also scanned without the guess, as described below, and what only that finds is reported too, so the guess never loses a match. A value that an `[[allowlist]]` `value_hash` covers without the guess stays silent when the guess cuts off its beginning. If the guess is wrong, convert the file to UTF-8 and scan again.

A `.csv` or `.tsv` file that is CP932 except for a few bytes is read as CP932 too. Exports that cut fields to a number of bytes can leave half a character behind, and that does not hide the rest of the file. The bytes that are not part of a character are replaced, and the scan reports `scan.non_utf8_lossy` as well as `scan.decoded_legacy_encoding`.

Any other input is scanned with invalid bytes replaced and reported as `scan.non_utf8_lossy` (info), since values in it may be missed. AI hooks and `shk mask` do not use the CP932 fallback.

The desktop app's masking reads `.txt`, `.md`, `.json`, `.yaml`, `.yml`, `.csv` and `.log` files as CP932 under the same conditions. It also masks what only the file read without the guess shows, such as a key whose first letter was joined to a stray byte in front of it, and refuses a file that is not entirely valid in either encoding.

## Document Text Extraction

Before binary skipping, `shk scan` attempts text extraction for supported document formats:

- `.docx`: scans `word/document.xml`.
- `.xlsx`: scans shared strings and worksheet XML text (inline strings, cell values, and formulas).
- `.pptx`: scans slide, notes slide, and comment text.
- `.pdf`: scans the embedded text layer.

Office findings use internal entry labels such as `report.docx:word/document.xml` or `workbook.xlsx:xl/sharedStrings.xml`. PDF findings use the PDF file path itself. Path-based allowlists should match those labels.

The extractor handles common Office rich-text splits by joining text within logical document text groups before scanning. PDF support does not perform OCR; image-only PDFs report `scan.document_text_empty` when no text can be extracted.

Office ZIP containers are processed with bounded entry counts, per-entry expansion limits, and a cumulative expanded-size limit derived from `scan.max_file_size_bytes`. Documents that exceed those limits are reported as `scan.file_read_error` instead of being fully expanded in memory.

## JSON Output

```bash
shk scan . --json
shk scan . --json --with-value-hash
```

Example report:

```json
{
  "version": 1,
  "scanned_paths": ["src/app.ts"],
  "findings": [
    {
      "rule_id": "secret.openai_api_key",
      "severity": "high",
      "kind": "secret",
      "file": "src/app.ts",
      "line": 12,
      "column": 18,
      "message": "Possible OpenAI API key detected",
      "redacted_value": "[REDACTED]",
      "confidence": 0.9
    }
  ],
  "summary": {
    "total": 1,
    "by_severity": {
      "high": 1
    }
  },
  "exit_threshold": "high",
  "suppressed": 0,
  "deduplicated": 0,
  "color_mode": "never"
}
```

JSON scans include redacted surrounding context when context lines are available. CSV, TSV, Excel, Word, PowerPoint, PDF, and clipboard findings never include it, because the neighboring lines can be other records whose contents may not match any rule. Files are recognized by an extension anywhere in the file name (`.csv`, `.tsv`, `.tab`, `.psv`, `.xlsx`, `.xlsm`, `.xls`, `.docx`, `.pptx`, `.pdf`), so copies such as `rows.csv.bak` are covered. Other record data still gets context lines, such as a table saved as `.txt`, HTML, or RTF, JSON Lines, or a SQL dump. Empty context fields are omitted from the serialized report, and a `policy_path` field is added when a `shk.toml` was resolved. Repeated findings with the same rule and value in a single scanned file are emitted once and counted in `deduplicated`.

### Cells In Tables

In a `.csv` or `.tsv` file, a finding also says which cell of the table it is in, as a spreadsheet shows it (`customers.csv:12 (E10)` in human-readable output):

```json
"location": {
  "type": "cell", "cell": "E10", "row": 10, "column": 5,
  "physical_line_start": 12, "physical_line_end": 12
},
"location_count": 2,
"additional_locations": [
  { "type": "cell", "cell": "E31", "row": 31, "column": 5, "physical_line_start": 33, "physical_line_end": 33 }
]
```

- `row` and `column` count from 1. Blank lines count as rows; a line break inside quotes does not start one, so `row` can differ from the lines in the file. The finding's own `line` and `column` keep their meaning (line in the file, character in the line).
- `location_count` is how often the value occurs, and `additional_locations` lists the other cells (up to 1,000; `locations_truncated` is `true` beyond that).
- `location` is missing when no occurrence lies in a single certain cell: a match can span cells, and stray or unclosed quotes can make it uncertain where cells end. Occurrences without a certain cell still count in `location_count`.
- With `shk scan --table`, `record` is the number of the row without the header and blank lines, and a finding about a whole column has the location `{ "type": "column", "column": 4, "letters": "D" }`.
- Findings outside `.csv`, `.tsv`, and `.xlsx` files, in files that had to be read with invalid bytes replaced, and in AI hook scans have none of these fields.

In an `.xlsx` file, `file`, `line`, and `column` still name the part of the workbook and the place in its extracted text. The location is the cell that shows the value (`book.xlsx:xl/sharedStrings.xml:13 (sheet 1, D5, +2 more)`):

```json
"location": {
  "type": "cell", "cell": "D5", "row": 5, "column": 4,
  "sheet_index": 1, "part": "value", "hidden": true
}
```

- `sheet_index` counts the sheets of the workbook from 1, hidden ones included. Sheet names are not reported. `hidden` is given when the sheet, the row, or the column is hidden.
- `part` is `value` (also the saved result of a formula), `formula`, or `phonetic` (the reading of Japanese text).
- Excel stores a text once and lets any number of cells show it. All of them are locations, in the order of sheet, row, and column, and count in `location_count`. At most 100,000 additional locations are listed per part of the workbook.
- `unreferenced` is `true` when no cell shows the text any more. It is still in the file.
- `location` is missing for text outside cells, such as page headers, for matches across cells, and in sheets that contradict themselves, for example with an index that points at no text.

`table_diagnostics` lists what limits the positions: `table.ambiguous_structure` (low) for lines or worksheets whose cells are uncertain, and `table.irregular_row` (info) for rows with another number of fields than the first. They are not findings, are not counted in `summary`, and never change the exit code. Human-readable output shows them with `--verbose`. With `--table` they are findings instead.

When `--with-value-hash` is passed, each content finding also includes `value_hash`, which is `HMAC-SHA256(raw_value, rule_id)` formatted as `sha256-hmac:<hex>`. It supports value-specific `[[allowlist]]` entries and `shk allowlist suggest --value-hash` without printing raw matched values.

Value hashes are deterministic and keyed by public rule IDs. They are not raw values, but low-entropy values such as common email addresses, names, or phone numbers may be recoverable by dictionary attack. Treat reports containing value hashes as sensitive artifacts, especially when exporting SARIF or CI logs to third-party systems.

## Masking Model

`shk mask` scans input and redacts matching lines or values according to policy:

- `min_severity = "medium"` redacts findings at `medium`, `high`, and `critical` by default; use `--min-severity` or `[mask].min_severity` to lower or raise the mask threshold.
- `redaction = "match"` replaces only matched values with `[REDACTED]`.
- `redaction = "full"` replaces each line with at least one finding with `[REDACTED_LINE]`.
- `redaction = "partial"` replaces matched values with a `[REDACTED]` marker while preserving `preserve_prefix` and `preserve_suffix` characters.

Input that is not UTF-8 text is masked too. UTF-16 with a byte order mark is decoded, masked and re-encoded; any other input is masked byte by byte: the rules see only its ASCII, and every byte outside a redacted value is kept, so ASCII secrets are removed from Latin-1, Shift-JIS or binary input while text in those encodings is not otherwise recognised. Input with nothing to mask is written back unchanged. `shk mask` reports this with a stderr warning and a `mask.non_utf8_input` info finding.

Masking works line by line, then masks whatever a scan of the whole text still reports: a value that a rule matches across a line break, or only because of a keyword elsewhere in the file. Such a match is replaced by a `[REDACTED]` on each line it spans (partial redaction keeps nothing of it), or by a `[REDACTED_LINE]` for each line it touches with `redaction = "full"`. Line breaks and the number of lines are kept. Where a scan rule over-matches (an empty `PASSWORD=` followed by another assignment), the mask follows it. In an Office document this works within one paragraph, cell, or shared string: a key name in one paragraph and its value in the next is still reported by `shk scan` and left in place by `shk mask`.

Office document masking supports `.docx`, `.xlsx`, and `.pptx` with `--output`; it writes a new document and leaves the original unchanged. PDF masking is not supported.

Office masking streams non-text ZIP entries, applies the same bounded expansion policy, and writes to a sibling temporary file. The requested output is replaced only after the complete masked archive has been finalized and synced.

## Audit Log

`shk scan --hook-mode <tool> --audit` writes JSON lines to `.shk/audit.log`. Audit entries contain metadata such as tool name, hook phase, display path, finding count, suppressed count, deduplicated count, and maximum severity. They do not contain raw matched values.

The active audit log is capped at 8 MiB and rotated through `audit.log.1` to `audit.log.3`. `shk audit` reads the bounded archives from oldest to newest and parses them line by line.

`shk scan --hook-mode <tool> --log-blocked` keeps pre-hook blocking behavior and writes metadata-only `event = "blocked"` entries for blocked pre-hook and user-prompt events. When Claude Code is asked to approve a write to [protected configuration](configuration.md#protected-configuration), the entry is `event = "approval_requested"` with the category `protected_config_write`; it records the request, not the answer. With `--post`, it stays non-blocking and writes `event = "audit"` entries for post-hook scans. Finding-threshold block entries include rule IDs, finding kinds, counts, and maximum severity for findings at or above the active threshold. Action guard block entries include only the action category, not the command text, file path, prompt body, or guard reason. Blocks caused by an invalid policy (`policy_error`), by tool input over the 2 MiB hook scan limit (`payload_too_large`), or by a write that puts a `[REDACTED]` marker back into a file while `[hooks] mask_tool_output` is on (`redaction_marker_write`) record only the tool, hook phase, and reason. With `mask_tool_output` on, post entries also record what masking did: `output_mask` (`masked`, `not_supported`, or `none`), `masked_count`, `output_unmasked_numbers`, and whether part of the output was omitted or left unscanned.

Use `shk audit` to preview `.shk/audit.log`:

```bash
shk audit
shk audit --reason finding-threshold
shk audit --reason action-guard --no-paths
shk audit --since 7d --tool cursor --json
```

`shk secrets push --audit` also writes metadata-only JSON lines to `.shk/audit.log`. Secret push audit entries include fields such as provider, mode, source label, byte count, payload SHA-256 hash, target label, key counts, operation, and status. They do not contain raw dotenv values or per-key secret payloads.
