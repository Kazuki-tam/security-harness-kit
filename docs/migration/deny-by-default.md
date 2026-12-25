# Migrating to deny-by-default credential guards

As of `v0.8.3`, blocking pre-hooks deny commands that used to run ([PR #550](https://github.com/Kazuki-tam/security-harness-kit/pull/550)), and `shk doctor --json` no longer reports `.env.schema` as an env file. This page is the upgrade procedure. The change is summarized under "Read before upgrading" in the [v0.8.3 release notes](https://github.com/Kazuki-tam/security-harness-kit/releases/tag/v0.8.3) and specified in [`shk hooks install-ai`](../commands.md#shk-hooks-install-ai), [Action Guard Settings](../configuration.md#action-guard-settings), and [Hook Action Guard](../detection-model.md#hook-action-guard). <!-- shk-version-pin -->

A credential broker is a proxy that adds the real credential to a request, so the agent only holds a placeholder (Varlock's `varlock proxy`, the network secrets of a cloud agent environment). `shk` does not broker credentials. The action guard, the scan, and doctor now work alongside one.

`[action_guard]` gets no new key for these guards: `enabled`, `profile`, `allow`, and `deny` work as before. (`protected_config`, also new in this release, is a separate setting for writes to shk's own configuration; see [Protected configuration](../configuration.md#protected-configuration).) Resolver trust is not an action-guard key. It is the scan setting `[rules] trusted_resolvers`, which is implemented and defaults to empty. See [Registered Varlock resolvers](#4-registered-varlock-resolvers).

## 1. Deny-by-default command categories

Two categories are denied on blocking pre-hooks (`shk scan --hook-mode <tool>` without `--audit` or `--post`):

| Category | Profiles | What it denies |
|----------|----------|----------------|
| `secret_dump_command` | `minimal`, `recommended`, and `strict` | Commands that print a secret from the store or manager that holds it. |
| `broker_bypass` | `recommended` and `strict` only | Commands that take a later program off the proxy, or that turn off TLS verification. |

The default profile is `recommended`, so both categories apply out of the box. `--audit` hooks and post hooks do not block. Setting `profile = "minimal"` drops `broker_bypass` and the other recommended checks; `secret_dump_command` still applies. Leave `enabled = true` and allow a single command when a workflow must keep it. `enabled = false` turns the whole guard off.

### Commands that now fail closed

`secret_dump_command` includes:

| Store | Denied forms |
|-------|----------------|
| 1Password CLI | `op read`, `op inject`, `op item get`, `op document get`, `op run --no-masking` |
| GitHub CLI, Git | `gh auth token`, `gh auth status --show-token`, `git credential fill`, `git credential-<helper> get` |
| Vault, Doppler, Infisical | `vault read`, `vault kv get`, `doppler secrets get`, `doppler secrets download`, `infisical export`, `infisical secrets get` |
| Varlock | `varlock reveal`, `varlock printenv`, `varlock load --format …` (or `-f`) without a plain `--agent`, `varlock run --no-redact-stdout` |

The same category also covers macOS Keychain (`security find-generic-password -w`), Secret Service and `pass show`, AWS Secrets Manager and SSM with decryption, `gcloud secrets versions access`, `az keyvault secret show`, and `kubectl get secret … -o yaml` (also `--template` and `--raw` on a secret path). The full table is under [`shk hooks install-ai`](../commands.md#shk-hooks-install-ai). Listing, creating, or updating entries stays allowed (`op item list`, `vault kv put`, `gh auth status`), as do commands that hand values to a program without printing them (`op run -- …`, `varlock run -- …`).

`broker_bypass` includes:

- **Proxy variables:** `unset HTTPS_PROXY` (also `HTTP_PROXY` and `ALL_PROXY`, any case), `export -n HTTPS_PROXY`, `declare +x HTTPS_PROXY`, `env -u HTTPS_PROXY …` (also inside `env -S`), an empty assignment (`HTTPS_PROXY= node app.js`, `export HTTPS_PROXY=`), and `NO_PROXY=*`.
- **TLS verification:** `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY` set to any value, `YARN_ENABLE_STRICT_SSL=false`, `git -c http.sslVerify=false …`, `git clone --config http.sslVerify=false …`, `git config http.sslVerify false`, and `npm config set strict-ssl false` (also pnpm and Yarn).

A commit message or search pattern that only names a setting is not denied, nor are words behind `--` that a package manager hands to a script, nor a subcommand's own `-c` (`git grep -c`). Pointing a proxy variable at an address, `NO_PROXY=localhost,.internal`, and adding a CA (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`) stay allowed. Paths, wrappers (`sudo`, `env`, `xargs -n1`), quotes, backslashes, line continuations, and Windows launcher suffixes (`.cmd`, `.bat`, `.ps1`) do not hide a listed command. `curl -k` and `curl --noproxy` have no rule of their own in `recommended` and `strict`: `curl` and `wget` are already `external_transfer`.

### Allow a command the project runs on purpose

Prefer `shk env run` or the broker, so the agent never prints the secret and never turns the proxy or TLS verification off. When a workflow must run one of the denied commands, add a narrow `[action_guard].allow` entry. `allow` is checked before built-in and custom deny rules. Patterns are tool-like strings with `*` wildcards. Each entry matches one shell segment. `Bash(op read op://dev/*)` allows `op read op://dev/app/token` and still denies `op read op://prod/app/token`. A pattern for the first command does not allow a later `&&`, `||`, pipe, or `;` segment; a compound allow has to contain the separators and the whole trusted command.

```toml
[action_guard]
enabled = true
profile = "recommended"
allow = [
  "Bash(op read op://dev/*)",
  "Bash(gh auth token)",
  "Bash(vault kv get secret/data/dev)",
  "Bash(unset HTTPS_PROXY)",
]
deny = []
```

Match the command the agent actually runs. `Bash(unset HTTPS_PROXY)` does not allow `unset HTTP_PROXY` or `NODE_TLS_REJECT_UNAUTHORIZED=0`.

File-tool writes of `.env.schema` stay `secret_file_access`. Every writing tool is matched as `Write(<path>)` (`Edit` included), after the pattern and the path are lowercased and `\` is rewritten to `/`. In that pattern, `*` matches any characters, including `/`, and it may match an empty span. It is not limited to one path segment. `Write(*.env.schema)` therefore allows `prod.env.schema` and `foo.env.schema` as well as `.env.schema`. Add the exact relative name and a pattern that requires a slash immediately before the file name to the same `allow` array:

```toml
allow = [
  "Write(.env.schema)",
  "Write(*/.env.schema)",
]
```

`Write(.env.schema)` matches that relative name. A leading `./` and a `file://` prefix are removed before the comparison, so both `./.env.schema` and `file://.env.schema` are the same pattern. `Write(*/.env.schema)` matches a nested or absolute path whose final component is `.env.schema`, including the absolute path a file tool sends, and it does not match `prod.env.schema`. `**` is not a separate glob: only `*` is a wildcard, so `Write(**/.env.schema)` is the same match as `Write(*/.env.schema)`.

A `Write` entry applies only to file-tool actions. Shell command text is a separate check, and the command reader does not treat an in-place edit or an output redirection as a file-tool write. It also does not deny every shell command that can change the file. That is a limit of the reader, described in [Hook Action Guard](../detection-model.md#hook-action-guard), not a second allow path.

### Check the upgrade with `shk doctor`

Doctor does not replay shell commands, so it cannot tell you that an allow entry matches. It does tell you whether the binary and hooks you will run are current, and whether the schema side of this upgrade is clean.

1. Install the upgraded `shk` on the `PATH` the AI tool uses. `shk doctor` names the executable `PATH` selects and any shadowed copies.
2. Run `shk doctor` and `shk doctor env` from the project root. `shk doctor env <dir>` checks that directory; the full suite does not take a path. Use the global `--project-root` when policy should resolve somewhere other than the working directory.
3. Read the schema line. A clean schema prints `env: .env.schema is a schema (not an encryption target; no secret-like values)`. A schema with `secret` or `env` findings prints `env: .env.schema holds values that look like secrets (N finding(s))` and tells you to run `shk scan .env.schema`. Move real values to a secret manager or an encrypted env file; leave declarations, `@placeholder=` fillers, and resolver calls in the schema. Do not run `shk env encrypt` on it: encryption replaces every value, resolver calls included, with ciphertext.
4. When a blocking pre-hook denies a command, the reason is `shk action guard: secret_dump_command blocked` or `shk action guard: broker_bypass blocked`. Add a narrow shell entry to `allow`, as in the first list above, or stop running the command. Re-run that command through the hook. Doctor does not show this result.
5. Verify the schema report:

```bash
shk doctor --json
shk doctor --strict
```

`shk doctor --strict` exits `1` while any advisory warning remains, including a schema whose `findingCount` is greater than zero. It exits `0` when `warningCount` is `0`. Runtime and configuration errors still exit `2`. `--strict` is only valid on the full suite (`shk doctor --strict env` is an error).

Doctor looks at one directory: the project root for `shk doctor`, or the path you pass to `shk doctor env`. A schema in a subdirectory is absent from that report until you point doctor at that directory. A pre-hook read still scans the file the tool opens, wherever it sits.

## 2. Doctor JSON `envSchema`

`shk doctor --json` used to list an exact `.env.schema` in `envFiles`, with the same object shape as `.env`:

```json
"envFiles": [
  {
    "name": ".env.schema",
    "state": "plaintext",
    "plaintextKeys": ["API_TOKEN"],
    "encryptedKeyCount": 0
  }
]
```

That object is gone from `envFiles`. The report adds `envSchema`. With no schema file in the directory, the field is JSON `null` (the key is present):

```json
"envSchema": null
```

With a schema, it is the on-disk name and the number of `secret` and `env` findings. Values are never included:

```json
"envSchema": {
  "name": ".env.schema",
  "findingCount": 0
}
```

| Field | Meaning |
|-------|---------|
| `name` | File name as stored on disk. When the directory has more than one case spelling, the exact lowercase name `.env.schema` is reported if it exists; otherwise the remaining names are sorted lexicographically and `name` is the first. |
| `findingCount` | Count of findings whose `kind` is `secret` or `env`, at every severity, summed across those spellings. PII and other kinds are not included. `0` is a clean schema and adds no advisory warning. |

`envFiles` is unchanged for real env files: `name`, `state` (`plaintext`, `mixed`, or `encrypted`), `plaintextKeys` (key names only), `encryptedKeyCount`. A successful report always contains both `envFiles` and `envSchema`.

Update consumers:

- Stop treating `envFiles[].name == ".env.schema"` as an encrypt target. It will not be there when the entry is an exact schema file.
- Read `envSchema`. `null` means the directory has no schema. An object means do not encrypt that file.
- Treat `findingCount > 0` as one advisory warning. It increments `warningCount` by one and sets `ok` to `false`. `shk doctor --strict` then exits `1`.
- A configuration failure is still JSON and exits `2`, and that object has `ok`, `strict`, `warningCount`, and `error` (`kind`: `configuration`). It does not include `envSchema`.

A symlink named `.env.schema` whose target is not a file named `.env.schema` stays in `envFiles` and is not `envSchema`. A symlink whose target is a file of that name is `envSchema`. The desktop app no longer lists the schema as a plaintext env file and no longer offers to encrypt it. The desktop doctor panel does not show the "schema holds secret-like values" warning; the scan view reports those values. `shk doctor --json` and `shk doctor env` are the checks for the warning.

A schema is meant to be committed. When an ignore file has `.env.*`, add `!.env.schema` after it. `shk doctor ignore` accepts that extra line.

## 3. Pre-hook Read and scan thresholds

`.env.schema` may be read, like `.env.example`. The action guard does not deny that read as `secret_file_access`. Content scanning still runs, and that is where the two commands diverge.

| | Blocking pre-hook read of `.env.schema` | `shk scan .env.schema` |
|--|------------------------------------------|------------------------|
| Role | Last line of defense before the file enters the model. The path exemption would otherwise let a medium passphrase through. | Diagnostic. Lists findings so you can fix the schema. `shk doctor` points here. |
| `secret` or `env` finding still in the file | Blocks at every `--fail-on` level, including `critical` and the default `high`. | Follows `[thresholds].scan_fail_on` (default `high`), or `--fail-on` for that invocation. A `medium` finding does not fail at `high` or `critical`. |
| Other kinds (for example `pii`) | Follow the hook threshold only. | Follow the scan threshold only. |
| `--audit`, `--post` | Do not block. | Not hook mode. |
| `--log-blocked` | Still blocks. The audit line includes `rule_ids` for the findings that caused the block, including a schema `secret` or `env` finding below the threshold. The log stays metadata-only. | Not hook mode. |

The pre-hook check is the file name: the last path segment equals `.env.schema`, case-insensitive, and the finding `kind` is `secret` or `env`. Severity is ignored. `apps/web/.env.schema` counts. The check runs only on the blocking pre-hook path. Audit and post hooks return before it. `shk scan` never applies it, so the same file respects `--fail-on`.

`DB_PASSWORD=correct-horse-battery-staple` in `.env.schema` is `env.sensitive_assignment` (`medium`, kind `env`):

```bash
shk scan .env.schema                     # exit 0 at the default high threshold
shk scan .env.schema --fail-on critical  # exit 0; medium is below critical
shk scan .env.schema --fail-on medium    # exit 1
```

A blocking pre-hook `Read` of that file is denied at each of those levels. The deny uses the tool's usual hook exit (exit `2` for Claude Code `PreToolUse`; Copilot's pre-tool deny is the stdout JSON on exit `0`). A key-format `secret` finding at `high` or `critical` fails both the default scan and the pre-hook.

Use the split as follows. Run `shk scan .env.schema` (add `--json` to read rule ids) until the `secret` and `env` findings you intend to keep are gone or suppressed with `# shk-ignore-next-line <rule_id>`. Confirm `shk doctor --json` shows `"findingCount": 0`. The schema check then allows the read. Any other finding still follows the hook threshold. A filler `@placeholder=` value, or a shaped reference such as `op("op://…")`, `env("VAR")`, or `plugin()`, does not need an ignore marker. A plugin or lookup call such as `pass("…")`, `exec("…")`, or `awsSecret("…")` is a finding until its name is listed; see [Registered Varlock resolvers](#4-registered-varlock-resolvers) and [Dotenv schemas](../detection-model.md#dotenv-schemas).

`cat .env.schema` is different. The post hook scans command output, does not block, and does not know the output came from a schema, so a filler `@placeholder=` value printed that way can still be reported. A file tool that writes the schema is still denied as `secret_file_access`.

## 4. Registered Varlock resolvers

Option (a), an explicit allowlist, is implemented. `[rules] trusted_resolvers` defaults to `[]`. There is no built-in list of plugin or lookup resolvers. Option (b), a separate lower-severity rule that would not block a pre-hook read, is not implemented. `env.sensitive_assignment` is unchanged for every other dotenv file.

**Breaking for hooked projects.** A schema that calls `awsSecret(...)`, `pass(...)`, `exec(...)`, or any other plugin or lookup resolver now has an `env.sensitive_assignment` finding on that line until the name is listed. `shk scan` still exits 0 at the default `high` threshold. A blocking pre-hook `Read` of the file is denied at every `--fail-on`, including `critical`: the deny uses the finding kind, not the threshold. `shk doctor --strict` exits 1 while `findingCount` is not zero. Name the resolvers the project uses before upgrading:

```toml
[rules]
trusted_resolvers = ["awsSecret", "pass"]
```

`[action_guard]` does not carry this list. Resolver calls are a scan rule. `shk scan`, `shk mask`, `shk doctor`, the pre-commit hook, and AI hooks all read it through `Policy::rule_engine_config()`, so one `shk.toml` covers every one of them.

A schema that only names entries lists those resolvers:

```toml
[rules]
trusted_resolvers = ["awsSecret", "pass", "exec", "infisical"]
```

With that list, `DB_PASSWORD=awsSecret("prod/db-password")` and `DB_PASSWORD=pass("work/smtp")` are not `env.sensitive_assignment`. `DB_PASSWORD=gsm("api-key")` still is, because `gsm` is not named. `DB_PASSWORD=Pass("work/smtp")` still is: matching is case-sensitive. Surrounding whitespace on an entry is removed, so `" pass "` is `pass`.

Omitting the key, or setting `trusted_resolvers = []`, makes those calls findings again (severity `medium`, kind `env`):

```bash
shk scan .env.schema                     # exit 0 at the default high threshold
shk scan .env.schema --fail-on medium    # exit 1
```

A blocking pre-hook read of the same file is denied at every `--fail-on`, including `critical`, because the finding kind is `env`. `shk doctor` counts it in `envSchema.findingCount`, and `shk doctor --strict` exits `1` when that count is not zero. The desktop doctor panel does not show that warning. `shk scan .env.schema` lists the lines.

These do not consult the allowlist:

- Shaped references: `op("op://…")` (also `op(dev, op://…)`), one `env("VAR")` or `ref("VAR")`, an encoded `varlock("local:…")` handle, `$VAR`, `varlock(prompt)`, a call with no arguments (`plugin()`, `pass()`), and settings that already count as references (`allowMissing=true`, `ttl="1h"`, `generateOtp($SEED, digits=8)`).
- A literal passed to `op`, `env`, `ref`, `varlock`, `fallback`, `concat`, `if`, `remap`, `cache`, or `generateOtp`. Listing one of those names does not hide the literal. The entry is dropped.
- An unknown function (`DB_PASSWORD=x("…")`, `someOtherPlugin("…")`) and any resolver that is not named.

An empty entry, a duplicate, a name that is not an identifier (an ASCII letter or `_`, then letters, digits, or `_`, at most 64 characters), and one of the built-in names above are ignored. Each dropped entry is a low `policy.trusted_resolver` finding on `shk.toml` when `shk scan` runs, including a hook scan. Policy load still succeeds. A value that is not an array of strings fails policy load. A misspelled key such as `trusted_resolver` is ignored, like any other unknown key under `[rules]`, `[scan]`, `[thresholds]`, `[mask]`, and `[action_guard]`. The list stays empty, so the calls stay findings. A policy that failed to load would make every blocking hook deny, which is why those tables do not reject unknown keys. `[env]` and `[pseudonymize]` do reject them: a mistake there fails only the command that reads that table.

What a named resolver is given is not judged as the item's own value, so `env.sensitive_assignment` stays quiet. Format rules do not. `exec("curl -H 'Authorization: Bearer …'")`, a `ghp_…` token, or an `sk_live_…` key inside a trusted call is still a `secret` finding, and a pre-hook read still blocks on it at every `--fail-on`. A passphrase that matches no format rule (`exec("echo correct-horse-battery-staple")`) is not reported once `exec` is listed. That is the difference between `exec`, whose argument is a command, and a store resolver such as `awsSecret` or `pass`, whose argument is an entry name. List `exec` only when that command cannot carry a secret with no format rule. A literal that `fallback` or `concat` hands on beside a trusted call stays a finding (`fallback(awsSecret("prod/db"), "literal")`).
