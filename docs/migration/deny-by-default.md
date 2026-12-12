# Migrating to deny-by-default credential guards

Blocking pre-hooks from [PR #550](https://github.com/Kazuki-tam/security-harness-kit/pull/550) (merge `fe1fa3931f254d0bfd3c1571071527246c2a38a2`) deny commands that used to run, and `shk doctor --json` no longer reports `.env.schema` as an env file. This page is the upgrade procedure. What `main` does is summarized in [Read before upgrading](../release-notes/unreleased.md) and specified in [`shk hooks install-ai`](../commands.md#shk-hooks-install-ai), [Action Guard Settings](../configuration.md#action-guard-settings), and [Hook Action Guard](../detection-model.md#hook-action-guard).

A credential broker is a proxy that adds the real credential to a request, so the agent only holds a placeholder (Varlock's `varlock proxy`, the network secrets of a cloud agent environment). `shk` does not broker credentials. The action guard, the scan, and doctor now work alongside one.

`[action_guard]` still has only `enabled`, `profile`, `allow`, and `deny`. There is no resolver-trust key in this release. The follow-up in [Registered Varlock resolvers](#4-registered-varlock-resolvers) is a design choice, not a setting you can turn on today.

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

Use the split as follows. Run `shk scan .env.schema` (add `--json` to read rule ids) until the `secret` and `env` findings you intend to keep are gone or suppressed with `# shk-ignore-next-line <rule_id>`. Confirm `shk doctor --json` shows `"findingCount": 0`. The schema check then allows the read. Any other finding still follows the hook threshold. A placeholder or a resolver reference that the schema rules already skip does not need an ignore marker; see [Dotenv schemas](../detection-model.md#dotenv-schemas).

`cat .env.schema` is different. The post hook scans command output, does not block, and does not know the output came from a schema, so a filler `@placeholder=` value printed that way can still be reported. A file tool that writes the schema is still denied as `secret_file_access`.

## 4. Registered Varlock resolvers

This section is a choice for a later change. Neither option is implemented. Today `SCHEMA_LOOKUP_RESOLVERS` in `crates/shk-rules/src/lib.rs` is a fixed list (`awsSecret`, `exec`, `pass`, `gsm`, `vaultSecret`, `randomHex`, and the other names in that constant). `lookup_arg_is_reference` treats a quoted argument, or any argument with no `(`, as a reference, so `pass("actual-password")` and `exec("echo secret")` produce no `env.sensitive_assignment`. `op("literal")`, `env("not-a-name")`, and an unlisted name such as `someOtherPlugin("…")` still produce that rule (severity `medium`, kind `env`). Key-format rules still scan the line.

`[action_guard]` is the wrong table. `ActionGuardSection` only has `enabled`, `profile`, `allow`, and `deny`, and it drives command and path denial. The resolver exemption is a scan rule. The fitting key is `[rules] trusted_resolvers` on `RulesSection`, copied by `Policy::rule_engine_config()` into `RuleEngineConfig`.

Default `shk scan` fails at `high`. A `medium` finding does not fail that command. A pre-hook read of `.env.schema` does not use that threshold: `is_schema_secret_finding` is true for every finding of kind `secret` or `env` on a file named `.env.schema`, and the blocking pre-hook denies the read at every `--fail-on`, including `critical`. `collect_env_schema_status` counts those same kinds into `envSchema.findingCount` and one advisory warning (`shk doctor --strict` then exits `1`). The desktop doctor panel does not show that warning.

### Option (a): explicit trusted resolver config

Add `trusted_resolvers: Vec<String>` to `RulesSection` and to `RuleEngineConfig`. In `resolver_call_is_reference`, use that list instead of the unconditional `SCHEMA_LOOKUP_RESOLVERS` membership test. Shaped references stay as they are (`op://` with a slash, one `env` / `ref` name, an encoded `local:` handle, `$VAR`, an empty call, and the settings already recognized). A name is trusted only when it is in the config list. An empty list trusts no plugin resolver.

`shk scan`, `shk mask`, the pre-commit hook, and AI hooks all call `Policy::rule_engine_config()` from the scanner or masker, so they share the list. With an empty default, `DB_PASSWORD=awsSecret("prod/db-password")` and `exec("echo secret")` become `env.sensitive_assignment` again: `shk scan` still exits `0` at the default `high` threshold, and a pre-hook read blocks because the finding kind is `env`. Doctor `findingCount` goes up by those findings. The desktop app is unchanged. This is a behavior change for every schema that uses a listed resolver. It is not a change for unknown calls or for `op("literal")`, which are already findings. Keeping the current names as the default would preserve today's behavior and only let a project delete names. That does not meet "explicit".

Tests to update:

- `varlock_schema()` and `dotenv_schema_placeholders_and_resolver_calls_are_not_findings` expect zero findings and include `awsSecret`, `exec`, `pass`, `gsm`, `vaultSecret`, `jsonKey`, `randomHex`, `cache`, and `generateOtp`. An empty default makes that test fail. Split it into shaped references (still empty) and listed resolvers (findings unless the test config names them).
- `dotenv_schema_literal_inside_a_call_stays_a_finding` stays.
- Add a policy parse test next to `action_guard_defaults_and_overrides_parse`.
- Add a scan test that a name in `trusted_resolvers` is quiet while the same call with another name is `env.sensitive_assignment`.

### Option (b): keep detection at warning level

Do not change the severity of `env.sensitive_assignment`. That rule is `medium` and applies to every dotenv file, not only schema resolvers. Add a separate rule, for example `env.schema_resolver_argument`, severity `low` (or `info`), emitted only for an argument of a name in `SCHEMA_LOOKUP_RESOLVERS` that is not itself a nested reference. Shaped references and unknown calls stay as they are.

Lowering severity does not by itself avoid a hard fail on read. `is_schema_secret_finding` ignores severity and `--fail-on`. If the new finding's kind is `env` or `secret`, the pre-hook still blocks and doctor still counts it. To stay visible and not hard-fail, exclude that rule id from `is_schema_secret_finding`. If the doctor warning should stay quiet for these lines, exclude the same id from the kind filter in `collect_env_schema_status`, or count it in a separate field. The desktop panel does not read `envSchema` today, so it changes only if that panel is wired up later.

At the default `high` threshold, `shk scan` exits `0` for a `low` finding and exits `1` under `--fail-on low` (or `info`). A pre-hook read of a schema whose only hit is this new rule allows the read once the rule is excluded from `is_schema_secret_finding`. A real `env.sensitive_assignment` or a key-format `secret` finding still blocks at every `--fail-on`. Exit codes at the default threshold stay compatible. New JSON findings appear in `shk scan` output. That is a new rule id, not a change to `env.sensitive_assignment`.

Tests to update:

- `dotenv_schema_placeholders_and_resolver_calls_are_not_findings` expects an empty result for `varlock_schema()`, which contains listed resolvers. It would need to expect `env.schema_resolver_argument` on those lines and still no `env.sensitive_assignment` on shaped references (`op("op://…")`, `env("A_KEY")`, filler placeholders).
- `dotenv_schema_literal_inside_a_call_stays_a_finding` stays on `env.sensitive_assignment`.
- Add a hook test: a schema whose only line is `DB_PASSWORD=pass("actual-password")` is allowed on read at `--fail-on high` and at `--fail-on critical`, and a schema with `DB_PASSWORD=correct-horse-battery-staple` is still denied at both.
- Adjust `collect_env_schema_status` tests only if the new finding is included in `findingCount`.

Pick one option in a follow-up change. `RulesSection` has no `trusted_resolvers` field and does not reject unknown keys, so a `trusted_resolvers` line in `shk.toml` is ignored today and the fixed list in `SCHEMA_LOOKUP_RESOLVERS` stays in effect.
