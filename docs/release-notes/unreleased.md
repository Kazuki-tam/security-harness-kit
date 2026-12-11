## Read before upgrading

### The action guard denies more commands

Blocking pre hooks now deny two more groups of shell commands. If a project's agent workflow runs one of them on purpose, add an `[action_guard].allow` entry before upgrading, for example `allow = ["Bash(op read op://dev/*)"]`.

- **Reads from credential stores**, in every profile, as `secret_dump_command`: `op read`, `op item get`, `security find-generic-password -w`, `secret-tool lookup`, `pass NAME`, `varlock reveal`, `aws secretsmanager get-secret-value`, `gcloud secrets versions access`, `az keyvault secret show`, `vault kv get`, `doppler secrets get`, `gh auth token`, `git credential fill`, `kubectl get secret … -o yaml`, and the other forms listed under [`shk hooks install-ai`](../commands.md#shk-hooks-install-ai).
- **Proxy and TLS verification changes**, in the `recommended` and `strict` profiles, as the new category `broker_bypass`: `unset HTTPS_PROXY`, `env -u HTTPS_PROXY …`, `HTTPS_PROXY= …`, `NO_PROXY=*`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=1`, `git -c http.sslVerify=false …`, `npm config set strict-ssl false`.

`--audit` hooks and post hooks are unchanged.

## Added

- Action guard category `broker_bypass`. A credential broker is a proxy that adds the real credential to a request, so that the agent only holds a placeholder (Varlock's `varlock proxy`, the network secrets of a cloud agent environment). The guard now denies the commands that route around one: reading the secret from the store the broker reads from, taking a program off the proxy, and turning off TLS verification. The limits are in [Hook Action Guard](../detection-model.md#hook-action-guard). The desktop app shows the category as "Proxy or TLS bypass".

## Changed

- The action guard no longer treats `.env.schema` (Varlock's schema file) as a dotenv file to hide: shell commands and file tools may read it, like `.env.example`. A file tool that writes it (`Write`, `Edit`) is still denied as `secret_file_access`, because a schema also says which values a credential broker keeps from the agent; allow that with `allow = ["Write(*.env.schema)"]`. When a file tool reads a schema, a plaintext secret in it still blocks the read through the content scan; the output of `cat .env.schema` is checked by the post hook like any other command output.
- In a file named `.env.schema`, the scan no longer reports a filler `@placeholder=` value (a key prefix padded with one repeated character, `sk_test_0000…`) or flags a resolver call (`API_KEY=op("op://…")`) as `env.sensitive_assignment`. This applies to `shk scan`, the pre-commit hook, and file-tool reads and writes in AI hooks. Command output in a post hook carries no file name, so a placeholder printed by `cat .env.schema` is still reported there. Other placeholder values, and plaintext values, are reported as before. See [Dotenv schemas](../detection-model.md#dotenv-schemas).
- `shk doctor`, `shk doctor env`, and the desktop app no longer list `.env.schema` as a plaintext env file, and the desktop app no longer offers to encrypt it; encrypting a schema replaces every value in it, resolver calls included, with ciphertext. Doctor scans the schema instead and warns, with one advisory warning, only when it holds values that look like secrets. `shk doctor --json` reports this as `envSchema` (`name`, `findingCount`; `null` without a schema), and `envFiles` no longer contains `.env.schema`.
