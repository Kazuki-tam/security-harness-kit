#!/usr/bin/env bash
# End-to-end check of `shk env` against the real OS credential store.
#
# Unit tests use a mock store, so this is the only coverage of the backends the
# CLI ships with. On Linux, run it inside a D-Bus session with gnome-keyring:
#   dbus-run-session -- .github/scripts/ci/test-env-store.sh target/release/shk
set -euo pipefail

shk="$(realpath "${1:?usage: test-env-store.sh <path-to-shk>}")"

os="$(uname -s)"
if [[ "$os" == Linux ]]; then
  printf 'ci-only-passphrase\n' | gnome-keyring-daemon --unlock --components=secrets >/dev/null
  sleep 1
fi

project="$(mktemp -d)"
# Windows cannot remove the current directory.
trap 'cd / && rm -rf "$project"' EXIT
cd "$project"
git init -q .
"$shk" init --yes >/dev/null
printf 'SAMPLE_VALUE=placeholder\n' >plain.txt

"$shk" env encrypt plain.txt -o enc.txt >/dev/null
echo "ok: encrypt stores a generated key"

"$shk" env decrypt enc.txt -o back.txt >/dev/null
grep -q '^SAMPLE_VALUE=.*placeholder' back.txt
echo "ok: decrypt reads the stored key"

"$shk" env run -f enc.txt -- sh -c 'test "$SAMPLE_VALUE" = placeholder'
echo "ok: env run injects the decrypted value"

"$shk" env key list | grep -q 'DOTENV_PRIVATE_KEY'
echo "ok: key list shows the stored key"

if [[ "$os" == Darwin ]]; then
  security delete-generic-password -s security-harness-kit/env -a "$(pwd -P)::__index" >/dev/null
  "$shk" env key list >"$project/list.txt"
  grep -q 'no indexed private keys' "$project/list.txt"
  grep -q '  - DOTENV_PRIVATE_KEY' "$project/list.txt"
  echo "ok: key list shows a key that the index misses"
fi

"$shk" env key delete --all >/dev/null
if "$shk" env decrypt enc.txt -o back2.txt --force >/dev/null 2>"$project/err.txt"; then
  echo "FAIL: decrypt succeeded after the key was deleted" >&2
  exit 1
fi
if grep -q 'OS credential store' "$project/err.txt"; then
  echo "FAIL: a deleted key was reported as a store failure:" >&2
  cat "$project/err.txt" >&2
  exit 1
fi
echo "ok: a deleted key is reported as missing, not as a store failure"

if [[ "$os" == Linux ]]; then
  if DBUS_SESSION_BUS_ADDRESS="unix:path=$project/no-bus" "$shk" env decrypt enc.txt -o back3.txt --force >/dev/null 2>"$project/err.txt"; then
    echo "FAIL: decrypt succeeded without a Secret Service" >&2
    exit 1
  fi
  if ! grep -q 'OS credential store' "$project/err.txt"; then
    echo "FAIL: a missing Secret Service was not reported as a store failure:" >&2
    cat "$project/err.txt" >&2
    exit 1
  fi
  echo "ok: a missing Secret Service is reported as a store failure"
fi

echo "env store tests passed"
