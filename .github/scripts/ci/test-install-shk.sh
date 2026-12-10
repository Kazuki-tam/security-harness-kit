#!/usr/bin/env bash
# shk is installed before desktop packages, and a desktop-package failure does
# not fail the Cloud Agent install (fail-closed hooks need shk on PATH).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
install_shk="$ROOT/.cursor/install-shk.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Follow the release pinned in install-shk.sh so bumping the pin does not
# break this test.
pinned="$(sed -n 's/^SHK_VERSION="\${SHK_VERSION:-v\([^}]*\)}"$/\1/p' "$install_shk")"
[ -n "$pinned" ] || fail "could not read the pinned SHK_VERSION from $install_shk"

mkdir -p "$tmp/bin"
cat >"$tmp/bin/shk" <<EOF
#!/bin/sh
printf '%s\n' "shk ${pinned}"
EOF
chmod +x "$tmp/bin/shk"

cat >"$tmp/deps.sh" <<'EOF'
#!/bin/sh
printf 'deps %s\n' "$1" >>"$ORDER"
exit 1
EOF
cat >"$tmp/toolchain.sh" <<'EOF'
#!/bin/sh
printf 'toolchain\n' >>"$ORDER"
exit 1
EOF
chmod +x "$tmp/deps.sh" "$tmp/toolchain.sh"

ORDER="$tmp/order"
export ORDER
set +e
stdout="$(
  SHK_CLI_UNMANAGED_INSTALL="$tmp/bin" \
    SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
    SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain.sh" \
    bash "$install_shk" 2>"$tmp/stderr"
)"
status=$?
set -e
[ "$status" -eq 0 ] || fail "desktop package failure must not fail shk install (exit $status)"
printf '%s\n' "$stdout" | grep -qF "shk already present: shk ${pinned}" || fail "shk was not reported present first: $stdout"
grep -q 'shk stays on PATH' "$tmp/stderr" || fail "missing warning on stderr: $(cat "$tmp/stderr")"
grep -q '^deps desktop$' "$ORDER" || fail "deps script was not run with desktop: $(cat "$ORDER" 2>/dev/null || true)"
if [ -d /usr/local/rustup ]; then
  grep -q '^toolchain$' "$ORDER" || fail "toolchain pin was not attempted"
  # deps is recorded before toolchain.
  deps_line="$(grep -n '^deps desktop$' "$ORDER" | head -n 1 | cut -d: -f1)"
  tool_line="$(grep -n '^toolchain$' "$ORDER" | head -n 1 | cut -d: -f1)"
  [ "$deps_line" -lt "$tool_line" ] || fail "toolchain ran before desktop deps"
fi
echo "ok: shk stays installed when desktop packages fail"

# A failed shk download must fail the script and must not run desktop setup.
ORDER="$tmp/download-order"
export ORDER
mkdir -p "$tmp/stub" "$tmp/empty"
cat >"$tmp/stub/curl" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod +x "$tmp/stub/curl"
set +e
PATH="$tmp/stub:$PATH" \
  SHK_CLI_UNMANAGED_INSTALL="$tmp/empty" \
  SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
  SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain.sh" \
  bash "$install_shk" >"$tmp/download.out" 2>"$tmp/download.err"
download_status=$?
set -e
[ "$download_status" -ne 0 ] || fail "a failed shk download exited 0"
[ ! -s "$ORDER" ] || fail "desktop setup ran even though shk was not installed: $(cat "$ORDER")"
echo "ok: shk download failure stops before desktop setup"

echo "install-shk tests passed"
