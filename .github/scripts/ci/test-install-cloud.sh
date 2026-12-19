#!/usr/bin/env bash
# install-cloud.sh installs shk once, runs required follow-ups once, and pins
# the CI toolchain through ensure-cloud-toolchain.sh (including format checks).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
install_cloud="$ROOT/.cursor/install-cloud.sh"
install_shk="$ROOT/.cursor/install-shk.sh"
toolchain="$ROOT/.cursor/ensure-cloud-toolchain.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

pinned="$(sed -n 's/^SHK_VERSION="\${SHK_VERSION:-v\([^}]*\)}"$/\1/p' "$install_shk")"
[ -n "$pinned" ] || fail "could not read the pinned SHK_VERSION from $install_shk"

rust_version="$(sed -n 's/^rust-version = "\([0-9][0-9.]*\)".*/\1/p' "$ROOT/Cargo.toml" | head -n 1)"
[ -n "$rust_version" ] || fail "could not read rust-version from Cargo.toml"
pnpm_version="$(sed -n 's/^[[:space:]]*"packageManager": "pnpm@\([^"]*\)".*/\1/p' "$ROOT/apps/shk-desktop/package.json" | head -n 1)"
[ -n "$pnpm_version" ] || fail "could not read pnpm packageManager"

mkdir -p "$tmp/bin" "$tmp/brewbin"
cat >"$tmp/bin/shk" <<EOF
#!/bin/sh
printf '%s\n' "shk ${pinned}"
EOF
chmod +x "$tmp/bin/shk"

cat >"$tmp/deps.sh" <<'EOF'
#!/bin/sh
printf 'deps %s\n' "$1" >>"$ORDER"
EOF
cat >"$tmp/toolchain.sh" <<'EOF'
#!/bin/sh
printf 'toolchain %s\n' "$1" >>"$ORDER"
EOF
chmod +x "$tmp/deps.sh" "$tmp/toolchain.sh"

# --- Linux path: follow-ups run once; install-shk best-effort follow-ups skipped ---
ORDER="$tmp/order-linux"
: >"$ORDER"
export ORDER
set +e
stdout="$(
  PATH="$tmp/bin:$PATH" \
    SHK_CLI_UNMANAGED_INSTALL="$tmp/bin" \
    SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
    SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain.sh" \
    SHK_CLOUD_SKIP_COMPILE=1 \
    bash "$install_cloud" 2>"$tmp/stderr-linux"
)"
status=$?
set -e
[ "$status" -eq 0 ] || fail "Linux cloud install failed (exit $status): $(cat "$tmp/stderr-linux")"
printf '%s\n' "$stdout" | grep -qF "cloud install ready:" || fail "missing ready banner: $stdout"
grep -c '^deps desktop$' "$ORDER" | grep -qx 1 || fail "deps must run exactly once: $(cat "$ORDER")"
grep -c "^toolchain ${ROOT}$" "$ORDER" | grep -qx 1 || fail "toolchain must run exactly once: $(cat "$ORDER")"
echo "ok: Linux cloud install runs required follow-ups once"

# --- Idempotency: a second run still succeeds and still runs follow-ups once each ---
ORDER="$tmp/order-linux-2"
: >"$ORDER"
export ORDER
set +e
PATH="$tmp/bin:$PATH" \
  SHK_CLI_UNMANAGED_INSTALL="$tmp/bin" \
  SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
  SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain.sh" \
  SHK_CLOUD_SKIP_COMPILE=1 \
  bash "$install_cloud" >"$tmp/out-linux-2" 2>"$tmp/stderr-linux-2"
status=$?
set -e
[ "$status" -eq 0 ] || fail "second Linux cloud install failed (exit $status)"
grep -c '^deps desktop$' "$ORDER" | grep -qx 1 || fail "second run deps count: $(cat "$ORDER")"
grep -c "^toolchain ${ROOT}$" "$ORDER" | grep -qx 1 || fail "second run toolchain count: $(cat "$ORDER")"
echo "ok: Linux cloud install is idempotent"

# --- Darwin path: installs xz through brew when missing, then skips apt deps ---
cat >"$tmp/brewbin/uname" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-s" ]; then
  printf 'Darwin\n'
  exit 0
fi
if [ "${1:-}" = "-m" ]; then
  printf 'arm64\n'
  exit 0
fi
printf 'Darwin\n'
EOF
cat >"$tmp/brewbin/brew" <<'EOF'
#!/bin/sh
printf 'brew %s\n' "$*" >>"$ORDER"
case "$1" in
  shellenv)
    printf 'export PATH="%s:$PATH"\n' "$BREW_BIN"
    ;;
  list)
    # Pretend xz is not installed so install-cloud asks brew to install it.
    exit 1
    ;;
  install)
    if [ "$2" != "xz" ]; then
      echo "unexpected brew install: $*" >&2
      exit 1
    fi
    printf '%s\n' '#!/bin/sh' 'exit 0' >"$BREW_BIN/xz"
    chmod +x "$BREW_BIN/xz"
    ;;
  *)
    exit 0
    ;;
esac
EOF
chmod +x "$tmp/brewbin/uname" "$tmp/brewbin/brew"

ORDER="$tmp/order-darwin"
: >"$ORDER"
export ORDER
export BREW_BIN="$tmp/brewbin"
# Build a PATH without the host xz (/bin/xz and /usr/bin/xz on Linux CI).
core="$tmp/core"
mkdir -p "$core"
for tool in bash sh sed head grep cat chmod mkdir tr cut env mktemp rm id dirname; do
  src="$(command -v "$tool" || true)"
  [ -n "$src" ] || fail "missing host tool for Darwin PATH: $tool"
  ln -sf "$src" "$core/$tool"
done
darwin_path="$tmp/brewbin:$tmp/bin:$core"
printf '%s\n' '#!/bin/sh' 'exit 127' >"$tmp/brewbin/apt-get"
cat >"$tmp/bin/cargo" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
  printf 'cargo 1.94.1 (test)\n'
  exit 0
fi
exit 0
EOF
cat >"$tmp/bin/pnpm" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
  printf '%s\n' "${FAKE_PNPM_VERSION:-11.1.3}"
  exit 0
fi
exit 0
EOF
chmod +x "$tmp/bin/cargo" "$tmp/bin/pnpm" "$tmp/brewbin/apt-get"
rm -f "$tmp/brewbin/xz"
set +e
PATH="$darwin_path" \
  SHK_CLI_UNMANAGED_INSTALL="$tmp/bin" \
  SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
  SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain.sh" \
  SHK_CLOUD_SKIP_COMPILE=1 \
  bash "$install_cloud" >"$tmp/out-darwin" 2>"$tmp/stderr-darwin"
darwin_status=$?
set -e
[ "$darwin_status" -eq 0 ] || fail "Darwin cloud install failed (exit $darwin_status): $(cat "$tmp/stderr-darwin")"
grep -q 'brew install xz' "$ORDER" || fail "Darwin path did not brew install xz: $(cat "$ORDER")"
if grep -q '^deps ' "$ORDER"; then
  fail "Darwin path must not run Linux deps: $(cat "$ORDER")"
fi
grep -c "^toolchain ${ROOT}$" "$ORDER" | grep -qx 1 || fail "Darwin toolchain count: $(cat "$ORDER")"
[ -x "$tmp/brewbin/xz" ] || fail "brew install did not create xz"
echo "ok: Darwin cloud install installs xz via Homebrew and skips apt deps"

# --- ensure-cloud-toolchain validates rust-version / pnpm version formats ---
bad_root="$tmp/bad-root"
mkdir -p "$bad_root/apps/shk-desktop"
printf 'rust-version = "not-a-version"\n' >"$bad_root/Cargo.toml"
printf '{\n  "packageManager": "pnpm@11.1.3"\n}\n' >"$bad_root/apps/shk-desktop/package.json"
set +e
bash "$toolchain" "$bad_root" >"$tmp/bad-rust.out" 2>"$tmp/bad-rust.err"
bad_rust_status=$?
set -e
[ "$bad_rust_status" -ne 0 ] || fail "invalid rust-version should fail ensure-cloud-toolchain"
grep -q 'could not read rust-version' "$tmp/bad-rust.err" || fail "missing rust-version error: $(cat "$tmp/bad-rust.err")"

good_rust_bad_pnpm="$tmp/bad-pnpm"
mkdir -p "$good_rust_bad_pnpm/apps/shk-desktop"
printf 'rust-version = "%s"\n' "$rust_version" >"$good_rust_bad_pnpm/Cargo.toml"
printf '{\n  "packageManager": "pnpm@bad"\n}\n' >"$good_rust_bad_pnpm/apps/shk-desktop/package.json"
set +e
bash "$toolchain" "$good_rust_bad_pnpm" >"$tmp/bad-pnpm.out" 2>"$tmp/bad-pnpm.err"
bad_pnpm_status=$?
set -e
[ "$bad_pnpm_status" -ne 0 ] || fail "invalid pnpm version should fail ensure-cloud-toolchain"
grep -q 'could not read the pnpm packageManager' "$tmp/bad-pnpm.err" || fail "missing pnpm error: $(cat "$tmp/bad-pnpm.err")"
echo "ok: ensure-cloud-toolchain rejects invalid rust/pnpm versions"

# --- SHK_SKIP_CLOUD_FOLLOWUPS keeps install-shk from running follow-ups ---
ORDER="$tmp/order-skip"
: >"$ORDER"
export ORDER
set +e
SHK_CLI_UNMANAGED_INSTALL="$tmp/bin" \
  SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
  SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain.sh" \
  SHK_SKIP_CLOUD_FOLLOWUPS=1 \
  bash "$install_shk" >"$tmp/out-skip" 2>"$tmp/stderr-skip"
skip_status=$?
set -e
[ "$skip_status" -eq 0 ] || fail "SHK_SKIP_CLOUD_FOLLOWUPS install-shk failed"
[ ! -s "$ORDER" ] || fail "follow-ups ran despite SHK_SKIP_CLOUD_FOLLOWUPS: $(cat "$ORDER")"
echo "ok: SHK_SKIP_CLOUD_FOLLOWUPS skips install-shk follow-ups"

echo "install-cloud tests passed"
