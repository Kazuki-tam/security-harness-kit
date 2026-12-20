#!/usr/bin/env bash
# install-cloud.sh installs shk once, runs required follow-ups once, and pins
# the CI toolchain through ensure-cloud-toolchain.sh (including format checks).
# This suite is hermetic: install-cloud / ensure-cloud-toolchain invocations never
# rely on host cargo, pnpm, rustup, rustc, rustfmt, or clippy.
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

# Minimal host utilities only (no package managers / Rust toolchain).
core="$tmp/core"
mkdir -p "$core" "$tmp/bin" "$tmp/brewbin" "$tmp/home/.cargo/bin"
for tool in bash sh sed head grep cat chmod mkdir tr cut env mktemp rm id dirname uname ln printf cp; do
  src="$(command -v "$tool" || true)"
  [ -n "$src" ] || fail "missing host tool for hermetic PATH: $tool"
  ln -sf "$src" "$core/$tool"
done

# Stubs used by every install-cloud / ensure-cloud-toolchain invocation.
cat >"$tmp/bin/shk" <<EOF
#!/bin/sh
printf '%s\n' "shk ${pinned}"
EOF

cat >"$tmp/bin/cargo" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  printf 'cargo ${rust_version} (test)\n'
  exit 0
fi
if [ "\${1:-}" = "clippy" ] && [ "\${2:-}" = "-V" ]; then
  printf 'clippy ${rust_version} (test)\n'
  exit 0
fi
exit 0
EOF

cat >"$tmp/bin/pnpm" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  printf '%s\n' "${pnpm_version}"
  exit 0
fi
exit 0
EOF

cat >"$tmp/bin/rustc" <<EOF
#!/bin/sh
printf 'rustc ${rust_version} (test)\n'
EOF

cat >"$tmp/bin/rustup" <<'EOF'
#!/bin/sh
exit 0
EOF

cat >"$tmp/bin/rustfmt" <<'EOF'
#!/bin/sh
printf 'rustfmt 1.0.0-test\n'
EOF

# install-cloud prepends the shk install directory (SHK_CLI_UNMANAGED_INSTALL,
# $tmp/bin here) and $HOME/.cargo/bin, so the stubs stay ahead of host tools.
for stub in shk cargo pnpm rustc rustup rustfmt; do
  cp "$tmp/bin/$stub" "$tmp/home/.cargo/bin/$stub"
  chmod +x "$tmp/bin/$stub" "$tmp/home/.cargo/bin/$stub"
done

# Present so the Linux branch runs SHK_LINUX_DEPS_SCRIPT exactly once.
cat >"$tmp/bin/apt-get" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$tmp/bin/apt-get"

cat >"$tmp/deps.sh" <<'EOF'
#!/bin/sh
printf 'deps %s\n' "$1" >>"$ORDER"
EOF
cat >"$tmp/toolchain.sh" <<'EOF'
#!/bin/sh
printf 'toolchain %s\n' "$1" >>"$ORDER"
EOF
chmod +x "$tmp/deps.sh" "$tmp/toolchain.sh"

# Linux cases report Linux even when the suite itself runs on a macOS host.
mkdir -p "$tmp/linuxbin"
printf '%s\n' '#!/bin/sh' 'case "${1:-}" in' "  -m) printf 'x86_64\\n' ;;" "  *) printf 'Linux\\n' ;;" 'esac' >"$tmp/linuxbin/uname"
chmod +x "$tmp/linuxbin/uname"

# PATH for Linux / ensure-cloud-toolchain / install-shk cases: stubs + core only.
hermetic_path="$tmp/linuxbin:$tmp/bin:$core"
export HOME="$tmp/home"

run_cloud() {
  ORDER="$1"
  : >"$ORDER"
  export ORDER
  PATH="$hermetic_path" \
    HOME="$tmp/home" \
    SHK_CLI_UNMANAGED_INSTALL="$tmp/bin" \
    SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
    SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain.sh" \
    SHK_CLOUD_SKIP_COMPILE=1 \
    bash "$install_cloud"
}

# --- Linux path: follow-ups run once; install-shk best-effort follow-ups skipped ---
ORDER="$tmp/order-linux"
set +e
stdout="$(run_cloud "$ORDER" 2>"$tmp/stderr-linux")"
status=$?
set -e
[ "$status" -eq 0 ] || fail "Linux cloud install failed (exit $status): $(cat "$tmp/stderr-linux")"
printf '%s\n' "$stdout" | grep -qF "cloud install ready:" || fail "missing ready banner: $stdout"
grep -c '^deps desktop$' "$ORDER" | grep -qx 1 || fail "deps must run exactly once: $(cat "$ORDER")"
grep -c "^toolchain ${ROOT}$" "$ORDER" | grep -qx 1 || fail "toolchain must run exactly once: $(cat "$ORDER")"
echo "ok: Linux cloud install runs required follow-ups once"

# --- Idempotency: a second run still succeeds and still runs follow-ups once each ---
ORDER="$tmp/order-linux-2"
set +e
run_cloud "$ORDER" >"$tmp/out-linux-2" 2>"$tmp/stderr-linux-2"
status=$?
set -e
[ "$status" -eq 0 ] || fail "second Linux cloud install failed (exit $status): $(cat "$tmp/stderr-linux-2")"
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

# Hide host apt-get; Darwin uname must win over core/uname.
printf '%s\n' '#!/bin/sh' 'exit 127' >"$tmp/brewbin/apt-get"
chmod +x "$tmp/brewbin/apt-get"
rm -f "$tmp/brewbin/xz"

ORDER="$tmp/order-darwin"
: >"$ORDER"
export ORDER
export BREW_BIN="$tmp/brewbin"
darwin_path="$tmp/brewbin:$tmp/bin:$core"
set +e
PATH="$darwin_path" \
  HOME="$tmp/home" \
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
printf '{\n  "packageManager": "pnpm@%s"\n}\n' "$pnpm_version" >"$bad_root/apps/shk-desktop/package.json"
set +e
PATH="$hermetic_path" HOME="$tmp/home" \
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
PATH="$hermetic_path" HOME="$tmp/home" \
  bash "$toolchain" "$good_rust_bad_pnpm" >"$tmp/bad-pnpm.out" 2>"$tmp/bad-pnpm.err"
bad_pnpm_status=$?
set -e
[ "$bad_pnpm_status" -ne 0 ] || fail "invalid pnpm version should fail ensure-cloud-toolchain"
grep -q 'could not read the pnpm packageManager' "$tmp/bad-pnpm.err" || fail "missing pnpm error: $(cat "$tmp/bad-pnpm.err")"
echo "ok: ensure-cloud-toolchain rejects invalid rust/pnpm versions"

# --- ensure-cloud-toolchain pins through rustup/corepack, or accepts an exact match ---
good_root="$tmp/good-root"
mkdir -p "$good_root/apps/shk-desktop" "$tmp/empty-home"
printf 'rust-version = "%s"\n' "$rust_version" >"$good_root/Cargo.toml"
printf '{\n  "packageManager": "pnpm@%s"\n}\n' "$pnpm_version" >"$good_root/apps/shk-desktop/package.json"

# Write a one-line /bin/sh stub.
stub() {
  printf '%s\n' '#!/bin/sh' "$2" >"$1"
  chmod +x "$1"
}

# Build a tool directory from the named base stubs only, so a case can leave
# one out or replace it.
tool_dir() {
  local dir="$tmp/tools-$1"
  shift
  mkdir -p "$dir"
  local name
  for name in "$@"; do
    cp "$tmp/bin/$name" "$dir/$name"
    chmod +x "$dir/$name"
  done
  toolchain_dir="$dir"
}

run_toolchain() {
  local name="$1"
  ORDER="$tmp/order-$name"
  : >"$ORDER"
  export ORDER
  set +e
  PATH="$toolchain_dir:$core" HOME="$tmp/empty-home" \
    bash "$toolchain" "$good_root" >"$tmp/$name.out" 2>"$tmp/$name.err"
  toolchain_status=$?
  set -e
}

tool_dir managed cargo pnpm rustc rustfmt
stub "$toolchain_dir/rustup" 'printf "rustup %s\n" "$*" >>"$ORDER"'
stub "$toolchain_dir/corepack" 'printf "corepack %s\n" "$*" >>"$ORDER"'
run_toolchain managed
[ "$toolchain_status" -eq 0 ] || fail "toolchain pin with rustup and corepack failed: $(cat "$tmp/managed.err")"
grep -qx "rustup toolchain install ${rust_version} --profile minimal --component rustfmt,clippy" "$ORDER" ||
  fail "rustup did not install the pinned toolchain: $(cat "$ORDER")"
grep -qx "rustup default ${rust_version}" "$ORDER" || fail "rustup did not select the pinned toolchain: $(cat "$ORDER")"
grep -qx "corepack prepare pnpm@${pnpm_version} --activate" "$ORDER" || fail "corepack did not pin pnpm: $(cat "$ORDER")"
grep -qF "toolchain: rustc ${rust_version}" "$tmp/managed.out" || fail "missing toolchain banner: $(cat "$tmp/managed.out")"

tool_dir fixed cargo pnpm rustc rustfmt
run_toolchain fixed
[ "$toolchain_status" -eq 0 ] || fail "matching rustc and pnpm without rustup/corepack must pass: $(cat "$tmp/fixed.err")"
echo "ok: ensure-cloud-toolchain pins with rustup/corepack and accepts an exact match without them"

tool_dir old-rustc cargo pnpm rustfmt
stub "$toolchain_dir/rustc" 'printf "rustc 1.0.0 (test)\n"'
run_toolchain old-rustc
[ "$toolchain_status" -ne 0 ] || fail "a rustc that differs from rust-version must fail without rustup"
grep -q "does not match rust-version ${rust_version}" "$tmp/old-rustc.err" || fail "missing rustc mismatch error: $(cat "$tmp/old-rustc.err")"

tool_dir no-rustfmt cargo pnpm rustc
run_toolchain no-rustfmt
[ "$toolchain_status" -ne 0 ] || fail "missing rustfmt must fail"
grep -q 'rustfmt is missing' "$tmp/no-rustfmt.err" || fail "missing rustfmt error: $(cat "$tmp/no-rustfmt.err")"

tool_dir no-clippy pnpm rustc rustfmt
stub "$toolchain_dir/cargo" 'exit 101'
run_toolchain no-clippy
[ "$toolchain_status" -ne 0 ] || fail "missing clippy must fail"
grep -q 'clippy is missing' "$tmp/no-clippy.err" || fail "missing clippy error: $(cat "$tmp/no-clippy.err")"

tool_dir old-pnpm cargo rustc rustfmt
stub "$toolchain_dir/pnpm" 'printf "1.0.0\n"'
run_toolchain old-pnpm
[ "$toolchain_status" -ne 0 ] || fail "a pnpm that differs from packageManager must fail without corepack"
grep -q "expected ${pnpm_version}" "$tmp/old-pnpm.err" || fail "missing pnpm mismatch error: $(cat "$tmp/old-pnpm.err")"

tool_dir no-pnpm cargo rustc rustfmt
run_toolchain no-pnpm
[ "$toolchain_status" -ne 0 ] || fail "missing pnpm and corepack must fail"
grep -q "pnpm 'not found'" "$tmp/no-pnpm.err" || fail "missing pnpm-not-found error: $(cat "$tmp/no-pnpm.err")"
echo "ok: ensure-cloud-toolchain rejects a wrong or incomplete toolchain"

# --- A required follow-up failure fails install-cloud, after shk is in place ---
stub "$tmp/toolchain-fail.sh" 'exit 1'
ORDER="$tmp/order-required"
: >"$ORDER"
export ORDER
set +e
PATH="$hermetic_path" \
  HOME="$tmp/home" \
  SHK_CLI_UNMANAGED_INSTALL="$tmp/bin" \
  SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
  SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain-fail.sh" \
  SHK_CLOUD_SKIP_COMPILE=1 \
  bash "$install_cloud" >"$tmp/out-required" 2>"$tmp/stderr-required"
required_status=$?
set -e
[ "$required_status" -ne 0 ] || fail "a failing toolchain pin must fail install-cloud"
grep -qF "shk already present: shk ${pinned}" "$tmp/out-required" ||
  fail "shk was not handled before the failing follow-up: $(cat "$tmp/out-required")"
if grep -qF "cloud install ready:" "$tmp/out-required"; then
  fail "ready banner printed despite a failing follow-up"
fi
echo "ok: a failing required follow-up fails install-cloud after shk is installed"

# --- SHK_SKIP_CLOUD_FOLLOWUPS keeps install-shk from running follow-ups ---
ORDER="$tmp/order-skip"
: >"$ORDER"
export ORDER
set +e
PATH="$hermetic_path" \
  HOME="$tmp/home" \
  SHK_CLI_UNMANAGED_INSTALL="$tmp/bin" \
  SHK_LINUX_DEPS_SCRIPT="$tmp/deps.sh" \
  SHK_TOOLCHAIN_SCRIPT="$tmp/toolchain.sh" \
  SHK_SKIP_CLOUD_FOLLOWUPS=1 \
  bash "$install_shk" >"$tmp/out-skip" 2>"$tmp/stderr-skip"
skip_status=$?
set -e
[ "$skip_status" -eq 0 ] || fail "SHK_SKIP_CLOUD_FOLLOWUPS install-shk failed: $(cat "$tmp/stderr-skip")"
[ ! -s "$ORDER" ] || fail "follow-ups ran despite SHK_SKIP_CLOUD_FOLLOWUPS: $(cat "$ORDER")"
echo "ok: SHK_SKIP_CLOUD_FOLLOWUPS skips install-shk follow-ups"

echo "install-cloud tests passed"
