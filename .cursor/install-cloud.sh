#!/usr/bin/env bash
# Prepare a Cloud Agent VM so agents can build and test this repository.
# shk is installed first: fail-closed hooks block Shell/Read when it is missing.
# Works on the Linux image and on Grok Build's macOS image (bash 3.2).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Login shells on the macOS image are zsh, and install scripts do not read
# ~/.zprofile. Put Homebrew, Cargo, and the shk install directory on PATH here.
shk_bin_dir="${SHK_CLI_UNMANAGED_INSTALL:-/usr/local/bin}"
use_tool_paths() {
  if [ -x /opt/homebrew/bin/brew ]; then
    eval "$(/opt/homebrew/bin/brew shellenv)"
  elif [ -x /usr/local/bin/brew ]; then
    eval "$(/usr/local/bin/brew shellenv)"
  elif command -v brew >/dev/null 2>&1; then
    eval "$(brew shellenv)"
  fi
  export PATH="${shk_bin_dir}:${HOME}/.cargo/bin:${PATH}"
}
use_tool_paths

# The shk release archive is .tar.xz, and the macOS image has no xz by default.
if [ "$(uname -s)" = "Darwin" ] && ! command -v xz >/dev/null 2>&1; then
  if ! command -v brew >/dev/null 2>&1; then
    echo "xz is required to unpack the shk release archive, and Homebrew is not available to install it" >&2
    exit 1
  fi
  # A keg that is installed but not on PATH only needs the PATH refresh.
  if ! brew list --formula xz >/dev/null 2>&1; then
    brew install xz
  fi
  use_tool_paths
  if ! command -v xz >/dev/null 2>&1; then
    echo "xz is still not on PATH after the Homebrew install" >&2
    exit 1
  fi
fi

# install-shk.sh also offers best-effort desktop/toolchain follow-ups. Skip
# those here so this script runs each required follow-up exactly once.
SHK_SKIP_CLOUD_FOLLOWUPS=1 bash "$root/.cursor/install-shk.sh"

if [ "$(uname -s)" = "Linux" ] && command -v apt-get >/dev/null 2>&1; then
  deps="${SHK_LINUX_DEPS_SCRIPT:-${root}/.github/scripts/ci/install-linux-deps.sh}"
  bash "$deps" desktop
fi

toolchain="${SHK_TOOLCHAIN_SCRIPT:-${root}/.cursor/ensure-cloud-toolchain.sh}"
bash "$toolchain" "$root"

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo is required to develop this repository" >&2
  exit 1
fi
if ! command -v pnpm >/dev/null 2>&1; then
  echo "pnpm is required to develop the desktop app" >&2
  exit 1
fi

if [ "${SHK_CLOUD_SKIP_COMPILE:-0}" != "1" ]; then
  cargo fetch --locked
  cargo build -p shk-cli --locked

  (
    cd "$root/apps/shk-desktop"
    pnpm install --frozen-lockfile
  )
fi

echo "cloud install ready: $(cargo --version); pnpm $(pnpm --version); $(shk --version)"
