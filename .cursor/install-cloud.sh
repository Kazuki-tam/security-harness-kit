#!/usr/bin/env bash
# Prepare a Cloud Agent VM so agents can build and test this repository.
# shk is installed first: fail-closed hooks block Shell/Read when it is missing.
# Works on the Linux image and on Grok Build's macOS image (bash 3.2).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Login shells on the macOS image are zsh, and install scripts do not read
# ~/.zprofile. Put Homebrew, Cargo, and /usr/local/bin on PATH here.
if [ -x /opt/homebrew/bin/brew ]; then
  eval "$(/opt/homebrew/bin/brew shellenv)"
elif [ -x /usr/local/bin/brew ]; then
  eval "$(/usr/local/bin/brew shellenv)"
fi
export PATH="/usr/local/bin:${HOME}/.cargo/bin:${PATH}"

if [ "$(uname -s)" = "Darwin" ]; then
  if ! command -v xz >/dev/null 2>&1; then
    if ! command -v brew >/dev/null 2>&1; then
      echo "xz is required to unpack the shk release archive" >&2
      exit 1
    fi
    # brew install is not a no-op when the formula is already present; skip
    # the install when Homebrew already has xz, then refresh PATH.
    if ! brew list --formula xz >/dev/null 2>&1; then
      brew install xz
    fi
    eval "$(brew shellenv)"
    export PATH="/usr/local/bin:${HOME}/.cargo/bin:${PATH}"
    if ! command -v xz >/dev/null 2>&1; then
      echo "xz is still not on PATH after Homebrew install" >&2
      exit 1
    fi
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
