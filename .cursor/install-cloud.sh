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
    brew install xz
  fi
fi

bash "$root/.cursor/install-shk.sh"

if [ "$(uname -s)" = "Linux" ] && command -v apt-get >/dev/null 2>&1; then
  bash "$root/.github/scripts/ci/install-linux-deps.sh" desktop
fi

if [ -d /usr/local/rustup ]; then
  bash "$root/.cursor/ensure-cloud-toolchain.sh" "$root"
else
  rust_version="$(sed -n 's/^rust-version = "\([0-9][0-9.]*\)".*/\1/p' Cargo.toml | head -n 1)"
  if [ -z "$rust_version" ]; then
    echo "could not read rust-version from Cargo.toml" >&2
    exit 1
  fi
  case "$(rustc --version 2>/dev/null || true)" in
    "rustc ${rust_version}"*) ;;
    *)
      if ! command -v rustup >/dev/null 2>&1; then
        echo "rustc $(rustc --version 2>/dev/null || echo missing) does not match rust-version ${rust_version}" >&2
        exit 1
      fi
      rustup toolchain install "$rust_version" --profile minimal --component rustfmt,clippy
      rustup default "$rust_version"
      ;;
  esac

  pnpm_version="$(sed -n 's/^[[:space:]]*"packageManager": "pnpm@\([^"]*\)".*/\1/p' apps/shk-desktop/package.json | head -n 1)"
  if [ -z "$pnpm_version" ]; then
    echo "could not read the pnpm packageManager from apps/shk-desktop/package.json" >&2
    exit 1
  fi
  if ! command -v pnpm >/dev/null 2>&1 || [ "$(pnpm --version)" != "$pnpm_version" ]; then
    if ! command -v corepack >/dev/null 2>&1; then
      echo "pnpm ${pnpm_version} is required and corepack is not on PATH" >&2
      exit 1
    fi
    export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
    corepack enable
    corepack prepare "pnpm@${pnpm_version}" --activate
  fi
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo is required to develop this repository" >&2
  exit 1
fi
if ! command -v pnpm >/dev/null 2>&1; then
  echo "pnpm is required to develop the desktop app" >&2
  exit 1
fi

cargo fetch --locked
cargo build -p shk-cli --locked

(
  cd "$root/apps/shk-desktop"
  pnpm install --frozen-lockfile
)

echo "cloud install ready: $(cargo --version); pnpm $(pnpm --version); $(shk --version)"
