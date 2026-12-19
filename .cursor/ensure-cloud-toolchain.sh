#!/usr/bin/env bash
# Pin the Cloud Agent toolchain to the versions CI uses.
# Rust comes from rustup when available (no rustup-init, no curl|sh).
# pnpm comes from the desktop packageManager field via corepack.
# Works on the Linux image rustup and on Grok Build's macOS image (bash 3.2).
set -euo pipefail

root="${1:?usage: ensure-cloud-toolchain.sh <repo-root>}"
cd "$root"

rust_version="$(sed -n 's/^rust-version = "\([0-9][0-9.]*\)".*/\1/p' Cargo.toml | head -n 1)"
if [[ ! "$rust_version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
  echo "could not read rust-version from Cargo.toml" >&2
  exit 1
fi

if command -v rustup >/dev/null 2>&1; then
  rustup toolchain install "$rust_version" --profile minimal --component rustfmt,clippy
  rustup default "$rust_version"
else
  case "$(rustc --version 2>/dev/null || true)" in
    "rustc ${rust_version}"*) ;;
    *)
      echo "rustup is not on PATH and rustc does not match rust-version ${rust_version}" >&2
      exit 1
      ;;
  esac
fi

case "$(rustc --version)" in
  "rustc ${rust_version}"*) ;;
  *)
    echo "rustc '$(rustc --version)' does not match rust-version ${rust_version}" >&2
    exit 1
    ;;
esac

if ! rustfmt --version >/dev/null 2>&1; then
  echo "rustfmt is missing for rust-version ${rust_version}" >&2
  exit 1
fi
if ! cargo clippy -V >/dev/null 2>&1; then
  echo "clippy is missing for rust-version ${rust_version}" >&2
  exit 1
fi

pnpm_version="$(sed -n 's/^[[:space:]]*"packageManager": "pnpm@\([^"]*\)".*/\1/p' apps/shk-desktop/package.json | head -n 1)"
if [[ ! "$pnpm_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]]; then
  echo "could not read the pnpm packageManager from apps/shk-desktop/package.json" >&2
  exit 1
fi
if ! command -v corepack >/dev/null 2>&1; then
  echo "corepack is not on PATH; refusing to install pnpm from an unpinned script" >&2
  exit 1
fi

export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
corepack enable
corepack prepare "pnpm@${pnpm_version}" --activate
have="$(pnpm --version)"
if [ "$have" != "$pnpm_version" ]; then
  echo "pnpm ${have} is active; expected ${pnpm_version}" >&2
  exit 1
fi

echo "toolchain: $(rustc --version); pnpm ${have}"
