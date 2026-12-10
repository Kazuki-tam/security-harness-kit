#!/usr/bin/env bash
# Pin the Cloud Agent image toolchain to the versions CI uses.
# Rust comes from the image's rustup (no rustup-init, no curl|sh).
# pnpm comes from the desktop packageManager field via corepack.
set -euo pipefail

root="${1:?usage: ensure-cloud-toolchain.sh <repo-root>}"
cd "$root"

if [ ! -d /usr/local/rustup ]; then
  echo "skipping toolchain pin: /usr/local/rustup is not the image rustup" >&2
  exit 0
fi

rust_version="$(sed -n 's/^rust-version = "\([0-9][0-9.]*\)".*/\1/p' Cargo.toml | head -n 1)"
if [[ ! "$rust_version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
  echo "could not read rust-version from Cargo.toml" >&2
  exit 1
fi
if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup is not on PATH; refusing to install Rust with curl|sh" >&2
  exit 1
fi

rustup toolchain install "$rust_version" --profile minimal --component rustfmt,clippy
rustup default "$rust_version"

case "$(rustc --version)" in
  "rustc ${rust_version}"*) ;;
  *)
    echo "rustc '$(rustc --version)' does not match rust-version ${rust_version}" >&2
    exit 1
    ;;
esac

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
