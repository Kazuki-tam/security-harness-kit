#!/usr/bin/env bash
# Install the Linux packages required to build shk (cli) or the Tauri desktop
# app (desktop; a superset of cli).
set -euo pipefail

# Some ubuntu-26.04 GitHub-hosted runners boot with an empty
# /etc/apt/sources.list.d/ubuntu.sources (actions/runner-images#15501).
# `apt-get update` then refreshes only packages.microsoft.com, and Ubuntu
# packages such as libgtk-3-dev cannot be located. Restore the official
# Ubuntu archive when it is not configured, then update that source
# explicitly. Do not add third-party apt sources.

apt_etc() {
  printf '%s\n' "${SHK_APT_ETC:-/etc/apt}"
}

run_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    echo "root or sudo is required to run: $*" >&2
    exit 1
  fi
}

write_file() {
  local src="$1"
  local dest="$2"
  local dest_dir
  dest_dir="$(dirname "$dest")"
  if [ -w "$dest_dir" ] && { [ ! -e "$dest" ] || [ -w "$dest" ]; }; then
    cp "$src" "$dest"
    chmod 644 "$dest"
  else
    run_root cp "$src" "$dest"
    run_root chmod 644 "$dest"
  fi
}

# archive.ubuntu.com is amd64/i386. arm64 and the other ports architectures
# use ports.ubuntu.com, including mirrors such as *.ec2.ports.ubuntu.com.
# archive.ubuntu.com also matches azure.archive and ec2.archive mirrors.
ubuntu_archive_pattern='(archive|security|ports)\.ubuntu\.com|mirror\+file:'

ubuntu_archive_configured() {
  local etc="$1"
  local file
  for file in "$etc/sources.list.d/ubuntu.sources" "$etc/sources.list"; do
    [ -f "$file" ] || continue
    if grep -Eq "$ubuntu_archive_pattern" "$file"; then
      return 0
    fi
  done
  return 1
}

ubuntu_source_list() {
  local etc="$1"
  local file
  for file in "$etc/sources.list.d/ubuntu.sources" "$etc/sources.list"; do
    [ -f "$file" ] || continue
    if grep -Eq "$ubuntu_archive_pattern" "$file"; then
      printf '%s\n' "$file"
      return 0
    fi
  done
  return 1
}

apt_arch() {
  if [ -n "${SHK_APT_ARCH:-}" ]; then
    printf '%s\n' "$SHK_APT_ARCH"
    return 0
  fi
  if command -v dpkg >/dev/null 2>&1; then
    dpkg --print-architecture
    return 0
  fi
  case "$(uname -m)" in
    x86_64|amd64) printf 'amd64\n' ;;
    aarch64|arm64) printf 'arm64\n' ;;
    armv7l|armhf) printf 'armhf\n' ;;
    ppc64le) printf 'ppc64el\n' ;;
    riscv64) printf 'riscv64\n' ;;
    s390x) printf 's390x\n' ;;
    *)
      echo "cannot map $(uname -m) to a Debian architecture" >&2
      return 1
      ;;
  esac
}

# Prints the primary archive URI, then the security-pocket URI.
# amd64 and i386 use archive.ubuntu.com. Every other Ubuntu architecture is
# published on ports.ubuntu.com, including its security pocket.
ubuntu_archive_uris() {
  local arch="$1"
  case "$arch" in
    amd64|i386)
      printf '%s\n' "http://archive.ubuntu.com/ubuntu/" "http://security.ubuntu.com/ubuntu/"
      ;;
    arm64|armhf|ppc64el|riscv64|s390x)
      printf '%s\n' "http://ports.ubuntu.com/ubuntu-ports/" "http://ports.ubuntu.com/ubuntu-ports/"
      ;;
    *)
      echo "unsupported apt architecture for Ubuntu archive restore: ${arch}" >&2
      return 1
      ;;
  esac
}

restore_ubuntu_sources() {
  local dest="$1"
  local codename keyring tmp arch primary security
  if [ ! -r /etc/os-release ]; then
    echo "Ubuntu archive sources are missing and /etc/os-release is unreadable" >&2
    exit 1
  fi
  # shellcheck disable=SC1091
  codename="$(. /etc/os-release && printf '%s' "${VERSION_CODENAME:-}")"
  if [[ ! "$codename" =~ ^[a-z]+$ ]]; then
    echo "cannot determine Ubuntu codename for archive sources" >&2
    exit 1
  fi
  arch="$(apt_arch)"
  primary="$(ubuntu_archive_uris "$arch" | sed -n '1p')"
  security="$(ubuntu_archive_uris "$arch" | sed -n '2p')"
  if [ -z "$primary" ] || [ -z "$security" ]; then
    exit 1
  fi
  keyring="/usr/share/keyrings/ubuntu-archive-keyring.gpg"
  if [ ! -f "$keyring" ]; then
    echo "missing ${keyring}; refusing to add an unsigned Ubuntu archive" >&2
    exit 1
  fi
  tmp="$(mktemp)"
  cat >"$tmp" <<EOF
Types: deb
URIs: ${primary}
Suites: ${codename} ${codename}-updates ${codename}-backports
Components: main universe restricted multiverse
Signed-By: ${keyring}

Types: deb
URIs: ${security}
Suites: ${codename}-security
Components: main universe restricted multiverse
Signed-By: ${keyring}
EOF
  echo "Ubuntu archive sources are missing or empty; restoring official ${codename} ${arch} sources to ${dest}" >&2
  mkdir -p "$(dirname "$dest")"
  write_file "$tmp" "$dest"
  rm -f "$tmp"
}

# Prints the apt source list that names the Ubuntu archive.
ensure_ubuntu_archive() {
  local etc
  etc="$(apt_etc)"
  if ubuntu_archive_configured "$etc"; then
    ubuntu_source_list "$etc"
    return 0
  fi
  local dest="${etc}/sources.list.d/ubuntu.sources"
  restore_ubuntu_sources "$dest"
  printf '%s\n' "$dest"
}

# Returns 0 when apt-get update output contacted an Ubuntu archive.
ubuntu_archive_refreshed() {
  local log="$1"
  grep -Eq '(archive|security|ports)\.ubuntu\.com' "$log"
}

main() {
  local mode="${1:?usage: install-linux-deps.sh cli|desktop}"
  case "$mode" in
    cli|desktop) ;;
    *)
      echo "usage: install-linux-deps.sh cli|desktop" >&2
      exit 2
      ;;
  esac

  local packages=(libdbus-1-dev libgtk-3-dev libwebkit2gtk-4.1-dev pkg-config)
  if [[ "$mode" == "desktop" ]]; then
    packages+=(
      libappindicator3-dev
      librsvg2-dev
      patchelf
    )
  fi

  local list log update_status
  list="$(ensure_ubuntu_archive)"
  log="$(mktemp)"
  # Scope the update to the Ubuntu source list. Dir::Etc::sourceparts=-
  # ignores other lists, including packages.microsoft.com, so an empty
  # ubuntu.sources cannot leave the update looking only at Microsoft, and a
  # Microsoft failure cannot block the archive refresh.
  update_status=0
  run_root env DEBIAN_FRONTEND=noninteractive apt-get update \
    -o "Dir::Etc::sourcelist=${list}" \
    -o Dir::Etc::sourceparts=- \
    -o APT::Get::List-Cleanup=0 \
    >"$log" 2>&1 || update_status=$?
  if [ "$update_status" -ne 0 ] || ! ubuntu_archive_refreshed "$log"; then
    echo "apt-get update did not refresh an Ubuntu archive (${list})" >&2
    cat "$log" >&2
    rm -f "$log"
    exit 1
  fi
  rm -f "$log"
  # --force-confdef/--force-confold keeps an existing conffile (the Cloud
  # Agent image ships a local /etc/fuse.conf). Without them dpkg stops at
  # an interactive conffile prompt and the install fails.
  run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y \
    -o "Dir::Etc::sourcelist=${list}" \
    -o Dir::Etc::sourceparts=- \
    -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold \
    "${packages[@]}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
