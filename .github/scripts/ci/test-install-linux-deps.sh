#!/usr/bin/env bash
# Restore behavior for an empty ubuntu.sources, without touching the system apt config.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
script="$ROOT/.github/scripts/ci/install-linux-deps.sh"
# shellcheck source=/dev/null
source "$script"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Empty Ubuntu source plus a third-party list: restore the official archive
# and leave the third-party list untouched.
mkdir -p "$tmp/broken/sources.list.d"
: >"$tmp/broken/sources.list.d/ubuntu.sources"
printf 'deb [arch=amd64] https://packages.microsoft.com/ubuntu/26.04/prod noble main\n' \
  >"$tmp/broken/sources.list.d/microsoft.list"
cp "$tmp/broken/sources.list.d/microsoft.list" "$tmp/microsoft.before"

SHK_APT_ETC="$tmp/broken" list="$(ensure_ubuntu_archive)"
[ "$list" = "$tmp/broken/sources.list.d/ubuntu.sources" ] || fail "restored list path: $list"
grep -q 'http://archive.ubuntu.com/ubuntu/' "$list" || fail "archive URI missing"
grep -q 'http://security.ubuntu.com/ubuntu/' "$list" || fail "security URI missing"
# shellcheck disable=SC1091
codename="$(. /etc/os-release && printf '%s' "$VERSION_CODENAME")"
grep -q "Suites: ${codename} ${codename}-updates ${codename}-backports" "$list" || fail "suites"
grep -q "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg" "$list" || fail "keyring"
grep -q 'packages.microsoft.com' "$list" && fail "restored source must not add a third-party repo"
cmp -s "$tmp/microsoft.before" "$tmp/broken/sources.list.d/microsoft.list" || fail "third-party list changed"
before="$(cksum "$list")"
SHK_APT_ETC="$tmp/broken" again="$(ensure_ubuntu_archive)"
[ "$again" = "$list" ] || fail "second ensure changed the path"
[ "$(cksum "$list")" = "$before" ] || fail "second ensure rewrote a healthy source"
echo "ok: restores an empty ubuntu.sources from the official archive"

# A configured archive is left as-is, including a mirror+file URI.
mkdir -p "$tmp/healthy/sources.list.d"
printf 'Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\nSuites: noble noble-updates\nComponents: main\n' \
  >"$tmp/healthy/sources.list.d/ubuntu.sources"
cp "$tmp/healthy/sources.list.d/ubuntu.sources" "$tmp/healthy.before"
SHK_APT_ETC="$tmp/healthy" healthy="$(ensure_ubuntu_archive)"
[ "$healthy" = "$tmp/healthy/sources.list.d/ubuntu.sources" ] || fail "healthy path: $healthy"
cmp -s "$tmp/healthy.before" "$healthy" || fail "healthy ubuntu.sources was rewritten"
echo "ok: leaves a configured Ubuntu archive untouched"

printf 'Hit:1 https://packages.microsoft.com/ubuntu/26.04/prod noble InRelease\n' >"$tmp/microsoft-only.log"
if ubuntu_archive_refreshed "$tmp/microsoft-only.log"; then
  fail "microsoft-only update was accepted"
fi
echo "ok: rejects an update that only refreshed packages.microsoft.com"

printf 'Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nHit:2 https://packages.microsoft.com/ubuntu/26.04/prod noble InRelease\n' \
  >"$tmp/both.log"
ubuntu_archive_refreshed "$tmp/both.log" || fail "archive update was rejected"
printf 'Get:1 http://us-east-2.ec2.archive.ubuntu.com/ubuntu resolute InRelease [1 B]\n' >"$tmp/ec2.log"
ubuntu_archive_refreshed "$tmp/ec2.log" || fail "ec2 mirror update was rejected"
echo "ok: accepts an update that refreshed the Ubuntu archive"

echo "install-linux-deps source tests passed"
