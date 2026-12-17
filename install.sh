#!/usr/bin/env bash
set -euo pipefail
BASE=https://pns.vortexnodes.site
VERSION=1.0.0
fail() { printf '[PNS] ERROR: %s\n' "$*" >&2; exit 1; }
[[ ${EUID} -eq 0 ]] || fail "Run with sudo."
role="${1:-${PNS_DEFAULT_ROLE:-}}"
if [[ -z "$role" ]]; then
  printf '\nPNS | Para Network Service\n\n  1) Controller\n  2) Relay\n  3) Client agent\n  4) Update\n  5) Uninstall\n  0) Exit\n\n'
  [[ -r /dev/tty ]] || fail "Specify controller, relay, agent, update or uninstall."
  read -r -p 'Select an option: ' role </dev/tty
fi
case "$role" in
  1|controller) role=controller ;;
  2|relay) role=relay ;;
  3|agent|client) role=agent ;;
  4|update) role=update ;;
  5|uninstall) role=uninstall ;;
  0|exit) exit 0 ;;
  *) fail "Invalid installation mode." ;;
esac
if [[ $# -gt 0 ]]; then shift; fi
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail "Unsupported architecture." ;;
esac
for tool in curl sha256sum tar mktemp; do
  command -v "$tool" >/dev/null || fail "Missing dependency: $tool"
done
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
archive="pns-${VERSION}-linux-${arch}.tar.gz"
release="$BASE/releases/$VERSION"
printf '[PNS] Checking release %s (%s) ...\n' "$VERSION" "$arch"
curl --proto '=https' -fsS --retry 2 --connect-timeout 10 --max-time 30 "$release/$archive.sha256" -o "$tmp/checksum" || fail "No verified PNS release is published yet. No system changes made."
read -r expected _ < "$tmp/checksum"
[[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || fail "Invalid release checksum."
curl --proto '=https' -fsS --retry 2 --connect-timeout 10 --max-time 600 "$release/$archive" -o "$tmp/$archive" || fail "Release download failed."
printf '%s  %s\n' "$expected" "$tmp/$archive" | sha256sum -c - || fail "Release checksum mismatch."
mkdir "$tmp/package"
tar --extract --gzip --file "$tmp/$archive" --directory "$tmp/package" --no-same-owner --no-same-permissions
cd "$tmp/package"
[[ -f "installers/$role.sh" ]] || fail "Release does not contain the selected installer."
export PNS_VERSION="$VERSION" PNS_CONTROLLER_URL="$BASE"
bash "installers/$role.sh" "$@"
