#!/usr/bin/env bash
set -euo pipefail

# PNS — Para Network Service · Safe Binary Updater
# Version: 1.0.0
# Author: ItzMePara

PNS_VERSION="${PNS_VERSION:-1.0.0}"
PNS_CONTROLLER_URL="${PNS_CONTROLLER_URL:-__PNS_CONTROLLER_URL__}"
if [[ "${PNS_CONTROLLER_URL}" == "__PNS_CONTROLLER_URL__" && -f /etc/pns/controller.url ]]; then
  PNS_CONTROLLER_URL="$(tr -d '[:space:]' < /etc/pns/controller.url)"
fi
PNS_DIST_URL="${PNS_DIST_URL:-${PNS_CONTROLLER_URL}/releases/${PNS_VERSION}}"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

step() { echo -e "${CYAN}[PNS]${NC} ${BOLD}$1${NC}"; }
ok()   { echo -e "${GREEN}[OK]${NC}  $1"; }
fail() { echo -e "${RED}[FAIL]${NC} $1" >&2; exit 1; }

[[ "${EUID}" -eq 0 ]] || fail "Run as root or via sudo."

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) fail "Unsupported architecture '$(uname -m)'." ;;
esac

fetch_verified() {
  local artifact="$1"
  local dest="$2"
  local tmp_bin tmp_sums
  tmp_bin="$(mktemp)"
  tmp_sums="$(mktemp)"
  curl -fsSL "${PNS_DIST_URL}/${artifact}-linux-${ARCH}" -o "${tmp_bin}" || fail "Download failed for ${artifact}"
  if curl -fsSL "${PNS_DIST_URL}/SHA256SUMS" -o "${tmp_sums}" 2>/dev/null; then
    local expected actual
    expected="$(grep " ${artifact}-linux-${ARCH}\$" "${tmp_sums}" | awk '{print $1}' || true)"
    if [[ -n "${expected}" ]]; then
      actual="$(sha256sum "${tmp_bin}" | awk '{print $1}')"
      [[ "${actual}" == "${expected}" ]] || fail "Checksum verification failed for ${artifact}"
    fi
  fi
  install -m 0755 "${tmp_bin}" "${dest}"
  rm -f "${tmp_bin}" "${tmp_sums}"
  ok "Updated ${dest}"
}

step "Updating installed PNS binaries (${ARCH})..."

if [[ -x /usr/local/bin/pns-controller ]]; then
  was_active=$(systemctl is-active pns-controller 2>/dev/null || echo inactive)
  systemctl stop pns-controller || true
  fetch_verified "pns-controller" "/usr/local/bin/pns-controller"
  [[ "${was_active}" == "active" ]] && systemctl start pns-controller
fi

if [[ -x /usr/local/bin/pns-relay ]]; then
  was_active=$(systemctl is-active pns-relay 2>/dev/null || echo inactive)
  systemctl stop pns-relay || true
  fetch_verified "pns-relay" "/usr/local/bin/pns-relay"
  [[ "${was_active}" == "active" ]] && systemctl start pns-relay
fi

if [[ -x /usr/local/bin/pns ]]; then
  was_active=$(systemctl is-active pns-agent 2>/dev/null || echo inactive)
  [[ "${was_active}" == "active" ]] && systemctl stop pns-agent
  fetch_verified "pns" "/usr/local/bin/pns"
  [[ "${was_active}" == "active" ]] && systemctl start pns-agent
fi

ok "PNS update completed. Configuration in /etc/pns and state in /var/lib/pns preserved."
