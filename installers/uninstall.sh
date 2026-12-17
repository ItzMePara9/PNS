#!/usr/bin/env bash
set -euo pipefail

# PNS — Para Network Service · Clean Uninstaller
# Version: 1.0.0
# Author: ItzMePara

PNS_CONFIG_DIR="/etc/pns"
PNS_STATE_DIR="/var/lib/pns"
PNS_LOG_DIR="/var/log/pns"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

step() { echo -e "${CYAN}[PNS]${NC} ${BOLD}$1${NC}"; }
ok()   { echo -e "${GREEN}[OK]${NC}  $1"; }
fail() { echo -e "${RED}[FAIL]${NC} $1" >&2; exit 1; }

[[ "${EUID}" -eq 0 ]] || fail "Run as root or via sudo."

PURGE=0
for arg in "$@"; do
  case "${arg}" in
    --yes|-y|--purge) PURGE=1 ;;
  esac
done

step "Stopping and disabling PNS systemd services..."
systemctl disable --now pns-agent pns-relay pns-controller >/dev/null 2>&1 || true
rm -f /etc/systemd/system/pns-agent.service /etc/systemd/system/pns-relay.service /etc/systemd/system/pns-controller.service
systemctl daemon-reload
ok "Removed systemd units"

step "Cleaning up PNS WireGuard interface and isolated nftables tables..."
ip link delete dev pns0 >/dev/null 2>&1 || true
nft delete table ip pns_nat >/dev/null 2>&1 || true
nft delete table inet pns_filter >/dev/null 2>&1 || true
rm -f /etc/sysctl.d/99-pns.conf
ok "Removed network data-plane artifacts (non-PNS host firewall rules untouched)"

step "Removing PNS binaries..."
rm -f /usr/local/bin/pns /usr/local/bin/pns-relay /usr/local/bin/pns-controller
ok "Removed binaries"

if [[ "${PURGE}" -eq 1 ]]; then
  rm -rf "${PNS_CONFIG_DIR}" "${PNS_STATE_DIR}" "${PNS_LOG_DIR}"
  ok "Purged ${PNS_CONFIG_DIR}, ${PNS_STATE_DIR}, ${PNS_LOG_DIR}"
else
  echo "Preserved ${PNS_CONFIG_DIR}, ${PNS_STATE_DIR}, and ${PNS_LOG_DIR}. Pass --purge to delete all data and keys."
fi

echo -e "${GREEN}${BOLD}PNS uninstall complete.${NC}"
