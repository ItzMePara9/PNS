#!/usr/bin/env bash
set -euo pipefail

# PNS — Para Network Service · Relay Installer
# Version: 1.0.0
# Author: ItzMePara
# Supports: Ubuntu 22.04/24.04, Debian 12/13 (amd64 / arm64)

PNS_VERSION="${PNS_VERSION:-1.0.0}"
PNS_CONTROLLER_URL="${PNS_CONTROLLER_URL:-__PNS_CONTROLLER_URL__}"
PNS_DIST_URL="${PNS_DIST_URL:-${PNS_CONTROLLER_URL}/releases/${PNS_VERSION}}"
PNS_CONFIG_DIR="/etc/pns"
PNS_STATE_DIR="/var/lib/pns"
PNS_LOG_DIR="/var/log/pns"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

step() { echo -e "${CYAN}[PNS]${NC} ${BOLD}$1${NC}"; }
ok()   { echo -e "${GREEN}[OK]${NC}  $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
fail() { echo -e "${RED}[FAIL]${NC} $1" >&2; exit 1; }

[[ "${EUID}" -eq 0 ]] || fail "Run as root or via sudo."
[[ -f /etc/os-release ]] || fail "Missing /etc/os-release."
# shellcheck disable=SC1091
source /etc/os-release

case "${ID:-unknown}" in
  ubuntu) [[ "${VERSION_ID:-}" == "22.04" || "${VERSION_ID:-}" == "24.04" ]] || warn "Untested Ubuntu ${VERSION_ID:-unknown}; continuing." ;;
  debian) [[ "${VERSION_ID:-}" == "12" || "${VERSION_ID:-}" == "13" ]] || warn "Untested Debian ${VERSION_ID:-unknown}; continuing." ;;
  *) fail "Unsupported OS '${ID:-unknown}'. Supported: Ubuntu 22.04/24.04, Debian 12/13." ;;
esac

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) fail "Unsupported architecture '$(uname -m)'. Supported: amd64, arm64." ;;
esac
ok "Target relay host: ${PRETTY_NAME:-$ID} (${ARCH})"

step "Installing WireGuard, nftables, and iproute2..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg iproute2 wireguard-tools nftables
ok "Relay kernel tools installed"

step "Configuring /etc/pns, /var/lib/pns, /var/log/pns..."
mkdir -p "${PNS_CONFIG_DIR}" "${PNS_STATE_DIR}" "${PNS_LOG_DIR}"
chmod 0700 "${PNS_CONFIG_DIR}"
chmod 0750 "${PNS_STATE_DIR}" "${PNS_LOG_DIR}"
if [[ "${PNS_CONTROLLER_URL}" != "__PNS_CONTROLLER_URL__" ]]; then
  printf '%s\n' "${PNS_CONTROLLER_URL}" > "${PNS_CONFIG_DIR}/controller.url"
  chmod 0644 "${PNS_CONFIG_DIR}/controller.url"
  ok "Saved controller URL (${PNS_CONTROLLER_URL})"
fi

install_binary() {
  local artifact="$1"
  local dest="$2"
  local tmp_bin tmp_sums
  tmp_bin="$(mktemp)"
  tmp_sums="$(mktemp)"
  if [[ "${PNS_DIST_URL}" != __PNS_CONTROLLER_URL__* ]] && curl -fsSL "${PNS_DIST_URL}/${artifact}-linux-${ARCH}" -o "${tmp_bin}"; then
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
    ok "Installed ${dest}"
  elif [[ -x "./dist/bin/${artifact}-linux-${ARCH}" ]]; then
    rm -f "${tmp_bin}" "${tmp_sums}"
    install -m 0755 "./dist/bin/${artifact}-linux-${ARCH}" "${dest}"
    ok "Installed local binary ${dest}"
  elif [[ -x "./dist/bin/${artifact}" ]]; then
    rm -f "${tmp_bin}" "${tmp_sums}"
    install -m 0755 "./dist/bin/${artifact}" "${dest}"
    ok "Installed local binary ${dest}"
  elif command -v go >/dev/null 2>&1 && [[ -f "./go.mod" ]]; then
    rm -f "${tmp_bin}" "${tmp_sums}"
    local pkg="./cmd/relay"
    [[ "${artifact}" == "pns" ]] && pkg="./cmd/agent"
    CGO_ENABLED=0 go build -ldflags="-s -w -X main.Version=${PNS_VERSION}" -o "${dest}" "${pkg}"
    chmod 0755 "${dest}"
    ok "Built and installed ${dest} from source"
  else
    rm -f "${tmp_bin}" "${tmp_sums}"
    fail "Unable to fetch ${artifact} from ${PNS_DIST_URL}."
  fi
}

step "Installing PNS CLI and Relay daemon..."
install_binary "pns" "/usr/local/bin/pns"
install_binary "pns-relay" "/usr/local/bin/pns-relay"

step "Enabling kernel IPv4 forwarding..."
cat > /etc/sysctl.d/99-pns.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
EOF
sysctl --system >/dev/null
systemctl enable --now nftables >/dev/null 2>&1 || true
ok "Kernel forwarding and nftables active"

step "Installing pns-relay.service..."
cat > /etc/systemd/system/pns-relay.service <<'EOF'
[Unit]
Description=PNS Relay Daemon — Para Network Service
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/pns-relay
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable pns-relay
/usr/local/bin/pns doctor || true

echo ""
echo -e "${GREEN}${BOLD}PNS Relay installation complete.${NC}"
echo "Enroll this relay with a single-use code generated in the controller:"
echo "  sudo pns relay connect PNS-R-XXXXXXXX"
