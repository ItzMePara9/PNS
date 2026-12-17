#!/usr/bin/env bash
set -euo pipefail

# PNS — Para Network Service · Controller Installer
# Version: 1.0.0
# Author: ItzMePara
# Supports: Ubuntu 22.04/24.04, Debian 12/13 (amd64 / arm64)

PNS_VERSION="${PNS_VERSION:-1.0.0}"
PNS_CONTROLLER_URL="${PNS_CONTROLLER_URL:-__PNS_CONTROLLER_URL__}"
PNS_DIST_URL="${PNS_DIST_URL:-${PNS_CONTROLLER_URL}/releases/${PNS_VERSION}}"
PNS_CONFIG_DIR="/etc/pns"
PNS_STATE_DIR="/var/lib/pns"
PNS_LOG_DIR="/var/log/pns"
PNS_DB_NAME="${PNS_DB_NAME:-pns}"
PNS_DB_USER="${PNS_DB_USER:-pns}"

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
ok "Target host: ${PRETTY_NAME:-$ID} (${ARCH})"

step "Installing controller dependencies (PostgreSQL, Nginx, OpenSSL)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg openssl iproute2 nginx postgresql postgresql-contrib
ok "System packages installed"

step "Preparing directories and system account..."
id -u pns >/dev/null 2>&1 || useradd --system --home "${PNS_STATE_DIR}" --shell /usr/sbin/nologin pns
mkdir -p "${PNS_CONFIG_DIR}" "${PNS_STATE_DIR}" "${PNS_LOG_DIR}"
chmod 0750 "${PNS_CONFIG_DIR}" "${PNS_STATE_DIR}" "${PNS_LOG_DIR}"
chown -R root:pns "${PNS_CONFIG_DIR}"
chown -R pns:pns "${PNS_STATE_DIR}" "${PNS_LOG_DIR}"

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
        [[ "${actual}" == "${expected}" ]] || fail "Checksum mismatch for ${artifact}"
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
    local pkg="./cmd/${artifact#pns-}"
    [[ "${artifact}" == "pns" ]] && pkg="./cmd/agent"
    CGO_ENABLED=0 go build -ldflags="-s -w -X main.Version=${PNS_VERSION}" -o "${dest}" "${pkg}"
    chmod 0755 "${dest}"
    ok "Built and installed ${dest} from source"
  else
    rm -f "${tmp_bin}" "${tmp_sums}"
    fail "Unable to obtain ${artifact}. Build locally via 'make build-linux-all' or set PNS_DIST_URL."
  fi
}

step "Installing PNS Controller binary..."
install_binary "pns-controller" "/usr/local/bin/pns-controller"

step "Configuring PostgreSQL database..."
systemctl enable --now postgresql
DB_PASS="$(openssl rand -hex 24)"
if ! su - postgres -c "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='${PNS_DB_USER}'\"" | grep -q 1; then
  su - postgres -c "psql -c \"CREATE USER ${PNS_DB_USER} WITH PASSWORD '${DB_PASS}';\""
else
  su - postgres -c "psql -c \"ALTER USER ${PNS_DB_USER} WITH PASSWORD '${DB_PASS}';\""
fi
if ! su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='${PNS_DB_NAME}'\"" | grep -q 1; then
  su - postgres -c "psql -c \"CREATE DATABASE ${PNS_DB_NAME} OWNER ${PNS_DB_USER};\""
fi
if [[ -f "./migrations/001_init.sql" ]]; then
  PGPASSWORD="${DB_PASS}" psql -h 127.0.0.1 -U "${PNS_DB_USER}" -d "${PNS_DB_NAME}" -f "./migrations/001_init.sql" >/dev/null
  ok "Applied SQL schema migration 001_init.sql"
fi

if [[ ! -f "${PNS_CONFIG_DIR}/controller.env" ]]; then
  SESSION_SECRET="$(openssl rand -hex 32)"
  cat > "${PNS_CONFIG_DIR}/controller.env" <<EOF
PNS_LISTEN=:8080
PNS_DATABASE_URL=postgres://${PNS_DB_USER}:${DB_PASS}@127.0.0.1:5432/${PNS_DB_NAME}?sslmode=disable
PNS_SESSION_SECRET=${SESSION_SECRET}
PNS_FRONTEND_DIR=/var/lib/pns/dist
EOF
  chown root:pns "${PNS_CONFIG_DIR}/controller.env"
  chmod 0640 "${PNS_CONFIG_DIR}/controller.env"
  ok "Generated ${PNS_CONFIG_DIR}/controller.env"
fi

if [[ -d "./dist" ]]; then
  rm -rf "${PNS_STATE_DIR}/dist"
  cp -r ./dist "${PNS_STATE_DIR}/dist"
  chown -R pns:pns "${PNS_STATE_DIR}/dist"
fi

step "Installing pns-controller systemd unit..."
cat > /etc/systemd/system/pns-controller.service <<'EOF'
[Unit]
Description=PNS Controller — Para Network Service
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=pns
Group=pns
EnvironmentFile=-/etc/pns/controller.env
ExecStart=/usr/local/bin/pns-controller
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/pns /var/log/pns /etc/pns

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now pns-controller
ok "pns-controller service started"

if [[ -f "./deploy/nginx/pns.conf" && ! -f /etc/nginx/sites-available/pns.conf ]]; then
  sed 's/controller:8080/127.0.0.1:8080/g' ./deploy/nginx/pns.conf > /etc/nginx/sites-available/pns.conf
  ok "Copied Nginx template to /etc/nginx/sites-available/pns.conf (configure TLS certs before enabling)"
fi

echo ""
echo -e "${GREEN}${BOLD}PNS Controller installation complete.${NC}"
echo "1. Point your TLS reverse proxy (Nginx) to http://127.0.0.1:8080"
echo "2. Open the dashboard in your browser to complete the First-Time Setup Wizard"
echo "3. Recovery reset if needed: sudo -u pns /usr/local/bin/pns-controller --reset-setup"
