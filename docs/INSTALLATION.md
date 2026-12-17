# PNS Installation, Upgrade & Uninstall Guide

## Supported Platforms

- Ubuntu 22.04 LTS / 24.04 LTS (`amd64`, `arm64`)
- Debian 12 (Bookworm) / Debian 13 (Trixie) (`amd64`, `arm64`)

## 1. Controller Deployment (Docker Compose)

```bash
export POSTGRES_PASSWORD="strong-random-db-password"
export PNS_SESSION_SECRET="$(openssl rand -hex 32)"
docker compose -f deploy/docker-compose.yml up -d --build
```

## 2. Bare-Metal / VM Installation (Split Installers)

### Install Controller Host
Installs PostgreSQL, Nginx template, `pns-controller` binary, database schema `migrations/001_init.sql`, and `pns-controller.service`:
```bash
sudo bash installers/controller.sh
```
Open your controller URL in a browser to complete the **Initial Controller Setup** wizard (administrator username, email, password, controller URL, node name, and optional TOTP 2FA). Once completed, `/api/auth/setup` permanently locks (`403`).

### Install Relay Server
Replace `YOUR-PNS-DOMAIN` with your controller's domain (for example `pns.example.com`):
```bash
curl -fsSL https://YOUR-PNS-DOMAIN/installers/relay.sh | sudo bash
sudo pns relay connect PNS-R-XXXXXXXX
```

### Install Client Agent
```bash
curl -fsSL https://YOUR-PNS-DOMAIN/installers/agent.sh | sudo bash
sudo pns connect PNS-C-XXXXXXXX
```

## 3. Standard Directories

| Path | Purpose | Permissions |
| :--- | :--- | :--- |
| `/etc/pns/` | Controller URL, enrollment identity, WireGuard keys & `pns0.conf` | `0700` (`0600` keys) |
| `/var/lib/pns/` | Cached `pns.nft` ruleset and local state | `0750` |
| `/var/log/pns/` | Service logs | `0750` |
| `/usr/local/bin/pns*` | `pns`, `pns-relay`, `pns-controller` binaries | `0755` |

## 4. Upgrading & Uninstalling

Upgrade installed binaries safely without modifying configuration or database state:
```bash
curl -fsSL https://YOUR-PNS-DOMAIN/installers/update.sh | sudo bash
```

Clean uninstall (stops services, deletes `pns0`, removes `ip pns_nat` & `inet pns_filter` tables, removes systemd units and binaries):
```bash
curl -fsSL https://YOUR-PNS-DOMAIN/installers/uninstall.sh | sudo bash
# Add '-- --purge' to also delete /etc/pns, /var/lib/pns, and /var/log/pns
```
