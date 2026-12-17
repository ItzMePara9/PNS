# PNS Architecture & Network Data Flow

## System Topology

```text
Internet Client
      │
      │ TCP/UDP (e.g. 198.51.100.14:25565)
      ▼
┌──────────────────────────────────────────────────────────┐
│ PNS Relay Server (Public IP(s), Ubuntu/Debian)           │
│  1. nftables ip pns_nat prerouting:                      │
│     DNAT -> 10.200.0.2:25565                             │
│  2. nftables inet pns_filter forward:                    │
│     Allow source CIDR -> pns0                            │
│  3. nftables ip pns_nat postrouting:                     │
│     SNAT/Masquerade on oifname "pns0" (return path fix)  │
└──────────────────────────┬───────────────────────────────┘
                           │ WireGuard (UDP :51820, Curve25519)
                           ▼
┌──────────────────────────────────────────────────────────┐
│ PNS Client Agent (Private NAT Server, Outbound Only)     │
│  - Interface pns0 (10.200.0.2/32)                        │
│  - PersistentKeepalive = 25s                             │
│  - Delivers traffic to local service (e.g. :25565 / :22) │
└──────────────────────────────────────────────────────────┘

Control Plane (Out-of-Band HTTPS / WebSocket):
┌──────────────────────────────────────────────────────────┐
│ PNS Controller (Dashboard + REST API + PostgreSQL)       │
│  - Admin Auth (Argon2id + TOTP 2FA + CSRF + Cookies)     │
│  - Single-use Expiring Enrollment (PNS-R-* / PNS-C-*)    │
│  - Rule Sync (/api/v1/relay/sync + /rules/ack)           │
│  - Authentic Heartbeat & Telemetry History               │
└──────────────────────────────────────────────────────────┘
```

## Rule Application Lifecycle

1. Administrator creates or updates an enabled rule -> saved with `status = 'pending'` and increments `relays.config_version`.
2. Relay polls `GET /api/v1/relay/sync` -> controller marks `pending` rules as `status = 'applying'`.
3. Relay renders isolated `table ip pns_nat` + `table inet pns_filter`, validates and commits atomically with `nft -f`, caches `/var/lib/pns/pns.nft`, and posts `POST /api/v1/relay/rules/ack`.
4. Controller transitions confirmed rules to `status = 'active'` (recording `applied_at` and `nft -j` byte counters) or `status = 'failed'` (recording `last_error`).

## Asymmetric Routing Prevention

Private client servers keep their normal default gateway for internet traffic. If a relay performed only DNAT without SNAT on the WireGuard egress interface (`pns0`), the client would reply directly through its local ISP gateway instead of the WireGuard tunnel, breaking TCP handshakes. PNS attaches a scoped `masquerade` rule on `oifname "pns0"` inside `table ip pns_nat` so return packets always traverse the encrypted tunnel back to the originating relay.

## Firewall Isolation

PNS writes exclusively to `table ip pns_nat` and `table inet pns_filter`. Unrelated host firewall rules (such as `ufw`, Docker chains, or custom `inet filter` rules) are never flushed or modified.
