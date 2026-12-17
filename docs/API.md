# PNS Controller REST & WebSocket API

## Authentication & First-Time Setup

- `GET /api/auth/status` — Returns setup claim state (`needs_setup`), authenticated user, email, and CSRF token.
- `POST /api/auth/setup/totp-preview` — Generates a pre-claim TOTP secret before setup completes (`403` once claimed).
- `POST /api/auth/setup` — One-time first-run administrator account claim (`username`, `email`, `password`, `controller_url`, `node_name`, optional `totp_secret`/`totp_code`). Returns `403` once claimed.
- `POST /api/auth/login` — Authenticates administrator with sliding-window rate limit and optional `totp_code`. Sets `HttpOnly` session cookie.
- `POST /api/auth/logout` — Clears session cookie.
- `POST /api/auth/password` — Rotates local administrator password.
- `POST /api/auth/totp/setup` / `enable` / `disable` — Manages RFC 6238 TOTP 2FA.

All mutating authenticated endpoints validate `X-CSRF-Token` and `Origin` when using cookies.

## Infrastructure & Forwarding Endpoints

- `GET /api/overview` — Aggregate relay, client, rule, real throughput telemetry series, and recent audit summary.
- `GET /api/relays`, `PATCH /api/relays/:id`, `POST /api/relays/:id/sync`, `DELETE /api/relays/:id` — Enrolled relays only (no manual fake relay creation endpoint).
- `GET|POST /api/public-ips`, `DELETE /api/public-ips/:id`
- `POST /api/reserved-ranges`, `DELETE /api/reserved-ranges/:id`
- `GET /api/clients`, `PATCH /api/clients/:id`, `DELETE /api/clients/:id` — Enrolled clients only.
- `GET|POST /api/rules` — Supports single ports, lists, ranges, mixed expressions (`80, 443, 25565-25575`), and port translation. Rules start in `pending` state.
- `POST /api/rules/bulk` — Transactional batch creation with full rollback on any overlap or conflict.
- `POST /api/rules/auto-allocate` — Finds conflict-free ports/ranges on a public IP.
- `PATCH|DELETE /api/rules/:id`, `POST /api/rules/bulk-action`
- `GET|POST /api/codes`, `POST /api/codes/:id/revoke`
- `GET /api/audit-logs`, `GET|PUT /api/settings`, `GET /api/backup`, `POST /api/restore`

## Machine Enrollment, Telemetry & Sync API (`/api/v1/*`)

- `POST /api/v1/enroll/relay` — Redeems single-use `PNS-R-*` code + WireGuard public key for a machine bearer token and `/24` tunnel subnet.
- `POST /api/v1/enroll/client` — Redeems single-use `PNS-C-*` code + WireGuard public key for a tunnel IP + machine token.
- `GET /api/v1/relay/sync` — Bearer-authenticated relay reconciliation feed (`peers`, `rules`, `config_version`); marks fetched `pending` rules as `applying`.
- `POST /api/v1/relay/rules/ack` — Relay confirmation callback after atomic `nftables` execution; marks rules `active` (with byte/connection counters) or `failed` (with `last_error`).
- `POST /api/v1/relay/heartbeat` / `POST /api/v1/agent/heartbeat` — Reports real host CPU, memory, disk, uptime, WireGuard transfer bytes, and RTT latency; populates `telemetry_samples`.
- `GET /installers/:script` — Serves `controller.sh`, `relay.sh`, `agent.sh`, `update.sh`, `uninstall.sh` with the active controller URL injected.
- `GET /api/v1/health` — Public health check (`200 OK`).

## Real-Time WebSocket

- `WS /ws/monitor` — Authenticated WebSocket stream pushing `telemetry:tick` frames (sourced from persisted relay/client metrics) and mutation events (`relay:updated`, `client:updated`, `rule:updated`, `code:updated`, `audit:created`).
