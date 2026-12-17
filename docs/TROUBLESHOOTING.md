# PNS Troubleshooting & Recovery Guide

## 1. Run Host Diagnostics

```bash
sudo pns doctor
```
Verifies presence of `wg`, `nft`, `ip`, `systemctl`, and `net.ipv4.ip_forward = 1`.

## 2. Reset Locked First-Time Setup / Lost Admin Credentials

Once the initial administrator account is created, `/api/auth/setup` is permanently locked (`403`). To recover access directly on the controller host:
```bash
sudo -u pns /usr/local/bin/pns-controller --reset-setup
```
This safely clears local `admins` rows and unlocks the setup wizard on the next web visit without touching enrolled relays, clients, or forwarding rules.

## 3. Rule Remains in `pending`, `applying`, or `failed`

- If a rule stays `pending` or `applying`, check that `pns-relay` is running (`sudo systemctl status pns-relay`) and its heartbeat has not expired.
- If a rule enters `failed`, inspect the `last_error` column in **Port Forwarding** or check `sudo journalctl -u pns-relay -n 100`. Common causes include host port conflicts (`ss -tulnp`) or `nftables` missing kernel modules.

## 4. Tunnel Fails to Establish Handshake

- Verify UDP port `51820` (or custom relay `wg_port`) is reachable from the client to the relay's public IP.
- Inspect live WireGuard peers and latest handshake:
  ```bash
  sudo pns status
  sudo pns ping
  ```
- Confirm `PersistentKeepalive = 25` is active in `/etc/pns/pns0.conf` when behind strict carrier-grade NAT.

## 5. Forwarded Port Times Out

- Confirm the rule status is `active` in **Port Forwarding** and check `sudo nft list table ip pns_nat` on the relay.
- Verify the target service on the private client is listening on `0.0.0.0:<target_port>` or `<tunnel_ip>:<target_port>`.
- Check `source_cidr` on the rule if access is restricted to specific source IPs.

## 6. Controller Outage Behavior

Relays cache the last reconciled `nftables` ruleset at `/var/lib/pns/pns.nft` and WireGuard peers in `/etc/pns/pns0.conf`. Existing tunnels and port forwards continue operating normally if the controller goes offline or restarts.
