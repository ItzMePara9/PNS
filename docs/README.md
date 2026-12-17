# PNS — Para Network Service

**Tagline:** Connect Anything. From Anywhere.  
**Author:** ItzMePara  
**Version:** 1.0.0

PNS is a self-hosted, administrator-only port forwarding and reverse WireGuard tunneling platform. It forwards public IP ports from one or more public relay servers across encrypted WireGuard tunnels to private client servers behind NAT or restrictive firewalls without requiring inbound firewall openings on client hosts.

## Production Guarantees

- **Zero Demo Data**: A fresh controller database starts completely empty (`0` relays, `0` clients, `0` public IPs, `0` forwarding rules, `0` telemetry samples). Nodes appear strictly through single-use enrollment (`PNS-R-*` / `PNS-C-*`) and rules become `active` only after relay `nftables` confirmation.
- **First-Time Setup Wizard**: Configures administrator username, email, password, controller URL, node name, and optional TOTP 2FA, then locks permanently (`403`) unless reset locally via `pns-controller --reset-setup`.
- **Native Kernel Data Plane**: Relays apply isolated atomic `nftables` tables (`ip pns_nat` + `inet pns_filter`) over WireGuard (`pns0`) with DNAT + SNAT masquerading to prevent asymmetric routing.
- **Flexible Port Forwarding**: Single ports (`25565`), comma-separated lists (`25565, 25566, 8080`), ranges (`25000-25100`), mixed specs (`80, 443, 8080, 25565-25575`), TCP/UDP/Both, port translation (`2222 -> 22`), source CIDR restrictions, auto-allocation, and transactional bulk creation with rollback.
- **Outage Resilience**: Application traffic never passes through the controller. Relays persist active rules in `/var/lib/pns/pns.nft` and continue forwarding uninterrupted during controller outages.

## Documentation Index

- [Architecture & Packet Flow](./ARCHITECTURE.md)
- [Installation, Upgrade & Uninstall Guide](./INSTALLATION.md)
- [REST & WebSocket API Reference](./API.md)
- [Troubleshooting & Recovery](./TROUBLESHOOTING.md)
