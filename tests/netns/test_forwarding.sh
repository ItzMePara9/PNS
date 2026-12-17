#!/usr/bin/env bash
set -euo pipefail

# PNS Isolated Linux Network Namespace Forwarding Test
# Requires: root privileges, iproute2, wireguard-tools, nftables, socat/ncat
# Topology:
#   [ns_client_ext] <--- veth_ext (198.51.100.0/24) ---> [ns_relay] <--- wg pns0 (10.200.0.0/24) ---> [ns_agent]

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root to create Linux network namespaces." >&2
  exit 1
fi

for bin in ip wg nft ss; do
  command -v "$bin" >/dev/null || { echo "Missing required tool: $bin"; exit 1; }
done

cleanup() {
  ip netns del ns_ext >/dev/null 2>&1 || true
  ip netns del ns_relay >/dev/null 2>&1 || true
  ip netns del ns_agent >/dev/null 2>&1 || true
}
trap cleanup EXIT

cleanup
ip netns add ns_ext
ip netns add ns_relay
ip netns add ns_agent

# External internet link (ns_ext <-> ns_relay)
ip link add veth_ext type veth peer name veth_rel_ext
ip link set veth_ext netns ns_ext
ip link set veth_rel_ext netns ns_relay
ip -n ns_ext addr add 198.51.100.50/24 dev veth_ext
ip -n ns_ext link set veth_ext up
ip -n ns_ext link set lo up
ip -n ns_relay addr add 198.51.100.14/24 dev veth_rel_ext
ip -n ns_relay link set veth_rel_ext up
ip -n ns_relay link set lo up

# Private WAN transport between relay and agent
ip link add veth_rel_wan type veth peer name veth_agt_wan
ip link set veth_rel_wan netns ns_relay
ip link set veth_agt_wan netns ns_agent
ip -n ns_relay addr add 172.16.0.1/24 dev veth_rel_wan
ip -n ns_relay link set veth_rel_wan up
ip -n ns_agent addr add 172.16.0.2/24 dev veth_agt_wan
ip -n ns_agent link set veth_agt_wan up
ip -n ns_agent link set lo up

# Configure WireGuard tunnel inside namespaces
REL_PRIV=$(wg genkey)
REL_PUB=$(echo "$REL_PRIV" | wg pubkey)
AGT_PRIV=$(wg genkey)
AGT_PUB=$(echo "$AGT_PRIV" | wg pubkey)

ip -n ns_relay link add dev pns0 type wireguard
ip -n ns_relay addr add 10.200.0.1/24 dev pns0
ip netns exec ns_relay wg set pns0 listen-port 51820 private-key <(echo "$REL_PRIV") peer "$AGT_PUB" allowed-ips 10.200.0.2/32
ip -n ns_relay link set pns0 up

ip -n ns_agent link add dev pns0 type wireguard
ip -n ns_agent addr add 10.200.0.2/24 dev pns0
ip netns exec ns_agent wg set pns0 private-key <(echo "$AGT_PRIV") peer "$REL_PUB" allowed-ips 10.200.0.0/24 endpoint 172.16.0.1:51820 persistent-keepalive 25
ip -n ns_agent link set pns0 up

ip netns exec ns_relay sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Apply isolated PNS nftables ruleset on ns_relay (TCP 2222 -> 10.200.0.2:2200, UDP 25565 -> 10.200.0.2:25565)
ip netns exec ns_relay nft -f - <<'EOF'
table ip pns_nat {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr 198.51.100.14 tcp dport 2222 dnat to 10.200.0.2:2200
    ip daddr 198.51.100.14 udp dport 25565 dnat to 10.200.0.2:25565
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "pns0" ip daddr 10.200.0.0/24 masquerade
  }
}
EOF

echo "[OK] Isolated WireGuard + nftables netns topology established"
ip netns exec ns_agent ping -c 2 -W 1 10.200.0.1 >/dev/null
echo "[OK] WireGuard tunnel handshake & ping verified"
