package firewall

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ItzMePara/pns/internal/forwarding"
)

type ForwardRule struct {
	ID              string `json:"id"`
	Protocol        string `json:"protocol"` // tcp, udp, both
	PublicIP        string `json:"public_ip"`
	PublicPortStart int    `json:"public_port_start"`
	PublicPortEnd   int    `json:"public_port_end"`
	TargetPortStart int    `json:"target_port_start"`
	TargetPortEnd   int    `json:"target_port_end"`
	ClientTunnelIP  string `json:"client_tunnel_ip"`
	SourceCIDR      string `json:"source_cidr"`
}

// RenderNftablesRuleset generates an isolated, atomic nftables configuration inside
// dedicated tables (`ip pns_nat` and `inet pns_filter`) so unrelated host firewall rules
// are never modified or flushed.
func RenderNftablesRuleset(wgIface string, wgPort int, tunnelSubnet string, rules []ForwardRule) (string, error) {
	if err := forwarding.ValidateInterfaceName(wgIface); err != nil {
		return "", err
	}
	if err := forwarding.ValidateCIDR(tunnelSubnet); err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("# Managed by PNS (Para Network Service) — isolated nftables policy\n")
	b.WriteString("table ip pns_nat\n")
	b.WriteString("delete table ip pns_nat\n")
	b.WriteString("table ip pns_nat {\n")
	b.WriteString("  chain prerouting {\n")
	b.WriteString("    type nat hook prerouting priority dstnat; policy accept;\n")

	for _, r := range rules {
		if err := forwarding.ValidateIPv4(r.PublicIP); err != nil {
			return "", err
		}
		if err := forwarding.ValidateIPv4(r.ClientTunnelIP); err != nil {
			return "", err
		}
		srcClause := ""
		if r.SourceCIDR != "" && r.SourceCIDR != "0.0.0.0/0" {
			if err := forwarding.ValidateCIDR(r.SourceCIDR); err != nil {
				return "", err
			}
			srcClause = fmt.Sprintf("ip saddr %s ", r.SourceCIDR)
		}

		protos := expandProtos(r.Protocol)
		pubPortExpr := portExpr(r.PublicPortStart, r.PublicPortEnd)
		tgtPortExpr := portExpr(r.TargetPortStart, r.TargetPortEnd)

		for _, proto := range protos {
			b.WriteString(fmt.Sprintf(
				"    %sip daddr %s %s dport %s counter dnat to %s:%s comment \"pns:%s\"\n",
				srcClause, r.PublicIP, proto, pubPortExpr, r.ClientTunnelIP, tgtPortExpr, r.ID,
			))
		}
	}

	b.WriteString("  }\n\n")
	b.WriteString("  chain postrouting {\n")
	b.WriteString("    type nat hook postrouting priority srcnat; policy accept;\n")
	// SNAT/Masquerade forwarded traffic entering the WireGuard tunnel to prevent asymmetric routing
	b.WriteString(fmt.Sprintf(
		"    oifname \"%s\" ip daddr %s counter masquerade comment \"pns:snat-return-path\"\n",
		wgIface, tunnelSubnet,
	))
	b.WriteString("  }\n")
	b.WriteString("}\n\n")

	b.WriteString("table inet pns_filter\n")
	b.WriteString("delete table inet pns_filter\n")
	b.WriteString("table inet pns_filter {\n")
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority filter; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	for _, r := range rules {
		srcClause := ""
		if r.SourceCIDR != "" && r.SourceCIDR != "0.0.0.0/0" {
			srcClause = fmt.Sprintf("ip saddr %s ", r.SourceCIDR)
		}
		tgtPortExpr := portExpr(r.TargetPortStart, r.TargetPortEnd)
		for _, proto := range expandProtos(r.Protocol) {
			b.WriteString(fmt.Sprintf(
				"    %soifname \"%s\" ip daddr %s %s dport %s counter accept comment \"pns-fwd:%s\"\n",
				srcClause, wgIface, r.ClientTunnelIP, proto, tgtPortExpr, r.ID,
			))
		}
	}
	b.WriteString("  }\n\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority filter; policy accept;\n")
	b.WriteString(fmt.Sprintf("    udp dport %d counter accept comment \"pns:wireguard-listen\"\n", wgPort))
	b.WriteString("  }\n")
	b.WriteString("}\n")

	return b.String(), nil
}

// ApplyRuleset writes the cached ruleset to /var/lib/pns/pns.nft (survives controller outage)
// and applies it atomically via `nft -f -`.
func ApplyRuleset(cachePath, ruleset string) error {
	if cachePath != "" {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0750); err != nil {
			return err
		}
		if err := os.WriteFile(cachePath, []byte(ruleset), 0640); err != nil {
			return err
		}
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func expandProtos(proto string) []string {
	switch strings.ToLower(proto) {
	case "tcp":
		return []string{"tcp"}
	case "udp":
		return []string{"udp"}
	default:
		return []string{"tcp", "udp"}
	}
}

func portExpr(start, end int) string {
	if start == end {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d-%d", start, end)
}
