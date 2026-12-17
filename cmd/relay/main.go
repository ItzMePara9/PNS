package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ItzMePara/pns/internal/enrollment"
	"github.com/ItzMePara/pns/internal/firewall"
	"github.com/ItzMePara/pns/internal/telemetry"
	"github.com/ItzMePara/pns/internal/wireguard"
)

var Version = "1.0.0"

const (
	relayConfigPath = "/etc/pns/relay.json"
	wgIfaceName     = "pns0"
	wgConfPath      = "/etc/pns/pns0.conf"
	nftCachePath    = "/var/lib/pns/pns.nft"
)

type RelayState struct {
	ControllerURL string `json:"controller_url"`
	RelayID       string `json:"relay_id"`
	MachineToken  string `json:"machine_token"`
	WGPort        int    `json:"wg_port"`
	TunnelSubnet  string `json:"tunnel_subnet"`
}

type SyncResponse struct {
	RelayID       string `json:"relay_id"`
	ConfigVersion int    `json:"config_version"`
	WGPort        int    `json:"wg_port"`
	TunnelSubnet  string `json:"tunnel_subnet"`
	Peers         []struct {
		ID           string `json:"id"`
		TunnelIP     string `json:"tunnel_ip"`
		WGPublicKey  string `json:"wg_public_key"`
		KeepaliveSec int    `json:"keepalive_sec"`
	} `json:"peers"`
	Rules []firewall.ForwardRule `json:"rules"`
}

func main() {
	raw, err := os.ReadFile(relayConfigPath)
	if err != nil {
		log.Fatalf("relay configuration missing at %s (run `sudo pns relay connect <CODE>` first): %v", relayConfigPath, err)
	}
	var state RelayState
	if err := json.Unmarshal(raw, &state); err != nil {
		log.Fatalf("parse relay config: %v", err)
	}

	kp, err := wireguard.LoadOrCreateKeyPair("/etc/pns")
	if err != nil {
		log.Fatalf("load wireguard keypair: %v", err)
	}

	if cached, err := os.ReadFile(nftCachePath); err == nil {
		if err := firewall.ApplyRuleset("", string(cached)); err != nil {
			log.Printf("warning: failed to reapply cached nftables ruleset: %v", err)
		} else {
			log.Println("reapplied cached nftables ruleset on startup")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	httpClient := enrollment.NewStrictHTTPClient()
	sampler := telemetry.NewSampler()
	lastAppliedVersion := -1

	postAuth := func(path string, payload any) {
		body, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(state.ControllerURL, "/")+path, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+state.MachineToken)
		req.Header.Set("Content-Type", "application/json")
		if resp, err := httpClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}

	reconcile := func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(state.ControllerURL, "/")+"/api/v1/relay/sync", nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+state.MachineToken)

		resp, err := httpClient.Do(req)
		if err != nil {
			log.Printf("controller unreachable (%v); preserving active WireGuard & nftables state", err)
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			log.Printf("sync returned HTTP %d; preserving active forwarding state", resp.StatusCode)
			return
		}

		var syncResp SyncResponse
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err := json.Unmarshal(body, &syncResp); err != nil {
			log.Printf("invalid sync JSON: %v", err)
			return
		}

		if syncResp.ConfigVersion != lastAppliedVersion {
			var peers []wireguard.PeerConfig
			for _, p := range syncResp.Peers {
				peers = append(peers, wireguard.PeerConfig{
					PublicKey:           p.WGPublicKey,
					AllowedIPs:          p.TunnelIP + "/32",
					PersistentKeepalive: p.KeepaliveSec,
				})
			}

			relayTunnelAddr := deriveGatewayCIDR(syncResp.TunnelSubnet)
			if err := wireguard.WriteInterfaceConfig(wgConfPath, kp.PrivateKey, relayTunnelAddr, syncResp.WGPort, peers); err != nil {
				log.Printf("write wireguard config error: %v", err)
				return
			}
			if err := wireguard.EnsureInterfaceUp(wgIfaceName, wgConfPath, relayTunnelAddr); err != nil {
				log.Printf("wireguard reconcile error: %v", err)
				return
			}

			ruleset, err := firewall.RenderNftablesRuleset(wgIfaceName, syncResp.WGPort, syncResp.TunnelSubnet, syncResp.Rules)
			if err != nil {
				log.Printf("nftables render error: %v", err)
				var failed []map[string]string
				for _, r := range syncResp.Rules {
					failed = append(failed, map[string]string{"id": r.ID, "error": err.Error()})
				}
				postAuth("/api/v1/relay/rules/ack", map[string]any{"applied_ids": []string{}, "failed": failed})
				return
			}

			if err := firewall.ApplyRuleset(nftCachePath, ruleset); err != nil {
				log.Printf("nftables apply error: %v", err)
				var failed []map[string]string
				for _, r := range syncResp.Rules {
					failed = append(failed, map[string]string{"id": r.ID, "error": err.Error()})
				}
				postAuth("/api/v1/relay/rules/ack", map[string]any{"applied_ids": []string{}, "failed": failed})
				return
			}

			var appliedIDs []string
			for _, r := range syncResp.Rules {
				appliedIDs = append(appliedIDs, r.ID)
			}
			postAuth("/api/v1/relay/rules/ack", map[string]any{
				"applied_ids": appliedIDs,
				"failed":      []any{},
				"counters":    telemetry.ReadNftRuleCounters(),
			})

			lastAppliedVersion = syncResp.ConfigVersion
			log.Printf("reconciled config v%d (%d peers, %d forwarding rules)", syncResp.ConfigVersion, len(peers), len(syncResp.Rules))
		} else if counters := telemetry.ReadNftRuleCounters(); len(counters) > 0 {
			postAuth("/api/v1/relay/rules/ack", map[string]any{
				"applied_ids": []string{},
				"failed":      []any{},
				"counters":    counters,
			})
		}

		// Collect authentic Linux host & WireGuard metrics
		metrics := sampler.Sample()
		wgPeers := telemetry.ReadWireGuardPeers(wgIfaceName)
		postAuth("/api/v1/relay/heartbeat", map[string]any{
			"cpu_percent":       metrics.CPUPercent,
			"memory_percent":    metrics.MemoryPercent,
			"disk_percent":      metrics.DiskPercent,
			"uptime_sec":        metrics.UptimeSec,
			"bandwidth_rx_mbps": metrics.RxMbps,
			"bandwidth_tx_mbps": metrics.TxMbps,
			"total_bytes_rx":    metrics.TotalBytesRx,
			"total_bytes_tx":    metrics.TotalBytesTx,
			"peers":             wgPeers,
		})
	}

	log.Printf("PNS Relay daemon v%s started (config dir: %s)", Version, filepath.Dir(relayConfigPath))
	reconcile()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Println("PNS Relay shutting down cleanly (forwarding state preserved)")
			return
		case <-ticker.C:
			reconcile()
		}
	}
}

func deriveGatewayCIDR(subnet string) string {
	parts := strings.Split(subnet, "/")
	if len(parts) != 2 {
		return "10.200.0.1/24"
	}
	octets := strings.Split(parts[0], ".")
	if len(octets) != 4 {
		return "10.200.0.1/24"
	}
	return fmt.Sprintf("%s.%s.%s.1/%s", octets[0], octets[1], octets[2], parts[1])
}
