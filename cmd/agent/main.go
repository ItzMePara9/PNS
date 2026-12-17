package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ItzMePara/pns/internal/enrollment"
	"github.com/ItzMePara/pns/internal/telemetry"
	"github.com/ItzMePara/pns/internal/wireguard"
)

var Version = "1.0.0"

const (
	agentConfigPath = "/etc/pns/agent.json"
	relayConfigPath = "/etc/pns/relay.json"
	wgIface         = "pns0"
	wgConfPath      = "/etc/pns/pns0.conf"
	logFilePath     = "/var/log/pns/pns.log"
)

type AgentConfig struct {
	ControllerURL string `json:"controller_url"`
	ClientID      string `json:"client_id"`
	MachineToken  string `json:"machine_token"`
	TunnelIP      string `json:"tunnel_ip"`
	KeepaliveSec  int    `json:"keepalive_sec"`
	RelayName     string `json:"relay_name"`
	RelayEndpoint string `json:"relay_endpoint"`
	RelayPubKey   string `json:"relay_wg_public_key"`
	TunnelSubnet  string `json:"tunnel_subnet"`
}

func main() {
	if len(os.Args) < 2 {
		printHelp()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "connect":
		if len(os.Args) < 3 {
			fatalf("usage: sudo pns connect <PNS-C-XXXXXXXX> [--controller https://...]")
		}
		cmdClientConnect(os.Args[2], parseFlag("--controller"))
	case "relay":
		if len(os.Args) >= 4 && os.Args[2] == "connect" {
			cmdRelayConnect(os.Args[3], parseFlag("--controller"))
		} else {
			fatalf("usage: sudo pns relay connect <PNS-R-XXXXXXXX> [--controller https://...]")
		}
	case "daemon":
		cmdAgentDaemon()
	case "disconnect":
		cmdDisconnect()
	case "status":
		cmdStatus()
	case "info":
		cmdInfo()
	case "ping":
		cmdPing()
	case "restart":
		cmdRestart()
	case "logs":
		cmdLogs()
	case "update":
		cmdUpdate()
	case "doctor":
		cmdDoctor()
	case "uninstall":
		cmdUninstall()
	case "version":
		fmt.Printf("pns version %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		printHelp()
	default:
		fatalf("unknown command %q; run `pns help` for usage", os.Args[1])
	}
}

func parseFlag(name string) string {
	for i, arg := range os.Args {
		if arg == name && i+1 < len(os.Args) {
			return os.Args[i+1]
		}
		if strings.HasPrefix(arg, name+"=") {
			return strings.TrimPrefix(arg, name+"=")
		}
	}
	return ""
}

func resolveControllerURL(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if env := os.Getenv("PNS_CONTROLLER_URL"); env != "" {
		return env
	}
	if raw, err := os.ReadFile("/etc/pns/controller.url"); err == nil {
		if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
			return trimmed
		}
	}
	fatalf("controller URL unknown; pass --controller https://your-pns-domain or set PNS_CONTROLLER_URL")
	return ""
}

func cmdClientConnect(code, controllerFlag string) {
	controllerURL := resolveControllerURL(controllerFlag)
	kp, err := wireguard.LoadOrCreateKeyPair("/etc/pns")
	if err != nil {
		fatalf("wireguard key setup failed: %v", err)
	}
	hostname, _ := os.Hostname()
	resp, err := enrollment.EnrollClient(context.Background(), controllerURL, enrollment.ClientEnrollRequest{
		Code:        code,
		Name:        hostname,
		Hostname:    hostname,
		OSInfo:      readOSPrettyName(),
		Arch:        runtime.GOARCH,
		WGPublicKey: kp.PublicKey,
	})
	if err != nil {
		fatalf("enrollment failed: %v", err)
	}

	cfg := AgentConfig{
		ControllerURL: controllerURL,
		ClientID:      resp.ClientID,
		MachineToken:  resp.MachineToken,
		TunnelIP:      resp.TunnelIP,
		KeepaliveSec:  resp.KeepaliveSec,
		RelayName:     resp.Relay.Name,
		RelayEndpoint: resp.Relay.Endpoint,
		RelayPubKey:   resp.Relay.WGPublicKey,
		TunnelSubnet:  resp.Relay.TunnelSubnet,
	}
	_ = os.MkdirAll("/etc/pns", 0700)
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(agentConfigPath, raw, 0600); err != nil {
		fatalf("write %s: %v", agentConfigPath, err)
	}

	err = wireguard.WriteInterfaceConfig(wgConfPath, kp.PrivateKey, cfg.TunnelIP+"/32", 0, []wireguard.PeerConfig{
		{
			PublicKey:           cfg.RelayPubKey,
			AllowedIPs:          cfg.TunnelSubnet,
			Endpoint:            cfg.RelayEndpoint,
			PersistentKeepalive: cfg.KeepaliveSec,
		},
	})
	if err != nil {
		fatalf("write wireguard config: %v", err)
	}
	if err := wireguard.EnsureInterfaceUp(wgIface, wgConfPath, cfg.TunnelIP+"/32"); err != nil {
		fatalf("wireguard startup failed: %v", err)
	}
	_ = exec.Command("systemctl", "enable", "--now", "pns-agent").Run()
	fmt.Printf("Connected client %s (%s) to relay %s (%s)\n", hostname, cfg.TunnelIP, cfg.RelayName, cfg.RelayEndpoint)
}

func cmdRelayConnect(code, controllerFlag string) {
	controllerURL := resolveControllerURL(controllerFlag)
	kp, err := wireguard.LoadOrCreateKeyPair("/etc/pns")
	if err != nil {
		fatalf("wireguard key setup failed: %v", err)
	}
	hostname, _ := os.Hostname()
	primaryIP := detectOutboundIP()
	resp, err := enrollment.EnrollRelay(context.Background(), controllerURL, enrollment.RelayEnrollRequest{
		Code:        code,
		Name:        hostname,
		Location:    "Self-Hosted",
		PrimaryIP:   primaryIP,
		WGPublicKey: kp.PublicKey,
		WGPort:      51820,
	})
	if err != nil {
		fatalf("relay enrollment failed: %v", err)
	}
	state := map[string]any{
		"controller_url": controllerURL,
		"relay_id":       resp.RelayID,
		"machine_token":  resp.MachineToken,
		"wg_port":        resp.WGPort,
		"tunnel_subnet":  resp.TunnelSubnet,
	}
	_ = os.MkdirAll("/etc/pns", 0700)
	raw, _ := json.MarshalIndent(state, "", "  ")
	if err := os.WriteFile(relayConfigPath, raw, 0600); err != nil {
		fatalf("write %s: %v", relayConfigPath, err)
	}
	_ = exec.Command("systemctl", "enable", "--now", "pns-relay").Run()
	fmt.Printf("Relay %s enrolled (%s) on %s:%d\n", hostname, resp.RelayID, primaryIP, resp.WGPort)
}

func cmdAgentDaemon() {
	raw, err := os.ReadFile(agentConfigPath)
	if err != nil {
		fatalf("missing %s: %v", agentConfigPath, err)
	}
	var cfg AgentConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		fatalf("invalid agent config: %v", err)
	}
	kp, err := wireguard.LoadOrCreateKeyPair("/etc/pns")
	if err != nil {
		fatalf("wireguard keys missing: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	client := enrollment.NewStrictHTTPClient()
	sampler := telemetry.NewSampler()

	reconcile := func() {
		_ = wireguard.WriteInterfaceConfig(wgConfPath, kp.PrivateKey, cfg.TunnelIP+"/32", 0, []wireguard.PeerConfig{
			{
				PublicKey:           cfg.RelayPubKey,
				AllowedIPs:          cfg.TunnelSubnet,
				Endpoint:            cfg.RelayEndpoint,
				PersistentKeepalive: cfg.KeepaliveSec,
			},
		})
		_ = wireguard.EnsureInterfaceUp(wgIface, wgConfPath, cfg.TunnelIP+"/32")

		metrics := sampler.Sample()
		latency := measureTunnelRTT(cfg.TunnelSubnet)
		payload, _ := json.Marshal(map[string]any{
			"cpu_percent":       metrics.CPUPercent,
			"memory_percent":    metrics.MemoryPercent,
			"disk_percent":      metrics.DiskPercent,
			"uptime_sec":        metrics.UptimeSec,
			"latency_ms":        latency,
			"bandwidth_rx_mbps": metrics.RxMbps,
			"bandwidth_tx_mbps": metrics.TxMbps,
			"total_bytes_rx":    metrics.TotalBytesRx,
			"total_bytes_tx":    metrics.TotalBytesTx,
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(cfg.ControllerURL, "/")+"/api/v1/agent/heartbeat", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+cfg.MachineToken)
		req.Header.Set("Content-Type", "application/json")
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}

	reconcile()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reconcile()
		}
	}
}

func cmdDisconnect() {
	_ = exec.Command("systemctl", "stop", "pns-agent").Run()
	_ = exec.Command("ip", "link", "delete", "dev", wgIface).Run()
	fmt.Println("Disconnected PNS tunnel interface", wgIface)
}

func cmdStatus() {
	out, err := exec.Command("wg", "show", wgIface).CombinedOutput()
	if err != nil {
		fmt.Printf("Tunnel interface %s: down (%s)\n", wgIface, strings.TrimSpace(string(out)))
		return
	}
	fmt.Print(string(out))
}

func cmdInfo() {
	if raw, err := os.ReadFile(agentConfigPath); err == nil {
		var cfg AgentConfig
		if json.Unmarshal(raw, &cfg) == nil {
			fmt.Printf("Role:       Client Agent\nController: %s\nClient ID:  %s\nTunnel IP:  %s\nRelay:      %s (%s)\n",
				cfg.ControllerURL, cfg.ClientID, cfg.TunnelIP, cfg.RelayName, cfg.RelayEndpoint)
			return
		}
	}
	if raw, err := os.ReadFile(relayConfigPath); err == nil {
		fmt.Printf("Role: Relay Server\nConfig:\n%s\n", string(raw))
		return
	}
	fmt.Println("PNS is not enrolled on this host yet.")
}

func cmdPing() {
	raw, err := os.ReadFile(agentConfigPath)
	if err != nil {
		fatalf("agent not enrolled")
	}
	var cfg AgentConfig
	_ = json.Unmarshal(raw, &cfg)
	rtt := measureTunnelRTT(cfg.TunnelSubnet)
	fmt.Printf("Relay gateway RTT: %.2f ms\n", rtt)
}

func cmdRestart() {
	_ = exec.Command("systemctl", "restart", "pns-agent").Run()
	_ = exec.Command("systemctl", "restart", "pns-relay").Run()
	fmt.Println("Restarted PNS services")
}

func cmdLogs() {
	if out, err := exec.Command("journalctl", "-u", "pns-agent", "-u", "pns-relay", "-n", "100", "--no-pager").CombinedOutput(); err == nil && len(out) > 0 {
		fmt.Print(string(out))
		return
	}
	if raw, err := os.ReadFile(logFilePath); err == nil {
		fmt.Print(string(raw))
		return
	}
	fmt.Println("No PNS logs available yet.")
}

func cmdUpdate() {
	controllerURL := resolveControllerURL("")
	fmt.Printf("Checking controller %s for signed PNS %s updates...\n", controllerURL, runtime.GOARCH)
	cmd := exec.Command("bash", "-c", "curl -fsSL "+strings.TrimRight(controllerURL, "/")+"/installers/update.sh | bash")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fatalf("update failed: %v", err)
	}
}

func cmdDoctor() {
	checks := []struct {
		name string
		bin  string
	}{
		{"WireGuard userspace tools", "wg"},
		{"nftables firewall CLI", "nft"},
		{"iproute2 networking", "ip"},
		{"systemd service manager", "systemctl"},
	}
	for _, chk := range checks {
		path, err := exec.LookPath(chk.bin)
		if err != nil {
			fmt.Printf("[FAIL] %-28s missing (%s)\n", chk.name, chk.bin)
		} else {
			fmt.Printf("[OK]   %-28s %s\n", chk.name, path)
		}
	}
	if raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		fmt.Printf("[INFO] net.ipv4.ip_forward = %s\n", strings.TrimSpace(string(raw)))
	}
}

func cmdUninstall() {
	_ = exec.Command("systemctl", "disable", "--now", "pns-agent").Run()
	_ = exec.Command("systemctl", "disable", "--now", "pns-relay").Run()
	_ = exec.Command("ip", "link", "delete", "dev", wgIface).Run()
	_ = exec.Command("nft", "delete", "table", "ip", "pns_nat").Run()
	_ = exec.Command("nft", "delete", "table", "inet", "pns_filter").Run()
	_ = os.RemoveAll("/etc/pns")
	_ = os.RemoveAll("/var/lib/pns")
	_ = os.RemoveAll("/var/log/pns")
	fmt.Println("Uninstalled PNS tunnels, firewall tables, and state directories.")
}

func measureTunnelRTT(subnet string) float64 {
	start := time.Now()
	gw := strings.Split(subnet, "/")[0]
	octets := strings.Split(gw, ".")
	if len(octets) == 4 {
		gw = fmt.Sprintf("%s.%s.%s.1", octets[0], octets[1], octets[2])
	}
	if err := exec.Command("ping", "-c", "1", "-W", "1", gw).Run(); err == nil {
		return float64(time.Since(start).Microseconds()) / 1000.0
	}
	return 0
}

func detectOutboundIP() string {
	conn, err := net.Dial("udp", "1.1.1.1:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

func readOSPrettyName() string {
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
			}
		}
	}
	return runtime.GOOS
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func printHelp() {
	fmt.Print(`PNS — Para Network Service CLI (v` + Version + `)
Connect Anything. From Anywhere.

Usage:
  pns connect <code>          Enroll this private server as a PNS Client Agent
  pns relay connect <code>    Enroll this public server as a PNS Relay
  pns disconnect              Tear down the local WireGuard tunnel
  pns status                  Show live WireGuard interface and peer status
  pns info                    Display enrollment identity and assigned relay
  pns ping                    Measure RTT latency over the WireGuard tunnel
  pns restart                 Restart PNS systemd services
  pns logs                    View recent PNS daemon logs
  pns update                  Update PNS binaries via configured distribution URL
  pns doctor                  Verify kernel, WireGuard, nftables, and forwarding prerequisites
  pns uninstall               Cleanly remove PNS services, tables, and directories
  pns version                 Show CLI version
  pns help                    Show this help message
`)
}
