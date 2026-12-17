package telemetry

import (
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type HostMetrics struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryPercent float64 `json:"memory_percent"`
	DiskPercent   float64 `json:"disk_percent"`
	UptimeSec     int64   `json:"uptime_sec"`
	RxMbps        float64 `json:"bandwidth_rx_mbps"`
	TxMbps        float64 `json:"bandwidth_tx_mbps"`
	TotalBytesRx  uint64  `json:"total_bytes_rx"`
	TotalBytesTx  uint64  `json:"total_bytes_tx"`
}

type WGPeerStats struct {
	PublicKey     string `json:"wg_public_key"`
	LastHandshake string `json:"last_handshake,omitempty"`
	RxBytes       uint64 `json:"rx_bytes"`
	TxBytes       uint64 `json:"tx_bytes"`
}

type RuleCounter struct {
	Bytes       uint64 `json:"bytes"`
	Connections int    `json:"connections"`
}

type Sampler struct {
	mu          sync.Mutex
	prevCPUIdle uint64
	prevCPUTot  uint64
	prevRxBytes uint64
	prevTxBytes uint64
	prevTime    time.Time
}

func NewSampler() *Sampler {
	s := &Sampler{}
	idle, total := readCPUStat()
	rx, tx := readNetDevBytes()
	s.prevCPUIdle = idle
	s.prevCPUTot = total
	s.prevRxBytes = rx
	s.prevTxBytes = tx
	s.prevTime = time.Now()
	return s
}

func (s *Sampler) Sample() HostMetrics {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(s.prevTime).Seconds()
	if elapsed <= 0.1 {
		elapsed = 1
	}

	idle, total := readCPUStat()
	var cpuPct float64
	if total > s.prevCPUTot {
		dTotal := float64(total - s.prevCPUTot)
		dIdle := float64(idle - s.prevCPUIdle)
		cpuPct = (1.0 - dIdle/dTotal) * 100.0
	}
	s.prevCPUIdle = idle
	s.prevCPUTot = total

	rxBytes, txBytes := readNetDevBytes()
	var rxMbps, txMbps float64
	if rxBytes >= s.prevRxBytes {
		rxMbps = (float64(rxBytes-s.prevRxBytes) * 8.0) / (elapsed * 1_000_000.0)
	}
	if txBytes >= s.prevTxBytes {
		txMbps = (float64(txBytes-s.prevTxBytes) * 8.0) / (elapsed * 1_000_000.0)
	}
	s.prevRxBytes = rxBytes
	s.prevTxBytes = txBytes
	s.prevTime = now

	return HostMetrics{
		CPUPercent:    round2(cpuPct),
		MemoryPercent: round2(readMemPercent()),
		DiskPercent:   round2(readDiskPercent("/")),
		UptimeSec:     readUptimeSec(),
		RxMbps:        round2(rxMbps),
		TxMbps:        round2(txMbps),
		TotalBytesRx:  rxBytes,
		TotalBytesTx:  txBytes,
	}
}

func ReadWireGuardPeers(iface string) []WGPeerStats {
	out, err := exec.Command("wg", "show", iface, "dump").Output()
	if err != nil {
		return nil
	}
	var peers []WGPeerStats
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i, line := range lines {
		if i == 0 {
			continue // interface header row
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 7 {
			continue
		}
		hsSec, _ := strconv.ParseInt(fields[4], 10, 64)
		rx, _ := strconv.ParseUint(fields[5], 10, 64)
		tx, _ := strconv.ParseUint(fields[6], 10, 64)
		var hsISO string
		if hsSec > 0 {
			hsISO = time.Unix(hsSec, 0).UTC().Format(time.RFC3339)
		}
		peers = append(peers, WGPeerStats{
			PublicKey:     fields[0],
			LastHandshake: hsISO,
			RxBytes:       rx,
			TxBytes:       tx,
		})
	}
	return peers
}

func ReadNftRuleCounters() map[string]RuleCounter {
	out, err := exec.Command("nft", "-j", "list", "table", "ip", "pns_nat").Output()
	if err != nil {
		return nil
	}
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Comment string `json:"comment"`
				Expr    []struct {
					Counter *struct {
						Bytes uint64 `json:"bytes"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	res := make(map[string]RuleCounter)
	for _, entry := range doc.Nftables {
		if entry.Rule == nil || !strings.HasPrefix(entry.Rule.Comment, "pns:") {
			continue
		}
		ruleID := strings.TrimPrefix(entry.Rule.Comment, "pns:")
		if ruleID == "snat-return-path" {
			continue
		}
		var b uint64
		for _, expr := range entry.Rule.Expr {
			if expr.Counter != nil {
				b += expr.Counter.Bytes
			}
		}
		cur := res[ruleID]
		cur.Bytes += b
		res[ruleID] = cur
	}
	return res
}

func readCPUStat() (idle, total uint64) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 { // idle + iowait
					idle += v
				}
			}
			break
		}
	}
	return idle, total
}

func readMemPercent() float64 {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		case "MemAvailable:":
			availKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if totalKB == 0 {
		return 0
	}
	return (float64(totalKB-availKB) / float64(totalKB)) * 100.0
}

func readDiskPercent(mount string) float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(mount, &st); err != nil || st.Blocks == 0 {
		return 0
	}
	used := st.Blocks - st.Bavail
	return (float64(used) / float64(st.Blocks)) * 100.0
}

func readUptimeSec() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	sec, _ := strconv.ParseFloat(fields[0], 64)
	return int64(sec)
}

func readNetDevBytes() (rxTotal, txTotal uint64) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" || iface == "pns0" {
			continue // count physical/WAN interfaces to avoid double counting tunnel encapsulation
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		rxTotal += rx
		txTotal += tx
	}
	return rxTotal, txTotal
}

func round2(v float64) float64 {
	if v < 0 {
		return 0
	}
	return float64(int(v*100+0.5)) / 100.0
}
