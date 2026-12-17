package database

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ItzMePara/pns/internal/forwarding"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	Pool *pgxpool.Pool
}

func Connect(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database dsn: %w", err)
	}
	cfg.MaxConns = 25
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{Pool: pool}, nil
}

func (s *Store) Close() {
	if s.Pool != nil {
		s.Pool.Close()
	}
}

func RandomID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(b[:]))
}

type SystemSettings struct {
	ControllerURL       string `json:"controller_url"`
	NodeName            string `json:"node_name"`
	DefaultKeepaliveSec int    `json:"default_keepalive_sec"`
	SessionTTLSec       int    `json:"session_ttl_sec"`
	LoginRateLimitMax   int    `json:"login_rate_limit_max"`
	HeartbeatTimeoutSec int    `json:"heartbeat_timeout_sec"`
	AllowSystemPorts    bool   `json:"allow_system_ports"`
	AutoSyncIntervalSec int    `json:"auto_sync_interval_sec"`
	CurrentVersion      string `json:"current_version"`
	UpdateChannel       string `json:"update_channel"`
}

func DefaultSettings() SystemSettings {
	return SystemSettings{
		ControllerURL:       "",
		NodeName:            "pns-controller-01",
		DefaultKeepaliveSec: 25,
		SessionTTLSec:       43200,
		LoginRateLimitMax:   10,
		HeartbeatTimeoutSec: 45,
		AllowSystemPorts:    false,
		AutoSyncIntervalSec: 15,
		CurrentVersion:      "1.0.0",
		UpdateChannel:       "stable",
	}
}

func (s *Store) GetSettings(ctx context.Context) SystemSettings {
	out := DefaultSettings()
	var raw []byte
	if err := s.Pool.QueryRow(ctx, `SELECT value::text FROM settings WHERE key = 'system'`).Scan(&raw); err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func (s *Store) SaveSettings(ctx context.Context, cfg SystemSettings) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES ('system', $1::jsonb, NOW())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
	`, string(raw))
	return err
}

func (s *Store) LogAudit(ctx context.Context, category, severity, actor, action, target, details, ip string) {
	id := RandomID("aud")
	_, _ = s.Pool.Exec(ctx, `
		INSERT INTO audit_logs (id, category, severity, actor, action, target, details, ip_address)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, id, category, severity, actor, action, target, details, ip)
}

func (s *Store) AllocateTunnelSubnetForRelay(ctx context.Context, tx pgx.Tx) (string, error) {
	rows, err := tx.Query(ctx, `SELECT text(tunnel_subnet) FROM relays`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	used := map[string]bool{}
	for rows.Next() {
		var sub string
		if rows.Scan(&sub) == nil {
			used[sub] = true
		}
	}
	for third := 200; third <= 254; third++ {
		candidate := fmt.Sprintf("10.%d.0.0/24", third)
		if !used[candidate] {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("exhausted tunnel subnets in 10.200-254.0.0/24")
}

func (s *Store) AllocateTunnelIPForRelay(ctx context.Context, tx pgx.Tx, subnet string) (string, error) {
	prefix := "10.200.0"
	parts := strings.Split(strings.Split(subnet, "/")[0], ".")
	if len(parts) == 4 {
		prefix = strings.Join(parts[:3], ".")
	}
	rows, err := tx.Query(ctx, `SELECT host(tunnel_ip) FROM clients`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	used := map[string]bool{}
	for rows.Next() {
		var tip string
		if rows.Scan(&tip) == nil {
			used[tip] = true
		}
	}
	for host := 2; host <= 254; host++ {
		candidate := fmt.Sprintf("%s.%d", prefix, host)
		if !used[candidate] {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("no free tunnel IPs remaining in %s.0/24", prefix)
}

type BulkRuleInput struct {
	Name            string
	RelayID         string
	PublicIPID      string
	ClientID        string
	Protocol        forwarding.Protocol
	PortSpec        string
	TargetMode      string // preserve | single | offset
	TargetPort      int
	SourceCIDR      string
	Enabled         *bool
	AllowSystemPort bool
	Actor           string
	ActorIP         string
}

// CreateRulesTransactional validates and inserts all parsed port spans in a single ACID transaction,
// rolling back automatically if any port overlap or system conflict is detected.
func (s *Store) CreateRulesTransactional(ctx context.Context, items []BulkRuleInput) ([]string, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var createdIDs []string
	for _, item := range items {
		if item.Protocol != forwarding.ProtoTCP && item.Protocol != forwarding.ProtoUDP && item.Protocol != forwarding.ProtoBoth {
			return nil, fmt.Errorf("invalid protocol %q", item.Protocol)
		}
		if err := forwarding.ValidateCIDR(item.SourceCIDR); err != nil {
			return nil, err
		}
		spans, err := forwarding.ParsePortSpec(item.PortSpec)
		if err != nil {
			return nil, err
		}

		// Verify relay/public_ip/client relationship
		var ipRelayID, pubIPAddr string
		if err := tx.QueryRow(ctx, `SELECT relay_id, host(ip_address) FROM public_ips WHERE id = $1`, item.PublicIPID).Scan(&ipRelayID, &pubIPAddr); err != nil || ipRelayID != item.RelayID {
			return nil, fmt.Errorf("public IP %q does not belong to selected relay", item.PublicIPID)
		}
		var clientName, clientStatus string
		if err := tx.QueryRow(ctx, `SELECT name, status FROM clients WHERE id = $1`, item.ClientID).Scan(&clientName, &clientStatus); err != nil {
			return nil, fmt.Errorf("destination client %q not found", item.ClientID)
		}
		if clientStatus == "revoked" {
			return nil, fmt.Errorf("cannot forward traffic to revoked client %q", clientName)
		}

		rows, err := tx.Query(ctx, `
			SELECT name, protocol, public_port_start, public_port_end
			FROM forwarding_rules
			WHERE public_ip_id = $1
		`, item.PublicIPID)
		if err != nil {
			return nil, err
		}
		var existing []forwarding.ExistingAllocation
		for rows.Next() {
			var a forwarding.ExistingAllocation
			if err := rows.Scan(&a.Name, &a.Protocol, &a.PortStart, &a.PortEnd); err != nil {
				rows.Close()
				return nil, err
			}
			existing = append(existing, a)
		}
		rows.Close()

		resRows, err := tx.Query(ctx, `
			SELECT reason, protocol, start_port, end_port
			FROM reserved_ranges
			WHERE public_ip_id = $1
		`, item.PublicIPID)
		if err != nil {
			return nil, err
		}
		for resRows.Next() {
			var a forwarding.ExistingAllocation
			if err := resRows.Scan(&a.Name, &a.Protocol, &a.PortStart, &a.PortEnd); err != nil {
				resRows.Close()
				return nil, err
			}
			existing = append(existing, a)
		}
		resRows.Close()

		enabled := true
		if item.Enabled != nil {
			enabled = *item.Enabled
		}
		initialStatus := "pending"
		if !enabled {
			initialStatus = "disabled"
		}

		for _, span := range spans {
			if err := forwarding.CheckConflicts(span, item.Protocol, existing, item.AllowSystemPort); err != nil {
				return nil, err
			}
			tgtStart, tgtEnd := span.Start, span.End
			switch item.TargetMode {
			case "single":
				if item.TargetPort < 1 || item.TargetPort > 65535 {
					return nil, fmt.Errorf("target port must be 1-65535")
				}
				tgtStart, tgtEnd = item.TargetPort, item.TargetPort
			case "offset":
				width := span.End - span.Start
				tgtStart, tgtEnd = item.TargetPort, item.TargetPort+width
				if tgtStart < 1 || tgtEnd > 65535 {
					return nil, fmt.Errorf("mapped port range %d-%d out of 1-65535 bounds", tgtStart, tgtEnd)
				}
			}

			ruleID := RandomID("rule")
			label := strings.TrimSpace(item.Name)
			if label == "" {
				label = fmt.Sprintf("Forward %d", span.Start)
			} else if len(spans) > 1 {
				label = fmt.Sprintf("%s (%d)", label, span.Start)
			}

			_, err := tx.Exec(ctx, `
				INSERT INTO forwarding_rules (
					id, name, relay_id, public_ip_id, client_id, protocol,
					public_port_start, public_port_end, target_port_start, target_port_end,
					source_cidr, enabled, status
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			`, ruleID, label, item.RelayID, item.PublicIPID, item.ClientID, string(item.Protocol),
				span.Start, span.End, tgtStart, tgtEnd, item.SourceCIDR, enabled, initialStatus)
			if err != nil {
				return nil, err
			}
			existing = append(existing, forwarding.ExistingAllocation{
				Name:      label,
				Protocol:  item.Protocol,
				PortStart: span.Start,
				PortEnd:   span.End,
			})
			createdIDs = append(createdIDs, ruleID)
		}

		if _, err := tx.Exec(ctx, `UPDATE relays SET config_version = config_version + 1 WHERE id = $1`, item.RelayID); err != nil {
			return nil, err
		}
		_, _ = tx.Exec(ctx, `
			INSERT INTO audit_logs (id, category, severity, actor, action, target, details, ip_address)
			VALUES ($1, 'forwarding', 'info', $2, 'forwarding.queued', $3, $4, $5)
		`, RandomID("aud"), item.Actor, pubIPAddr+" -> "+clientName,
			fmt.Sprintf("Queued %d rule(s) for ports %q (%s)", len(spans), item.PortSpec, item.Protocol), item.ActorIP)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return createdIDs, nil
}
