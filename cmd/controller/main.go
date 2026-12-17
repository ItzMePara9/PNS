package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/ItzMePara/pns/internal/auth"
	"github.com/ItzMePara/pns/internal/database"
	"github.com/ItzMePara/pns/internal/enrollment"
	"github.com/ItzMePara/pns/internal/forwarding"
	"github.com/ItzMePara/pns/internal/monitoring"
	"github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/helmet"
	"github.com/gofiber/fiber/v2/middleware/logger"
)

var Version = "1.0.0"

var (
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)
	nodeNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,64}$`)
	emailRe    = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
)

func main() {
	resetSetup := flag.Bool("reset-setup", false, "Clear administrator accounts to re-enable first-time setup wizard")
	flag.Parse()

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL environment variable is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := database.Connect(ctx, dsn)
	if err != nil {
		log.Fatalf("database init failed: %v", err)
	}
	defer store.Close()

	if *resetSetup {
		if _, err := store.Pool.Exec(ctx, "DELETE FROM admins"); err != nil {
			log.Fatalf("failed to reset setup: %v", err)
		}
		log.Println("Administrator accounts cleared via server-side --reset-setup recovery.")
		return
	}

	sessionSecret := []byte(os.Getenv("PNS_SESSION_SECRET"))
	if len(sessionSecret) < 32 {
		sessionSecret = make([]byte, 32)
		_, _ = rand.Read(sessionSecret)
		log.Println("PNS_SESSION_SECRET unset; generated ephemeral signing key")
	}

	hub := monitoring.NewHub()
	limiter := auth.NewRateLimiter(10, 15*time.Minute)

	app := fiber.New(fiber.Config{
		AppName:               "PNS Controller " + Version,
		DisableStartupMessage: true,
		ReadTimeout:           15 * time.Second,
		WriteTimeout:          15 * time.Second,
	})
	app.Use(logger.New())
	app.Use(helmet.New())

	requireAdmin := func(c *fiber.Ctx) error {
		token := c.Cookies("pns_session")
		if authHdr := c.Get("Authorization"); strings.HasPrefix(authHdr, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		}
		claims, err := auth.VerifySession(sessionSecret, token)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "authentication required"})
		}
		if c.Method() != fiber.MethodGet && c.Method() != fiber.MethodHead {
			if c.Get("Authorization") == "" && c.Get("X-CSRF-Token") != claims.CSRF {
				return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "invalid CSRF token"})
			}
		}
		c.Locals("claims", claims)
		return c.Next()
	}

	authRelay := func(c *fiber.Ctx) (string, string, error) {
		authHdr := c.Get("Authorization")
		if !strings.HasPrefix(authHdr, "Bearer ") {
			return "", "", fiber.ErrUnauthorized
		}
		rawTok := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		sum := sha256.Sum256([]byte(rawTok))
		tokHash := hex.EncodeToString(sum[:])

		var relayID, relayName string
		if err := store.Pool.QueryRow(c.Context(), `SELECT id, name FROM relays WHERE token_hash = $1`, tokHash).Scan(&relayID, &relayName); err != nil {
			return "", "", fiber.ErrUnauthorized
		}
		return relayID, relayName, nil
	}

	refreshHeartbeats := func(ctx context.Context) {
		cfg := store.GetSettings(ctx)
		cutoff := time.Now().Add(-time.Duration(cfg.HeartbeatTimeoutSec) * time.Second)
		_, _ = store.Pool.Exec(ctx, `
			UPDATE relays
			SET status = 'offline', bandwidth_rx_mbps = 0, bandwidth_tx_mbps = 0
			WHERE status != 'offline' AND (last_heartbeat IS NULL OR last_heartbeat < $1)
		`, cutoff)
		_, _ = store.Pool.Exec(ctx, `
			UPDATE clients
			SET status = 'disconnected', bandwidth_rx_mbps = 0, bandwidth_tx_mbps = 0
			WHERE status = 'connected' AND (last_heartbeat IS NULL OR last_heartbeat < $1)
		`, cutoff)
	}

	// Health
	app.Get("/api/v1/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok", "service": "pns-controller", "version": Version})
	})

	// Split production installers
	app.Get("/installers/:script", func(c *fiber.Ctx) error {
		name := c.Params("script")
		switch name {
		case "controller.sh", "relay.sh", "agent.sh", "uninstall.sh", "update.sh":
		default:
			return c.Status(fiber.StatusNotFound).SendString("Installer not found\n")
		}
		raw, err := os.ReadFile(filepath.Join("installers", name))
		if err != nil {
			return c.Status(fiber.StatusNotFound).SendString("Installer missing\n")
		}
		cfg := store.GetSettings(c.Context())
		baseURL := cfg.ControllerURL
		if baseURL == "" {
			baseURL = c.Protocol() + "://" + c.Hostname()
		}
		content := strings.ReplaceAll(string(raw), "__PNS_CONTROLLER_URL__", baseURL)
		c.Set("Content-Type", "text/x-shellscript")
		return c.SendString(content)
	})

	// Auth status
	app.Get("/api/auth/status", func(c *fiber.Ctx) error {
		var count int
		_ = store.Pool.QueryRow(c.Context(), "SELECT COUNT(*) FROM admins").Scan(&count)
		envManaged := os.Getenv("PNS_ADMIN_PASSWORD") != ""
		token := c.Cookies("pns_session")
		if authHdr := c.Get("Authorization"); strings.HasPrefix(authHdr, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		}
		claims, err := auth.VerifySession(sessionSecret, token)
		var email string
		var totpEnabled bool
		var csrf *string
		if err == nil {
			_ = store.Pool.QueryRow(c.Context(), "SELECT email, totp_enabled FROM admins WHERE username = $1", claims.Username).Scan(&email, &totpEnabled)
			csrf = &claims.CSRF
		}
		return c.JSON(fiber.Map{
			"needs_setup":   !envManaged && count == 0,
			"env_managed":   envManaged,
			"authenticated": err == nil,
			"username": func() any {
				if err == nil {
					return claims.Username
				}
				return nil
			}(),
			"email":        email,
			"csrf_token":   csrf,
			"totp_enabled": totpEnabled,
		})
	})

	app.Post("/api/auth/setup/totp-preview", func(c *fiber.Ctx) error {
		var count int
		_ = store.Pool.QueryRow(c.Context(), "SELECT COUNT(*) FROM admins").Scan(&count)
		if count > 0 || os.Getenv("PNS_ADMIN_PASSWORD") != "" {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "setup permanently locked"})
		}
		secret, err := auth.GenerateTOTPSecret()
		if err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		return c.JSON(fiber.Map{
			"secret":      secret,
			"otpauth_url": fmt.Sprintf("otpauth://totp/PNS%%20Controller:admin?secret=%s&issuer=PNS%%20Controller", url.QueryEscape(secret)),
		})
	})

	app.Post("/api/auth/setup", func(c *fiber.Ctx) error {
		var count int
		_ = store.Pool.QueryRow(c.Context(), "SELECT COUNT(*) FROM admins").Scan(&count)
		if count > 0 || os.Getenv("PNS_ADMIN_PASSWORD") != "" {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "administrator already claimed"})
		}
		var body struct {
			Username      string `json:"username"`
			Email         string `json:"email"`
			Password      string `json:"password"`
			ControllerURL string `json:"controller_url"`
			NodeName      string `json:"node_name"`
			TOTPSecret    string `json:"totp_secret"`
			TOTPCode      string `json:"totp_code"`
		}
		if err := c.BodyParser(&body); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid payload"})
		}
		body.Username = strings.TrimSpace(body.Username)
		body.Email = strings.ToLower(strings.TrimSpace(body.Email))
		body.ControllerURL = strings.TrimSpace(body.ControllerURL)
		body.NodeName = strings.TrimSpace(body.NodeName)

		if !usernameRe.MatchString(body.Username) || !emailRe.MatchString(body.Email) || body.ControllerURL == "" || !nodeNameRe.MatchString(body.NodeName) {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "valid username, email, password, controller_url, and node_name are required"})
		}
		if !strings.HasPrefix(body.ControllerURL, "http://") && !strings.HasPrefix(body.ControllerURL, "https://") {
			body.ControllerURL = "https://" + strings.TrimRight(body.ControllerURL, "/")
		} else {
			body.ControllerURL = strings.TrimRight(body.ControllerURL, "/")
		}

		hash, err := auth.HashPassword(body.Password)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		totpEnabled := false
		if body.TOTPSecret != "" {
			if !auth.VerifyTOTP(body.TOTPSecret, body.TOTPCode, time.Now()) {
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid TOTP verification code"})
			}
			totpEnabled = true
		}
		_, err = store.Pool.Exec(c.Context(), `
			INSERT INTO admins (id, username, email, password_hash, totp_secret, totp_enabled)
			VALUES ('adm_primary', $1, $2, $3, NULLIF($4, ''), $5)
		`, body.Username, body.Email, hash, body.TOTPSecret, totpEnabled)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to store admin"})
		}

		cfg := database.DefaultSettings()
		cfg.ControllerURL = body.ControllerURL
		cfg.NodeName = body.NodeName
		cfg.CurrentVersion = Version
		_ = store.SaveSettings(c.Context(), cfg)

		store.LogAudit(c.Context(), "auth", "info", body.Username, "controller.setup_completed", body.NodeName,
			fmt.Sprintf("First-time setup completed for %s (%s) on %s.", body.Username, body.Email, body.ControllerURL), c.IP())

		tok, csrf, err := auth.SignSession(sessionSecret, body.Username, time.Duration(cfg.SessionTTLSec)*time.Second)
		if err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		c.Cookie(&fiber.Cookie{
			Name:     "pns_session",
			Value:    tok,
			HTTPOnly: true,
			Secure:   c.Protocol() == "https",
			SameSite: "Lax",
			MaxAge:   cfg.SessionTTLSec,
		})
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{
			"authenticated": true,
			"username":      body.Username,
			"email":         body.Email,
			"csrf_token":    csrf,
			"token":         tok,
			"totp_enabled":  totpEnabled,
		})
	})

	app.Post("/api/auth/login", func(c *fiber.Ctx) error {
		ip := c.IP()
		if ok, retry := limiter.Allow(ip); !ok {
			c.Set("Retry-After", retry.String())
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too many failed attempts"})
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
			TOTPCode string `json:"totp_code"`
		}
		if err := c.BodyParser(&body); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid payload"})
		}
		var storedHash, totpSecret, email string
		var totpEnabled bool
		err := store.Pool.QueryRow(c.Context(), `
			SELECT password_hash, COALESCE(totp_secret, ''), totp_enabled, email FROM admins WHERE username = $1
		`, body.Username).Scan(&storedHash, &totpSecret, &totpEnabled, &email)
		if err != nil {
			limiter.RecordFailure(ip)
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid credentials"})
		}
		ok, _ := auth.VerifyPassword(body.Password, storedHash)
		if !ok {
			limiter.RecordFailure(ip)
			store.LogAudit(c.Context(), "auth", "warning", body.Username, "auth.login_failed", "admin-console", "Invalid credentials.", ip)
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid credentials"})
		}
		if totpEnabled && !auth.VerifyTOTP(totpSecret, body.TOTPCode, time.Now()) {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "valid TOTP code required", "totp_required": true})
		}
		limiter.Reset(ip)
		cfg := store.GetSettings(c.Context())
		tok, csrf, err := auth.SignSession(sessionSecret, body.Username, time.Duration(cfg.SessionTTLSec)*time.Second)
		if err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		c.Cookie(&fiber.Cookie{
			Name:     "pns_session",
			Value:    tok,
			HTTPOnly: true,
			Secure:   c.Protocol() == "https",
			SameSite: "Lax",
			MaxAge:   cfg.SessionTTLSec,
		})
		store.LogAudit(c.Context(), "auth", "info", body.Username, "auth.login_success", "admin-console", "Administrator authenticated.", ip)
		return c.JSON(fiber.Map{"authenticated": true, "username": body.Username, "email": email, "csrf_token": csrf, "token": tok, "totp_enabled": totpEnabled})
	})

	app.Post("/api/auth/logout", requireAdmin, func(c *fiber.Ctx) error {
		c.ClearCookie("pns_session")
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/auth/password", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if err := c.BodyParser(&body); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid payload"})
		}
		var storedHash string
		if err := store.Pool.QueryRow(c.Context(), `SELECT password_hash FROM admins WHERE username = $1`, claims.Username).Scan(&storedHash); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "admin account not found"})
		}
		ok, _ := auth.VerifyPassword(body.CurrentPassword, storedHash)
		if !ok {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "current password incorrect"})
		}
		newHash, err := auth.HashPassword(body.NewPassword)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		_, _ = store.Pool.Exec(c.Context(), `UPDATE admins SET password_hash = $1, updated_at = NOW() WHERE username = $2`, newHash, claims.Username)
		store.LogAudit(c.Context(), "auth", "info", claims.Username, "admin.password_changed", claims.Username, "Administrator password rotated.", c.IP())
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/auth/totp/setup", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		secret, err := auth.GenerateTOTPSecret()
		if err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		_, _ = store.Pool.Exec(c.Context(), `UPDATE admins SET totp_secret = $1, totp_enabled = FALSE, updated_at = NOW() WHERE username = $2`, secret, claims.Username)
		otpauth := fmt.Sprintf("otpauth://totp/PNS%%20Controller:%s?secret=%s&issuer=PNS%%20Controller", url.QueryEscape(claims.Username), url.QueryEscape(secret))
		return c.JSON(fiber.Map{"secret": secret, "otpauth_url": otpauth})
	})

	app.Post("/api/auth/totp/enable", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			Code string `json:"code"`
		}
		_ = c.BodyParser(&body)
		var secret string
		if err := store.Pool.QueryRow(c.Context(), `SELECT COALESCE(totp_secret, '') FROM admins WHERE username = $1`, claims.Username).Scan(&secret); err != nil || secret == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "initialize TOTP setup first"})
		}
		if !auth.VerifyTOTP(secret, body.Code, time.Now()) {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid TOTP verification code"})
		}
		_, _ = store.Pool.Exec(c.Context(), `UPDATE admins SET totp_enabled = TRUE, updated_at = NOW() WHERE username = $1`, claims.Username)
		store.LogAudit(c.Context(), "auth", "info", claims.Username, "admin.totp_enabled", claims.Username, "Enabled 2FA TOTP.", c.IP())
		return c.JSON(fiber.Map{"ok": true, "totp_enabled": true})
	})

	app.Post("/api/auth/totp/disable", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			Code string `json:"code"`
		}
		_ = c.BodyParser(&body)
		var secret string
		var enabled bool
		_ = store.Pool.QueryRow(c.Context(), `SELECT COALESCE(totp_secret, ''), totp_enabled FROM admins WHERE username = $1`, claims.Username).Scan(&secret, &enabled)
		if enabled && !auth.VerifyTOTP(secret, body.Code, time.Now()) {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "valid current TOTP code required"})
		}
		_, _ = store.Pool.Exec(c.Context(), `UPDATE admins SET totp_enabled = FALSE, totp_secret = NULL, updated_at = NOW() WHERE username = $1`, claims.Username)
		store.LogAudit(c.Context(), "auth", "warning", claims.Username, "admin.totp_disabled", claims.Username, "Disabled 2FA TOTP.", c.IP())
		return c.JSON(fiber.Map{"ok": true, "totp_enabled": false})
	})

	// Overview
	app.Get("/api/overview", requireAdmin, func(c *fiber.Ctx) error {
		refreshHeartbeats(c.Context())
		var totalRelays, onlineRelays, totalClients, connectedClients, totalRules, activeRules, failedRules, activeConns int
		var rxMbps, txMbps float64
		var totalBytes int64
		_ = store.Pool.QueryRow(c.Context(), `
			SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'online'),
			       COALESCE(SUM(bandwidth_rx_mbps), 0), COALESCE(SUM(bandwidth_tx_mbps), 0),
			       COALESCE(SUM(total_bytes_rx + total_bytes_tx), 0)
			FROM relays
		`).Scan(&totalRelays, &onlineRelays, &rxMbps, &txMbps, &totalBytes)
		_ = store.Pool.QueryRow(c.Context(), `SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'connected') FROM clients`).Scan(&totalClients, &connectedClients)
		_ = store.Pool.QueryRow(c.Context(), `
			SELECT COUNT(*), COUNT(*) FILTER (WHERE enabled AND status = 'active'),
			       COUNT(*) FILTER (WHERE status = 'failed'), COALESCE(SUM(active_connections), 0)
			FROM forwarding_rules
		`).Scan(&totalRules, &activeRules, &failedRules, &activeConns)

		relayRows, _ := store.Pool.Query(c.Context(), `
			SELECT id, name, location, host(primary_ip), status, cpu_percent, memory_percent, disk_percent, uptime_sec,
			       bandwidth_rx_mbps, bandwidth_tx_mbps, total_bytes_rx, total_bytes_tx, last_heartbeat, config_version
			FROM relays ORDER BY name ASC
		`)
		defer relayRows.Close()
		relays := []fiber.Map{}
		for relayRows.Next() {
			var id, name, loc, ip, st string
			var cpu, mem, disk, rRx, rTx float64
			var up, tRx, tTx int64
			var cfgVer int
			var hb *time.Time
			if relayRows.Scan(&id, &name, &loc, &ip, &st, &cpu, &mem, &disk, &up, &rRx, &rTx, &tRx, &tTx, &hb, &cfgVer) == nil {
				relays = append(relays, fiber.Map{
					"id": id, "name": name, "location": loc, "primary_ip": ip, "status": st,
					"cpu_percent": cpu, "memory_percent": mem, "disk_percent": disk, "uptime_sec": up,
					"bandwidth_rx_mbps": rRx, "bandwidth_tx_mbps": rTx, "total_bytes_rx": tRx, "total_bytes_tx": tTx,
					"last_heartbeat": hb, "config_version": cfgVer,
				})
			}
		}

		telRows, _ := store.Pool.Query(c.Context(), `
			SELECT recorded_at, SUM(rx_mbps), SUM(tx_mbps)
			FROM telemetry_samples GROUP BY recorded_at ORDER BY recorded_at DESC LIMIT 60
		`)
		defer telRows.Close()
		telemetry := []fiber.Map{}
		for telRows.Next() {
			var ts time.Time
			var rx, tx float64
			if telRows.Scan(&ts, &rx, &tx) == nil {
				telemetry = append(telemetry, fiber.Map{"timestamp": ts, "rxMbps": rx, "txMbps": tx})
			}
		}

		audRows, _ := store.Pool.Query(c.Context(), `
			SELECT id, category, severity, actor, action, target, details, ip_address, created_at
			FROM audit_logs ORDER BY created_at DESC LIMIT 12
		`)
		defer audRows.Close()
		recentAudit := []fiber.Map{}
		for audRows.Next() {
			var id, cat, sev, act, action, tgt, det, ip string
			var ts time.Time
			if audRows.Scan(&id, &cat, &sev, &act, &action, &tgt, &det, &ip, &ts) == nil {
				recentAudit = append(recentAudit, fiber.Map{
					"id": id, "category": cat, "severity": sev, "actor": act, "action": action,
					"target": tgt, "details": det, "ip_address": ip, "created_at": ts,
				})
			}
		}

		return c.JSON(fiber.Map{
			"stats": fiber.Map{
				"total_relays":          totalRelays,
				"online_relays":         onlineRelays,
				"total_clients":         totalClients,
				"connected_clients":     connectedClients,
				"total_rules":           totalRules,
				"active_rules":          activeRules,
				"failed_rules":          failedRules,
				"throughput_rx_mbps":    rxMbps,
				"throughput_tx_mbps":    txMbps,
				"total_bandwidth_bytes": totalBytes,
				"active_connections":    activeConns,
			},
			"relays":       relays,
			"telemetry":    telemetry,
			"recent_audit": recentAudit,
		})
	})

	// Relays admin endpoints
	app.Get("/api/relays", requireAdmin, func(c *fiber.Ctx) error {
		refreshHeartbeats(c.Context())
		rows, _ := store.Pool.Query(c.Context(), `
			SELECT r.id, r.name, r.location, host(r.primary_ip), r.wg_public_key, r.wg_port, text(r.tunnel_subnet),
			       r.status, r.cpu_percent, r.memory_percent, r.disk_percent, r.uptime_sec,
			       r.bandwidth_rx_mbps, r.bandwidth_tx_mbps, r.total_bytes_rx, r.total_bytes_tx,
			       r.available_port_range, r.last_heartbeat, r.config_version, r.created_at,
			       (SELECT COUNT(*) FROM clients c WHERE c.relay_id = r.id),
			       (SELECT COUNT(*) FROM forwarding_rules f WHERE f.relay_id = r.id AND f.enabled = TRUE)
			FROM relays r ORDER BY r.created_at ASC
		`)
		defer rows.Close()
		relays := []fiber.Map{}
		for rows.Next() {
			var id, name, loc, ip, pk, sub, st, pool string
			var wgp, cfgVer, cliCnt, ruleCnt int
			var cpu, mem, disk, rx, tx float64
			var up, tRx, tTx int64
			var hb *time.Time
			var created time.Time
			if rows.Scan(&id, &name, &loc, &ip, &pk, &wgp, &sub, &st, &cpu, &mem, &disk, &up, &rx, &tx, &tRx, &tTx, &pool, &hb, &cfgVer, &created, &cliCnt, &ruleCnt) == nil {
				relays = append(relays, fiber.Map{
					"id": id, "name": name, "location": loc, "primary_ip": ip, "wg_public_key": pk, "wg_port": wgp,
					"tunnel_subnet": sub, "status": st, "cpu_percent": cpu, "memory_percent": mem, "disk_percent": disk,
					"uptime_sec": up, "bandwidth_rx_mbps": rx, "bandwidth_tx_mbps": tx, "total_bytes_rx": tRx,
					"total_bytes_tx": tTx, "available_port_range": pool, "last_heartbeat": hb, "config_version": cfgVer,
					"created_at": created, "client_count": cliCnt, "active_rule_count": ruleCnt,
				})
			}
		}
		ipRows, _ := store.Pool.Query(c.Context(), `
			SELECT id, relay_id, host(ip_address), interface_name, is_primary, notes, created_at
			FROM public_ips ORDER BY is_primary DESC, ip_address ASC
		`)
		defer ipRows.Close()
		publicIPs := []fiber.Map{}
		for ipRows.Next() {
			var id, rid, ip, iface, notes string
			var prim bool
			var created time.Time
			if ipRows.Scan(&id, &rid, &ip, &iface, &prim, &notes, &created) == nil {
				publicIPs = append(publicIPs, fiber.Map{
					"id": id, "relay_id": rid, "ip_address": ip, "interface_name": iface,
					"is_primary": prim, "notes": notes, "created_at": created,
				})
			}
		}
		return c.JSON(fiber.Map{"relays": relays, "public_ips": publicIPs})
	})

	app.Patch("/api/relays/:id", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			Location           string `json:"location"`
			AvailablePortRange string `json:"available_port_range"`
		}
		_ = c.BodyParser(&body)
		var name string
		if err := store.Pool.QueryRow(c.Context(), `
			UPDATE relays SET location = COALESCE(NULLIF($1, ''), location),
			                  available_port_range = COALESCE(NULLIF($2, ''), available_port_range)
			WHERE id = $3 RETURNING name
		`, strings.TrimSpace(body.Location), strings.TrimSpace(body.AvailablePortRange), c.Params("id")).Scan(&name); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "relay not found"})
		}
		store.LogAudit(c.Context(), "infrastructure", "info", claims.Username, "relay.updated", name, "Updated relay metadata.", c.IP())
		hub.Broadcast("relay:updated", fiber.Map{"id": c.Params("id")})
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/relays/:id/sync", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var name string
		var cfgVer int
		if err := store.Pool.QueryRow(c.Context(), `
			UPDATE relays SET config_version = config_version + 1 WHERE id = $1 RETURNING name, config_version
		`, c.Params("id")).Scan(&name, &cfgVer); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "relay not found"})
		}
		store.LogAudit(c.Context(), "infrastructure", "info", claims.Username, "relay.sync_queued", name, fmt.Sprintf("Queued sync v%d", cfgVer), c.IP())
		hub.Broadcast("relay:updated", fiber.Map{"id": c.Params("id")})
		return c.JSON(fiber.Map{"ok": true, "config_version": cfgVer})
	})

	app.Delete("/api/relays/:id", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var name string
		if err := store.Pool.QueryRow(c.Context(), `DELETE FROM relays WHERE id = $1 RETURNING name`, c.Params("id")).Scan(&name); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "relay not found"})
		}
		store.LogAudit(c.Context(), "infrastructure", "warning", claims.Username, "relay.deleted", name, "Deleted relay node.", c.IP())
		hub.Broadcast("relay:updated", fiber.Map{"id": c.Params("id"), "deleted": true})
		return c.JSON(fiber.Map{"ok": true})
	})

	// Public IPs & Reserved Ranges
	app.Get("/api/public-ips", requireAdmin, func(c *fiber.Ctx) error {
		ipRows, _ := store.Pool.Query(c.Context(), `
			SELECT p.id, p.relay_id, host(p.ip_address), p.interface_name, p.is_primary, p.notes, p.created_at,
			       r.name, r.location
			FROM public_ips p JOIN relays r ON r.id = p.relay_id
			ORDER BY r.name ASC, p.is_primary DESC, p.ip_address ASC
		`)
		defer ipRows.Close()
		ips := []fiber.Map{}
		for ipRows.Next() {
			var id, rid, addr, iface, notes, rname, rloc string
			var prim bool
			var created time.Time
			if ipRows.Scan(&id, &rid, &addr, &iface, &prim, &notes, &created, &rname, &rloc) == nil {
				ips = append(ips, fiber.Map{
					"id": id, "relay_id": rid, "ip_address": addr, "interface_name": iface,
					"is_primary": prim, "notes": notes, "created_at": created,
					"relay_name": rname, "relay_location": rloc,
				})
			}
		}

		resRows, _ := store.Pool.Query(c.Context(), `SELECT id, public_ip_id, start_port, end_port, protocol, reason, created_at FROM reserved_ranges ORDER BY start_port ASC`)
		defer resRows.Close()
		reserved := []fiber.Map{}
		for resRows.Next() {
			var id, pid, proto, reason string
			var sp, ep int
			var created time.Time
			if resRows.Scan(&id, &pid, &sp, &ep, &proto, &reason, &created) == nil {
				reserved = append(reserved, fiber.Map{
					"id": id, "public_ip_id": pid, "start_port": sp, "end_port": ep,
					"protocol": proto, "reason": reason, "created_at": created,
				})
			}
		}

		ruleRows, _ := store.Pool.Query(c.Context(), `SELECT id, name, public_ip_id, protocol, public_port_start, public_port_end, enabled, status FROM forwarding_rules ORDER BY public_port_start ASC`)
		defer ruleRows.Close()
		rules := []fiber.Map{}
		for ruleRows.Next() {
			var id, name, pid, proto, status string
			var ps, pe int
			var en bool
			if ruleRows.Scan(&id, &name, &pid, &proto, &ps, &pe, &en, &status) == nil {
				rules = append(rules, fiber.Map{
					"id": id, "name": name, "public_ip_id": pid, "protocol": proto,
					"public_port_start": ps, "public_port_end": pe, "enabled": en, "status": status,
				})
			}
		}
		return c.JSON(fiber.Map{"public_ips": ips, "reserved_ranges": reserved, "rules": rules})
	})

	app.Post("/api/public-ips", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			RelayID       string `json:"relay_id"`
			IPAddress     string `json:"ip_address"`
			InterfaceName string `json:"interface_name"`
			Notes         string `json:"notes"`
		}
		if err := c.BodyParser(&body); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid payload"})
		}
		if err := forwarding.ValidateIPv4(body.IPAddress); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		if body.InterfaceName == "" {
			body.InterfaceName = "eth0"
		}
		if err := forwarding.ValidateInterfaceName(body.InterfaceName); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		id := database.RandomID("ip")
		if _, err := store.Pool.Exec(c.Context(), `
			INSERT INTO public_ips (id, relay_id, ip_address, interface_name, is_primary, notes)
			VALUES ($1, $2, $3, $4, FALSE, $5)
		`, id, body.RelayID, body.IPAddress, body.InterfaceName, body.Notes); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		store.LogAudit(c.Context(), "infrastructure", "info", claims.Username, "public_ip.added", body.IPAddress, "Bound secondary public IP.", c.IP())
		hub.Broadcast("ip:updated", fiber.Map{"id": id})
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": id, "relay_id": body.RelayID, "ip_address": body.IPAddress, "interface_name": body.InterfaceName})
	})

	app.Delete("/api/public-ips/:id", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var ipAddr string
		var prim bool
		if err := store.Pool.QueryRow(c.Context(), `SELECT host(ip_address), is_primary FROM public_ips WHERE id = $1`, c.Params("id")).Scan(&ipAddr, &prim); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "public IP not found"})
		}
		if prim {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "cannot delete primary relay IP"})
		}
		_, _ = store.Pool.Exec(c.Context(), `DELETE FROM public_ips WHERE id = $1`, c.Params("id"))
		store.LogAudit(c.Context(), "infrastructure", "warning", claims.Username, "public_ip.removed", ipAddr, "Removed public IP.", c.IP())
		hub.Broadcast("ip:updated", fiber.Map{"id": c.Params("id"), "deleted": true})
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/reserved-ranges", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			PublicIPID string              `json:"public_ip_id"`
			StartPort  int                 `json:"start_port"`
			EndPort    int                 `json:"end_port"`
			Protocol   forwarding.Protocol `json:"protocol"`
			Reason     string              `json:"reason"`
		}
		if err := c.BodyParser(&body); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid payload"})
		}
		if body.EndPort == 0 {
			body.EndPort = body.StartPort
		}
		if body.Protocol == "" {
			body.Protocol = forwarding.ProtoBoth
		}
		if body.StartPort < 1 || body.EndPort > 65535 || body.StartPort > body.EndPort {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid port range"})
		}
		var conflictName string
		err := store.Pool.QueryRow(c.Context(), `
			SELECT name FROM forwarding_rules
			WHERE public_ip_id = $1 AND NOT (public_port_end < $2 OR public_port_start > $3)
			  AND (protocol = 'both' OR $4 = 'both' OR protocol = $4)
			LIMIT 1
		`, body.PublicIPID, body.StartPort, body.EndPort, string(body.Protocol)).Scan(&conflictName)
		if err == nil {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": fmt.Sprintf("overlaps existing rule %q", conflictName)})
		}
		id := database.RandomID("res")
		if _, err := store.Pool.Exec(c.Context(), `
			INSERT INTO reserved_ranges (id, public_ip_id, start_port, end_port, protocol, reason)
			VALUES ($1, $2, $3, $4, $5, $6)
		`, id, body.PublicIPID, body.StartPort, body.EndPort, string(body.Protocol), body.Reason); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		store.LogAudit(c.Context(), "infrastructure", "info", claims.Username, "ip.range_reserved", fmt.Sprintf("%d-%d", body.StartPort, body.EndPort), body.Reason, c.IP())
		hub.Broadcast("ip:updated", fiber.Map{"id": id})
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"id": id})
	})

	app.Delete("/api/reserved-ranges/:id", requireAdmin, func(c *fiber.Ctx) error {
		_, _ = store.Pool.Exec(c.Context(), `DELETE FROM reserved_ranges WHERE id = $1`, c.Params("id"))
		hub.Broadcast("ip:updated", fiber.Map{"id": c.Params("id")})
		return c.JSON(fiber.Map{"ok": true})
	})

	// Clients admin endpoints
	app.Get("/api/clients", requireAdmin, func(c *fiber.Ctx) error {
		refreshHeartbeats(c.Context())
		rows, _ := store.Pool.Query(c.Context(), `
			SELECT c.id, c.name, c.hostname, c.os_info, c.arch, COALESCE(c.relay_id, ''), host(c.tunnel_ip), c.wg_public_key,
			       c.keepalive_sec, c.status, c.cpu_percent, c.memory_percent, c.disk_percent, c.uptime_sec,
			       c.latency_ms, c.bandwidth_rx_mbps, c.bandwidth_tx_mbps, c.total_bytes_rx, c.total_bytes_tx,
			       c.last_handshake, c.last_heartbeat, c.created_at, COALESCE(r.name, ''), COALESCE(host(r.primary_ip), ''),
			       (SELECT COUNT(*) FROM forwarding_rules f WHERE f.client_id = c.id AND f.enabled = TRUE)
			FROM clients c LEFT JOIN relays r ON r.id = c.relay_id ORDER BY c.created_at ASC
		`)
		defer rows.Close()
		clients := []fiber.Map{}
		for rows.Next() {
			var id, name, host, osInfo, arch, rid, tip, pk, st, rname, rip string
			var ka, rules int
			var cpu, mem, disk, lat, rx, tx float64
			var up, tRx, tTx int64
			var hs, hb *time.Time
			var created time.Time
			if rows.Scan(&id, &name, &host, &osInfo, &arch, &rid, &tip, &pk, &ka, &st, &cpu, &mem, &disk, &up, &lat, &rx, &tx, &tRx, &tTx, &hs, &hb, &created, &rname, &rip, &rules) == nil {
				clients = append(clients, fiber.Map{
					"id": id, "name": name, "hostname": host, "os_info": osInfo, "arch": arch,
					"relay_id": rid, "tunnel_ip": tip, "wg_public_key": pk, "keepalive_sec": ka, "status": st,
					"cpu_percent": cpu, "memory_percent": mem, "disk_percent": disk, "uptime_sec": up,
					"latency_ms": lat, "bandwidth_rx_mbps": rx, "bandwidth_tx_mbps": tx,
					"total_bytes_rx": tRx, "total_bytes_tx": tTx, "last_handshake": hs, "last_heartbeat": hb,
					"created_at": created, "relay_name": rname, "relay_ip": rip, "active_rule_count": rules,
				})
			}
		}
		return c.JSON(fiber.Map{"clients": clients})
	})

	app.Patch("/api/clients/:id", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			Status  string `json:"status"`
			RelayID string `json:"relay_id"`
		}
		_ = c.BodyParser(&body)
		var name, relayID string
		if err := store.Pool.QueryRow(c.Context(), `
			UPDATE clients SET status = COALESCE(NULLIF($1, ''), status),
			                   relay_id = COALESCE(NULLIF($2, ''), relay_id)
			WHERE id = $3 RETURNING name, COALESCE(relay_id, '')
		`, body.Status, body.RelayID, c.Params("id")).Scan(&name, &relayID); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "client not found"})
		}
		if body.Status == "revoked" {
			_, _ = store.Pool.Exec(c.Context(), `UPDATE forwarding_rules SET enabled = FALSE, status = 'disabled', updated_at = NOW() WHERE client_id = $1`, c.Params("id"))
		}
		if relayID != "" {
			_, _ = store.Pool.Exec(c.Context(), `UPDATE relays SET config_version = config_version + 1 WHERE id = $1`, relayID)
		}
		store.LogAudit(c.Context(), "infrastructure", "info", claims.Username, "client.updated", name, fmt.Sprintf("Status set to %s", body.Status), c.IP())
		hub.Broadcast("client:updated", fiber.Map{"id": c.Params("id")})
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Delete("/api/clients/:id", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var name, relayID string
		if err := store.Pool.QueryRow(c.Context(), `DELETE FROM clients WHERE id = $1 RETURNING name, COALESCE(relay_id, '')`, c.Params("id")).Scan(&name, &relayID); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "client not found"})
		}
		if relayID != "" {
			_, _ = store.Pool.Exec(c.Context(), `UPDATE relays SET config_version = config_version + 1 WHERE id = $1`, relayID)
		}
		store.LogAudit(c.Context(), "infrastructure", "warning", claims.Username, "client.deleted", name, "Deleted client.", c.IP())
		hub.Broadcast("client:updated", fiber.Map{"id": c.Params("id"), "deleted": true})
		return c.JSON(fiber.Map{"ok": true})
	})

	// Forwarding Rules admin endpoints
	app.Get("/api/rules", requireAdmin, func(c *fiber.Ctx) error {
		rows, _ := store.Pool.Query(c.Context(), `
			SELECT f.id, f.name, f.relay_id, r.name, f.public_ip_id, host(p.ip_address),
			       f.client_id, cl.name, host(cl.tunnel_ip), f.protocol,
			       f.public_port_start, f.public_port_end, f.target_port_start, f.target_port_end,
			       text(f.source_cidr), f.enabled, f.status, f.last_error, f.bytes_forwarded,
			       f.active_connections, f.applied_at, f.created_at, f.updated_at
			FROM forwarding_rules f
			JOIN relays r ON r.id = f.relay_id
			JOIN public_ips p ON p.id = f.public_ip_id
			JOIN clients cl ON cl.id = f.client_id
			ORDER BY f.created_at DESC, f.public_port_start ASC
		`)
		defer rows.Close()
		rules := []fiber.Map{}
		for rows.Next() {
			var id, name, rid, rname, pid, pubIP, cid, cname, tip, proto, cidr, st, lerr string
			var ps, pe, ts, te, conns int
			var en bool
			var bytesFwd int64
			var appAt *time.Time
			var created, updated time.Time
			if rows.Scan(&id, &name, &rid, &rname, &pid, &pubIP, &cid, &cname, &tip, &proto, &ps, &pe, &ts, &te, &cidr, &en, &st, &lerr, &bytesFwd, &conns, &appAt, &created, &updated) == nil {
				rules = append(rules, fiber.Map{
					"id": id, "name": name, "relay_id": rid, "relay_name": rname, "public_ip_id": pid, "public_ip": pubIP,
					"client_id": cid, "client_name": cname, "client_tunnel_ip": tip, "protocol": proto,
					"public_port_start": ps, "public_port_end": pe, "target_port_start": ts, "target_port_end": te,
					"source_cidr": cidr, "enabled": en, "status": st, "last_error": lerr, "bytes_forwarded": bytesFwd,
					"active_connections": conns, "applied_at": appAt, "created_at": created, "updated_at": updated,
				})
			}
		}
		return c.JSON(fiber.Map{"rules": rules})
	})

	app.Post("/api/rules", requireAdmin, func(c *fiber.Ctx) error {
		var body struct {
			Name             string              `json:"name"`
			RelayID          string              `json:"relay_id"`
			PublicIPID       string              `json:"public_ip_id"`
			ClientID         string              `json:"client_id"`
			Protocol         forwarding.Protocol `json:"protocol"`
			PortSpec         string              `json:"port_spec"`
			SourceCIDR       string              `json:"source_cidr"`
			AllowSystemPorts bool                `json:"allow_system_ports"`
			TargetMapping    struct {
				Mode       string `json:"mode"`
				TargetPort int    `json:"targetPort"`
			} `json:"target_mapping"`
		}
		if err := c.BodyParser(&body); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid payload"})
		}
		claims := c.Locals("claims").(*auth.SessionClaims)
		if body.SourceCIDR == "" {
			body.SourceCIDR = "0.0.0.0/0"
		}
		ids, err := store.CreateRulesTransactional(c.Context(), []database.BulkRuleInput{{
			Name: body.Name, RelayID: body.RelayID, PublicIPID: body.PublicIPID, ClientID: body.ClientID,
			Protocol: body.Protocol, PortSpec: body.PortSpec, TargetMode: body.TargetMapping.Mode,
			TargetPort: body.TargetMapping.TargetPort, SourceCIDR: body.SourceCIDR,
			AllowSystemPort: body.AllowSystemPorts, Actor: claims.Username, ActorIP: c.IP(),
		}})
		if err != nil {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error()})
		}
		hub.Broadcast("rule:updated", fiber.Map{"created": len(ids)})
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"rule_ids": ids, "rules": ids})
	})

	app.Post("/api/rules/bulk", requireAdmin, func(c *fiber.Ctx) error {
		var body struct {
			Items []struct {
				Name             string              `json:"name"`
				RelayID          string              `json:"relay_id"`
				PublicIPID       string              `json:"public_ip_id"`
				ClientID         string              `json:"client_id"`
				Protocol         forwarding.Protocol `json:"protocol"`
				PortSpec         string              `json:"port_spec"`
				SourceCIDR       string              `json:"source_cidr"`
				AllowSystemPorts bool                `json:"allow_system_ports"`
				TargetMapping    struct {
					Mode       string `json:"mode"`
					TargetPort int    `json:"targetPort"`
				} `json:"target_mapping"`
			} `json:"items"`
		}
		if err := c.BodyParser(&body); err != nil || len(body.Items) == 0 {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "items array required"})
		}
		claims := c.Locals("claims").(*auth.SessionClaims)
		var inputs []database.BulkRuleInput
		for _, item := range body.Items {
			cidr := item.SourceCIDR
			if cidr == "" {
				cidr = "0.0.0.0/0"
			}
			inputs = append(inputs, database.BulkRuleInput{
				Name: item.Name, RelayID: item.RelayID, PublicIPID: item.PublicIPID, ClientID: item.ClientID,
				Protocol: item.Protocol, PortSpec: item.PortSpec, TargetMode: item.TargetMapping.Mode,
				TargetPort: item.TargetMapping.TargetPort, SourceCIDR: cidr,
				AllowSystemPort: item.AllowSystemPorts, Actor: claims.Username, ActorIP: c.IP(),
			})
		}
		ids, err := store.CreateRulesTransactional(c.Context(), inputs)
		if err != nil {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error()})
		}
		hub.Broadcast("rule:updated", fiber.Map{"created": len(ids)})
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"rule_ids": ids, "rules": ids})
	})

	app.Post("/api/rules/auto-allocate", requireAdmin, func(c *fiber.Ctx) error {
		var body struct {
			PublicIPID string              `json:"public_ip_id"`
			Protocol   forwarding.Protocol `json:"protocol"`
			RangeStart int                 `json:"range_start"`
			RangeEnd   int                 `json:"range_end"`
		}
		_ = c.BodyParser(&body)
		if body.RangeStart == 0 {
			body.RangeStart = 20000
		}
		if body.RangeEnd == 0 {
			body.RangeEnd = 40000
		}
		rows, _ := store.Pool.Query(c.Context(), `
			SELECT name, protocol, public_port_start, public_port_end FROM forwarding_rules WHERE public_ip_id = $1
		`, body.PublicIPID)
		defer rows.Close()
		var existing []forwarding.ExistingAllocation
		for rows.Next() {
			var a forwarding.ExistingAllocation
			if rows.Scan(&a.Name, &a.Protocol, &a.PortStart, &a.PortEnd) == nil {
				existing = append(existing, a)
			}
		}
		for p := body.RangeStart; p <= body.RangeEnd; p++ {
			span := forwarding.PortSpan{Start: p, End: p}
			if forwarding.CheckConflicts(span, body.Protocol, existing, false) == nil {
				return c.JSON(fiber.Map{"blocks": []forwarding.PortSpan{span}, "port_spec": fmt.Sprintf("%d", p)})
			}
		}
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "no free ports available in requested range"})
	})

	app.Patch("/api/rules/:id", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			Name       *string `json:"name"`
			Enabled    *bool   `json:"enabled"`
			SourceCIDR *string `json:"source_cidr"`
		}
		_ = c.BodyParser(&body)
		var curName, curCIDR, relayID string
		var curEn bool
		if err := store.Pool.QueryRow(c.Context(), `SELECT name, text(source_cidr), enabled, relay_id FROM forwarding_rules WHERE id = $1`, c.Params("id")).Scan(&curName, &curCIDR, &curEn, &relayID); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "rule not found"})
		}
		if body.Name != nil {
			curName = strings.TrimSpace(*body.Name)
		}
		if body.SourceCIDR != nil {
			if err := forwarding.ValidateCIDR(*body.SourceCIDR); err != nil {
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
			}
			curCIDR = *body.SourceCIDR
		}
		if body.Enabled != nil {
			curEn = *body.Enabled
		}
		status := "pending"
		if !curEn {
			status = "disabled"
		}
		_, _ = store.Pool.Exec(c.Context(), `
			UPDATE forwarding_rules SET name = $1, source_cidr = $2, enabled = $3, status = $4, last_error = '', updated_at = NOW()
			WHERE id = $5
		`, curName, curCIDR, curEn, status, c.Params("id"))
		_, _ = store.Pool.Exec(c.Context(), `UPDATE relays SET config_version = config_version + 1 WHERE id = $1`, relayID)
		store.LogAudit(c.Context(), "forwarding", "info", claims.Username, "forwarding.updated", curName, "Rule updated.", c.IP())
		hub.Broadcast("rule:updated", fiber.Map{"id": c.Params("id")})
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/rules/bulk-action", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			IDs    []string `json:"ids"`
			Action string   `json:"action"`
		}
		if err := c.BodyParser(&body); err != nil || len(body.IDs) == 0 {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "ids required"})
		}
		switch body.Action {
		case "delete":
			_, _ = store.Pool.Exec(c.Context(), `DELETE FROM forwarding_rules WHERE id = ANY($1)`, body.IDs)
		case "enable":
			_, _ = store.Pool.Exec(c.Context(), `UPDATE forwarding_rules SET enabled = TRUE, status = 'pending', last_error = '', updated_at = NOW() WHERE id = ANY($1)`, body.IDs)
		case "disable":
			_, _ = store.Pool.Exec(c.Context(), `UPDATE forwarding_rules SET enabled = FALSE, status = 'disabled', last_error = '', updated_at = NOW() WHERE id = ANY($1)`, body.IDs)
		default:
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid action"})
		}
		_, _ = store.Pool.Exec(c.Context(), `UPDATE relays SET config_version = config_version + 1`)
		store.LogAudit(c.Context(), "forwarding", "info", claims.Username, "forwarding.bulk_"+body.Action, fmt.Sprintf("%d rules", len(body.IDs)), "Bulk rule action executed.", c.IP())
		hub.Broadcast("rule:updated", fiber.Map{"bulk": body.Action})
		return c.JSON(fiber.Map{"ok": true, "count": len(body.IDs)})
	})

	app.Delete("/api/rules/:id", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var name, relayID string
		if err := store.Pool.QueryRow(c.Context(), `DELETE FROM forwarding_rules WHERE id = $1 RETURNING name, relay_id`, c.Params("id")).Scan(&name, &relayID); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "rule not found"})
		}
		_, _ = store.Pool.Exec(c.Context(), `UPDATE relays SET config_version = config_version + 1 WHERE id = $1`, relayID)
		store.LogAudit(c.Context(), "forwarding", "warning", claims.Username, "forwarding.deleted", name, "Deleted forwarding rule.", c.IP())
		hub.Broadcast("rule:updated", fiber.Map{"id": c.Params("id"), "deleted": true})
		return c.JSON(fiber.Map{"ok": true})
	})

	// Registration Codes
	app.Get("/api/codes", requireAdmin, func(c *fiber.Ctx) error {
		rows, _ := store.Pool.Query(c.Context(), `
			SELECT rc.id, rc.code, rc.node_type, COALESCE(rc.relay_id, ''), COALESCE(r.name, ''), rc.label,
			       rc.expires_at, rc.used_at, rc.revoked_at, COALESCE(rc.used_by_machine, ''), rc.created_at
			FROM registration_codes rc LEFT JOIN relays r ON r.id = rc.relay_id ORDER BY rc.created_at DESC
		`)
		defer rows.Close()
		codes := []fiber.Map{}
		for rows.Next() {
			var id, code, nt, rid, rname, lbl, usedBy string
			var exp, cr time.Time
			var usedAt, revAt *time.Time
			if rows.Scan(&id, &code, &nt, &rid, &rname, &lbl, &exp, &usedAt, &revAt, &usedBy, &cr) == nil {
				codes = append(codes, fiber.Map{
					"id": id, "code": code, "node_type": nt, "relay_id": rid, "relay_name": rname,
					"label": lbl, "expires_at": exp, "used_at": usedAt, "revoked_at": revAt,
					"used_by_machine": usedBy, "created_at": cr,
				})
			}
		}
		return c.JSON(fiber.Map{"codes": codes})
	})

	app.Post("/api/codes", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var body struct {
			NodeType   string  `json:"node_type"`
			RelayID    *string `json:"relay_id"`
			Label      string  `json:"label"`
			TTLMinutes int     `json:"ttl_minutes"`
		}
		_ = c.BodyParser(&body)
		if body.NodeType == "" {
			body.NodeType = "client"
		}
		if body.TTLMinutes < 5 {
			body.TTLMinutes = 60
		}
		code, err := enrollment.GenerateCode(body.NodeType)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		id := database.RandomID("code")
		exp := time.Now().Add(time.Duration(body.TTLMinutes) * time.Minute)
		_, err = store.Pool.Exec(c.Context(), `
			INSERT INTO registration_codes (id, code, node_type, relay_id, label, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)
		`, id, code, body.NodeType, body.RelayID, strings.TrimSpace(body.Label), exp)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		store.LogAudit(c.Context(), "registration", "info", claims.Username, "registration_code.generated", body.NodeType, "Generated single-use enrollment code.", c.IP())
		hub.Broadcast("code:updated", fiber.Map{"id": id})
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{
			"id": id, "code": code, "node_type": body.NodeType, "relay_id": body.RelayID,
			"label": body.Label, "expires_at": exp, "created_at": time.Now(),
		})
	})

	app.Post("/api/codes/:id/revoke", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		_, _ = store.Pool.Exec(c.Context(), `UPDATE registration_codes SET revoked_at = NOW() WHERE id = $1 AND used_at IS NULL`, c.Params("id"))
		store.LogAudit(c.Context(), "registration", "warning", claims.Username, "registration_code.revoked", c.Params("id"), "Revoked enrollment code.", c.IP())
		hub.Broadcast("code:updated", fiber.Map{"id": c.Params("id")})
		return c.JSON(fiber.Map{"ok": true})
	})

	// Audit Logs, Settings, Backup & Restore
	app.Get("/api/audit-logs", requireAdmin, func(c *fiber.Ctx) error {
		rows, _ := store.Pool.Query(c.Context(), `
			SELECT id, category, severity, actor, action, target, details, ip_address, created_at
			FROM audit_logs ORDER BY created_at DESC LIMIT 250
		`)
		defer rows.Close()
		logs := []fiber.Map{}
		for rows.Next() {
			var id, cat, sev, act, action, tgt, det, ip string
			var ts time.Time
			if rows.Scan(&id, &cat, &sev, &act, &action, &tgt, &det, &ip, &ts) == nil {
				logs = append(logs, fiber.Map{
					"id": id, "category": cat, "severity": sev, "actor": act, "action": action,
					"target": tgt, "details": det, "ip_address": ip, "created_at": ts,
				})
			}
		}
		return c.JSON(fiber.Map{"logs": logs})
	})

	app.Get("/api/settings", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		var email string
		var totp bool
		_ = store.Pool.QueryRow(c.Context(), `SELECT email, totp_enabled FROM admins WHERE username = $1`, claims.Username).Scan(&email, &totp)
		return c.JSON(fiber.Map{
			"settings": store.GetSettings(c.Context()),
			"security": fiber.Map{
				"totp_enabled":         totp,
				"env_managed_password": os.Getenv("PNS_ADMIN_PASSWORD") != "",
				"admin_username":       claims.Username,
				"admin_email":          email,
			},
		})
	})

	app.Put("/api/settings", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		cur := store.GetSettings(c.Context())
		if err := c.BodyParser(&cur); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid settings payload"})
		}
		if err := store.SaveSettings(c.Context(), cur); err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": err.Error()})
		}
		store.LogAudit(c.Context(), "system", "info", claims.Username, "settings.updated", "pns-controller", "Updated controller settings.", c.IP())
		return c.JSON(fiber.Map{"settings": cur})
	})

	app.Get("/api/backup", requireAdmin, func(c *fiber.Ctx) error {
		claims := c.Locals("claims").(*auth.SessionClaims)
		store.LogAudit(c.Context(), "system", "info", claims.Username, "system.backup_exported", "pns-controller", "Exported configuration backup.", c.IP())
		return c.JSON(fiber.Map{
			"version":     Version,
			"exported_at": time.Now().UTC(),
			"settings":    store.GetSettings(c.Context()),
		})
	})

	// Relay & Client Machine Enrollment
	app.Post("/api/v1/enroll/relay", func(c *fiber.Ctx) error {
		var req enrollment.RelayEnrollRequest
		if err := c.BodyParser(&req); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid enrollment payload"})
		}
		if err := forwarding.ValidateIPv4(req.PrimaryIP); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		tx, err := store.Pool.Begin(c.Context())
		if err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		defer func() { _ = tx.Rollback(c.Context()) }()

		var codeID, label string
		var expiresAt time.Time
		var usedAt, revokedAt *time.Time
		err = tx.QueryRow(c.Context(), `
			SELECT id, label, expires_at, used_at, revoked_at
			FROM registration_codes WHERE code = $1 AND node_type = 'relay' FOR UPDATE
		`, strings.ToUpper(req.Code)).Scan(&codeID, &label, &expiresAt, &usedAt, &revokedAt)
		if err != nil || usedAt != nil || revokedAt != nil || time.Now().After(expiresAt) {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "registration code invalid or expired"})
		}

		tok, tokHash, err := enrollment.GenerateMachineToken()
		if err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		subnet, err := store.AllocateTunnelSubnetForRelay(c.Context(), tx)
		if err != nil {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error()})
		}
		relayID := database.RandomID("rel")
		ipID := database.RandomID("ip")
		finalName := req.Name
		if label != "" {
			finalName = label
		}
		if req.WGPort == 0 {
			req.WGPort = 51820
		}

		_, err = tx.Exec(c.Context(), `
			INSERT INTO relays (id, name, location, primary_ip, wg_public_key, wg_port, tunnel_subnet, token_hash, status, last_heartbeat)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'online', NOW())
		`, relayID, finalName, req.Location, req.PrimaryIP, req.WGPublicKey, req.WGPort, subnet, tokHash)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		_, _ = tx.Exec(c.Context(), `
			INSERT INTO public_ips (id, relay_id, ip_address, interface_name, is_primary, notes)
			VALUES ($1, $2, $3, 'eth0', TRUE, 'Primary enrolled relay IP')
		`, ipID, relayID, req.PrimaryIP)
		_, _ = tx.Exec(c.Context(), `
			INSERT INTO reserved_ranges (id, public_ip_id, start_port, end_port, protocol, reason)
			VALUES ($1, $2, $3, $3, 'udp', 'Relay WireGuard listener')
		`, database.RandomID("res"), ipID, req.WGPort)
		_, _ = tx.Exec(c.Context(), `UPDATE registration_codes SET used_at = NOW(), used_by_machine = $1 WHERE id = $2`, finalName, codeID)
		if err := tx.Commit(c.Context()); err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}

		store.LogAudit(c.Context(), "registration", "info", finalName, "relay.enrolled", finalName, fmt.Sprintf("Relay %s (%s) enrolled.", finalName, req.PrimaryIP), c.IP())
		hub.Broadcast("relay:updated", fiber.Map{"id": relayID})
		return c.Status(fiber.StatusCreated).JSON(enrollment.RelayEnrollResponse{
			RelayID:      relayID,
			MachineToken: tok,
			TunnelSubnet: subnet,
			WGPort:       req.WGPort,
		})
	})

	app.Post("/api/v1/enroll/client", func(c *fiber.Ctx) error {
		var req enrollment.ClientEnrollRequest
		if err := c.BodyParser(&req); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid enrollment payload"})
		}
		tx, err := store.Pool.Begin(c.Context())
		if err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		defer func() { _ = tx.Rollback(c.Context()) }()

		var codeID, relayID, label string
		var expiresAt time.Time
		var usedAt, revokedAt *time.Time
		err = tx.QueryRow(c.Context(), `
			SELECT id, COALESCE(relay_id, ''), label, expires_at, used_at, revoked_at
			FROM registration_codes WHERE code = $1 AND node_type = 'client' FOR UPDATE
		`, strings.ToUpper(req.Code)).Scan(&codeID, &relayID, &label, &expiresAt, &usedAt, &revokedAt)
		if err != nil || usedAt != nil || revokedAt != nil || time.Now().After(expiresAt) {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "registration code invalid or expired"})
		}

		if relayID == "" {
			_ = tx.QueryRow(c.Context(), `SELECT id FROM relays WHERE status = 'online' ORDER BY created_at LIMIT 1`).Scan(&relayID)
		}
		var relayName, relayIP, relayPubKey, tunnelSubnet string
		var relayPort int
		err = tx.QueryRow(c.Context(), `
			SELECT name, host(primary_ip), wg_public_key, wg_port, text(tunnel_subnet) FROM relays WHERE id = $1
		`, relayID).Scan(&relayName, &relayIP, &relayPubKey, &relayPort, &tunnelSubnet)
		if err != nil {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "assigned relay unavailable"})
		}

		tunnelIP, err := store.AllocateTunnelIPForRelay(c.Context(), tx, tunnelSubnet)
		if err != nil {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error()})
		}
		tok, tokHash, err := enrollment.GenerateMachineToken()
		if err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}
		clientID := database.RandomID("cli")
		finalName := req.Hostname
		if label != "" {
			finalName = label
		}
		cfg := store.GetSettings(c.Context())
		_, err = tx.Exec(c.Context(), `
			INSERT INTO clients (id, name, hostname, os_info, arch, relay_id, tunnel_ip, wg_public_key, token_hash, keepalive_sec, status, last_heartbeat)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'connected', NOW())
		`, clientID, finalName, req.Hostname, req.OSInfo, req.Arch, relayID, tunnelIP, req.WGPublicKey, tokHash, cfg.DefaultKeepaliveSec)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		_, _ = tx.Exec(c.Context(), `UPDATE registration_codes SET used_at = NOW(), used_by_machine = $1 WHERE id = $2`, req.Hostname, codeID)
		_, _ = tx.Exec(c.Context(), `UPDATE relays SET config_version = config_version + 1 WHERE id = $1`, relayID)
		if err := tx.Commit(c.Context()); err != nil {
			return c.SendStatus(fiber.StatusInternalServerError)
		}

		store.LogAudit(c.Context(), "registration", "info", req.Hostname, "client.enrolled", finalName, fmt.Sprintf("Enrolled with tunnel IP %s", tunnelIP), c.IP())
		hub.Broadcast("client:updated", fiber.Map{"id": clientID})
		var resp enrollment.ClientEnrollResponse
		resp.ClientID = clientID
		resp.MachineToken = tok
		resp.TunnelIP = tunnelIP
		resp.KeepaliveSec = cfg.DefaultKeepaliveSec
		resp.Relay.ID = relayID
		resp.Relay.Name = relayName
		resp.Relay.Endpoint = fmt.Sprintf("%s:%d", relayIP, relayPort)
		resp.Relay.WGPublicKey = relayPubKey
		resp.Relay.TunnelSubnet = tunnelSubnet
		return c.Status(fiber.StatusCreated).JSON(resp)
	})

	// Relay sync & ack & telemetry
	app.Get("/api/v1/relay/sync", func(c *fiber.Ctx) error {
		relayID, _, err := authRelay(c)
		if err != nil {
			return c.SendStatus(fiber.StatusUnauthorized)
		}
		var subnet string
		var wgPort, cfgVer int
		_ = store.Pool.QueryRow(c.Context(), `SELECT text(tunnel_subnet), wg_port, config_version FROM relays WHERE id = $1`, relayID).Scan(&subnet, &wgPort, &cfgVer)
		_, _ = store.Pool.Exec(c.Context(), `UPDATE forwarding_rules SET status = 'applying' WHERE relay_id = $1 AND enabled = TRUE AND status = 'pending'`, relayID)

		peerRows, _ := store.Pool.Query(c.Context(), `SELECT id, host(tunnel_ip), wg_public_key, keepalive_sec FROM clients WHERE relay_id = $1 AND status != 'revoked'`, relayID)
		defer peerRows.Close()
		var peers []fiber.Map
		for peerRows.Next() {
			var id, tip, pk string
			var ka int
			if peerRows.Scan(&id, &tip, &pk, &ka) == nil {
				peers = append(peers, fiber.Map{"id": id, "tunnel_ip": tip, "wg_public_key": pk, "keepalive_sec": ka})
			}
		}

		ruleRows, _ := store.Pool.Query(c.Context(), `
			SELECT f.id, f.protocol, f.public_port_start, f.public_port_end,
			       f.target_port_start, f.target_port_end, text(f.source_cidr),
			       host(p.ip_address), host(cl.tunnel_ip)
			FROM forwarding_rules f
			JOIN public_ips p ON p.id = f.public_ip_id
			JOIN clients cl ON cl.id = f.client_id
			WHERE f.relay_id = $1 AND f.enabled = TRUE AND cl.status != 'revoked'
		`, relayID)
		defer ruleRows.Close()
		var rules []fiber.Map
		for ruleRows.Next() {
			var id, proto, cidr, pubIP, tip string
			var ps, pe, ts, te int
			if ruleRows.Scan(&id, &proto, &ps, &pe, &ts, &te, &cidr, &pubIP, &tip) == nil {
				rules = append(rules, fiber.Map{
					"id": id, "protocol": proto, "public_port_start": ps, "public_port_end": pe,
					"target_port_start": ts, "target_port_end": te, "source_cidr": cidr,
					"public_ip": pubIP, "client_tunnel_ip": tip,
				})
			}
		}

		return c.JSON(fiber.Map{
			"relay_id": relayID, "config_version": cfgVer, "wg_port": wgPort,
			"tunnel_subnet": subnet, "peers": peers, "rules": rules,
		})
	})

	app.Post("/api/v1/relay/rules/ack", func(c *fiber.Ctx) error {
		relayID, relayName, err := authRelay(c)
		if err != nil {
			return c.SendStatus(fiber.StatusUnauthorized)
		}
		var body struct {
			AppliedIDs []string `json:"applied_ids"`
			Failed     []struct {
				ID    string `json:"id"`
				Error string `json:"error"`
			} `json:"failed"`
			Counters map[string]struct {
				Bytes       int64 `json:"bytes"`
				Connections int   `json:"connections"`
			} `json:"counters"`
		}
		if err := c.BodyParser(&body); err != nil {
			return c.SendStatus(fiber.StatusBadRequest)
		}
		for _, id := range body.AppliedIDs {
			_, _ = store.Pool.Exec(c.Context(), `
				UPDATE forwarding_rules SET status = 'active', last_error = '', applied_at = NOW(), updated_at = NOW()
				WHERE id = $1 AND relay_id = $2 AND enabled = TRUE
			`, id, relayID)
		}
		for _, f := range body.Failed {
			_, _ = store.Pool.Exec(c.Context(), `
				UPDATE forwarding_rules SET status = 'failed', last_error = $1, updated_at = NOW()
				WHERE id = $2 AND relay_id = $3
			`, f.Error, f.ID, relayID)
		}
		if len(body.Failed) > 0 {
			store.LogAudit(c.Context(), "forwarding", "error", relayName, "forwarding.apply_failed", relayName, body.Failed[0].Error, c.IP())
		}
		for id, cnt := range body.Counters {
			_, _ = store.Pool.Exec(c.Context(), `
				UPDATE forwarding_rules SET bytes_forwarded = $1, active_connections = $2 WHERE id = $3 AND relay_id = $4
			`, cnt.Bytes, cnt.Connections, id, relayID)
		}
		hub.Broadcast("rule:updated", fiber.Map{"relay_id": relayID})
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/v1/relay/heartbeat", func(c *fiber.Ctx) error {
		relayID, _, err := authRelay(c)
		if err != nil {
			return c.SendStatus(fiber.StatusUnauthorized)
		}
		var body struct {
			CPU     float64 `json:"cpu_percent"`
			Mem     float64 `json:"memory_percent"`
			Disk    float64 `json:"disk_percent"`
			Uptime  int64   `json:"uptime_sec"`
			RxMbps  float64 `json:"bandwidth_rx_mbps"`
			TxMbps  float64 `json:"bandwidth_tx_mbps"`
			TotalRx int64   `json:"total_bytes_rx"`
			TotalTx int64   `json:"total_bytes_tx"`
		}
		_ = c.BodyParser(&body)
		_, _ = store.Pool.Exec(c.Context(), `
			UPDATE relays
			SET status = 'online', cpu_percent = $1, memory_percent = $2, disk_percent = $3, uptime_sec = $4,
			    bandwidth_rx_mbps = $5, bandwidth_tx_mbps = $6, total_bytes_rx = $7, total_bytes_tx = $8, last_heartbeat = NOW()
			WHERE id = $9
		`, body.CPU, body.Mem, body.Disk, body.Uptime, body.RxMbps, body.TxMbps, body.TotalRx, body.TotalTx, relayID)
		_, _ = store.Pool.Exec(c.Context(), `
			INSERT INTO telemetry_samples (relay_id, rx_mbps, tx_mbps, cpu_percent, memory_percent, disk_percent)
			VALUES ($1, $2, $3, $4, $5, $6)
		`, relayID, body.RxMbps, body.TxMbps, body.CPU, body.Mem, body.Disk)
		hub.Broadcast("telemetry:tick", fiber.Map{"relay_id": relayID, "throughput_rx_mbps": body.RxMbps, "throughput_tx_mbps": body.TxMbps})
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Post("/api/v1/agent/heartbeat", func(c *fiber.Ctx) error {
		authHdr := c.Get("Authorization")
		if !strings.HasPrefix(authHdr, "Bearer ") {
			return c.SendStatus(fiber.StatusUnauthorized)
		}
		rawTok := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		sum := sha256.Sum256([]byte(rawTok))
		tokHash := hex.EncodeToString(sum[:])

		var clientID, status string
		if err := store.Pool.QueryRow(c.Context(), `SELECT id, status FROM clients WHERE token_hash = $1`, tokHash).Scan(&clientID, &status); err != nil || status == "revoked" {
			return c.SendStatus(fiber.StatusUnauthorized)
		}
		var body struct {
			CPU     float64 `json:"cpu_percent"`
			Mem     float64 `json:"memory_percent"`
			Disk    float64 `json:"disk_percent"`
			Uptime  int64   `json:"uptime_sec"`
			Latency float64 `json:"latency_ms"`
			RxMbps  float64 `json:"bandwidth_rx_mbps"`
			TxMbps  float64 `json:"bandwidth_tx_mbps"`
			TotalRx int64   `json:"total_bytes_rx"`
			TotalTx int64   `json:"total_bytes_tx"`
		}
		_ = c.BodyParser(&body)
		_, _ = store.Pool.Exec(c.Context(), `
			UPDATE clients
			SET status = 'connected', cpu_percent = $1, memory_percent = $2, disk_percent = $3, uptime_sec = $4,
			    latency_ms = $5, bandwidth_rx_mbps = $6, bandwidth_tx_mbps = $7,
			    total_bytes_rx = $8, total_bytes_tx = $9, last_handshake = NOW(), last_heartbeat = NOW()
			WHERE id = $10
		`, body.CPU, body.Mem, body.Disk, body.Uptime, body.Latency, body.RxMbps, body.TxMbps, body.TotalRx, body.TotalTx, clientID)
		hub.Broadcast("client:heartbeat", fiber.Map{"id": clientID})
		return c.JSON(fiber.Map{"ok": true})
	})

	app.Get("/ws/monitor", websocket.New(func(conn *websocket.Conn) {
		hub.Register(conn)
		defer hub.Unregister(conn)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				break
			}
		}
	}))

	if _, err := os.Stat("./dist"); err == nil {
		app.Static("/", "./dist")
	}

	addr := os.Getenv("PNS_LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	go func() {
		<-ctx.Done()
		_ = app.ShutdownWithTimeout(5 * time.Second)
	}()

	log.Printf("PNS Controller v%s listening on %s", Version, addr)
	if err := app.Listen(addr); err != nil {
		log.Fatalf("controller stopped: %v", err)
	}
}
