import express, { type NextFunction, type Request, type Response } from 'express';
import cookieParser from 'cookie-parser';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import QRCode from 'qrcode';
import { WebSocketServer, WebSocket } from 'ws';
import { PnsDatabase } from './db.ts';
import {
  generateMachineToken,
  generateRandomCode,
  generateTotpSecret,
  hashPassword,
  isValidCIDR,
  isValidIPv4,
  isValidWireGuardPubKey,
  sha256Hex,
  signSessionToken,
  SlidingRateLimiter,
  verifyPassword,
  verifySessionToken,
  verifyTotpCode,
  type SessionPayload,
} from './security.ts';
import { parsePortSpec, type Protocol, type TargetMappingInput } from './forwarding.ts';

interface AuthedRequest extends Request {
  session?: SessionPayload;
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || req.socket.remoteAddress || '127.0.0.1';
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const pair of cookieHeader.split(';')) {
    const idx = pair.indexOf('=');
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function setSessionCookie(req: Request, res: Response, token: string, maxAgeSec: number): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    `pns_session=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${maxAgeSec}`,
    'HttpOnly',
  ];
  if (isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = ['pns_session=', 'Path=/', 'Max-Age=0', 'HttpOnly'];
  if (isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function verifySameOriginIfPresent(req: Request): boolean {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const originHost = new URL(origin).host;
    const reqHost = (req.headers['x-forwarded-host'] as string | undefined) || req.headers.host;
    return Boolean(reqHost && originHost === reqHost);
  } catch {
    return false;
  }
}

export interface PnsServerContext {
  app: express.Express;
  db: PnsDatabase;
  attachWebSocket: (server: http.Server) => WebSocketServer;
  broadcastEvent: (event: string, data?: unknown) => void;
}

export function createPnsApp(dbPath?: string): PnsServerContext {
  const db = new PnsDatabase(dbPath);
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '2mb' }));
  app.use(cookieParser());

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  const loginLimiter = new SlidingRateLimiter(10, 15 * 60 * 1000);
  const wsClients = new Set<WebSocket>();

  function broadcastEvent(event: string, data?: unknown): void {
    const payload = JSON.stringify({ type: event, timestamp: new Date().toISOString(), data });
    for (const ws of wsClients) {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(payload);
      }
    }
  }

  function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
    const authHeader = req.headers.authorization;
    let token: string | undefined;
    let usingCookie = false;

    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.slice(7).trim();
    } else if (req.cookies?.pns_session) {
      token = req.cookies.pns_session;
      usingCookie = true;
    }

    const session = verifySessionToken(token);
    if (!session) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      if (!verifySameOriginIfPresent(req)) {
        res.status(403).json({ error: 'Origin mismatch rejected.' });
        return;
      }
      if (usingCookie) {
        const csrfHeader = req.headers['x-csrf-token'];
        if (typeof csrfHeader !== 'string' || csrfHeader !== session.csrf) {
          res.status(403).json({ error: 'Invalid or missing CSRF token.' });
          return;
        }
      }
    }

    req.session = session;
    next();
  }

  // Public health endpoint
  app.get('/api/v1/health', (_req, res) => {
    res.json({ status: 'ok', service: 'pns-controller', version: '1.0.0' });
  });

  // Serve split production installers dynamically configured with controller endpoint
  app.get('/installers/:script', (req, res) => {
    const allowed = new Set(['controller.sh', 'relay.sh', 'agent.sh', 'uninstall.sh', 'update.sh']);
    const scriptName = req.params.script;
    if (!allowed.has(scriptName)) {
      res.status(404).type('text/plain').send('Installer not found.\n');
      return;
    }
    const settings = db.getSettings();
    const proto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'https';
    const host = (req.headers['x-forwarded-host'] as string) || req.headers.host || 'localhost:3000';
    const baseUrl = settings.controller_url || process.env.APP_URL || `${proto}://${host}`;
    const filePath = path.resolve(process.cwd(), 'installers', scriptName);
    if (!fs.existsSync(filePath)) {
      res.status(404).type('text/plain').send('Installer script missing on disk.\n');
      return;
    }
    const content = fs.readFileSync(filePath, 'utf8').replaceAll('__PNS_CONTROLLER_URL__', baseUrl);
    res.type('text/x-shellscript').send(content);
  });

  // Auth status
  app.get('/api/auth/status', (req, res) => {
    const envPasswordSet = Boolean(process.env.PNS_ADMIN_PASSWORD && process.env.PNS_ADMIN_PASSWORD.length > 0);
    const hasDbAdmin = db.hasAdminAccount();
    const needsSetup = !envPasswordSet && !hasDbAdmin;

    const authHeader = req.headers.authorization;
    const bearer = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
    const session = verifySessionToken(bearer || req.cookies?.pns_session);
    const admin = db.getAdmin(session?.username);

    res.json({
      needs_setup: needsSetup,
      env_managed: envPasswordSet,
      authenticated: Boolean(session),
      username: session?.username ?? null,
      email: admin?.email ?? null,
      csrf_token: session?.csrf ?? null,
      totp_enabled: Boolean(admin?.totp_enabled),
    });
  });

  // Pre-claim TOTP secret & QR preview (only available before setup is completed)
  app.post('/api/auth/setup/totp-preview', async (req, res) => {
    if (!verifySameOriginIfPresent(req)) {
      res.status(403).json({ error: 'Origin mismatch rejected.' });
      return;
    }
    if ((process.env.PNS_ADMIN_PASSWORD && process.env.PNS_ADMIN_PASSWORD.length > 0) || db.hasAdminAccount()) {
      res.status(403).json({ error: 'First-time setup is permanently locked.' });
      return;
    }
    const username = String(req.body?.username || 'admin').trim();
    const secret = generateTotpSecret();
    const issuer = 'PNS Controller';
    const otpauthUrl = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(username)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&digits=6&period=30`;
    const qrDataUrl = await QRCode.toDataURL(otpauthUrl, {
      margin: 2,
      width: 180,
      color: { dark: '#0A0D12', light: '#F8FAFC' },
    });
    res.json({ secret, qr_data_url: qrDataUrl });
  });

  // First-run setup wizard endpoint (permanently locked once claimed)
  app.post('/api/auth/setup', (req, res) => {
    if (!verifySameOriginIfPresent(req)) {
      res.status(403).json({ error: 'Origin mismatch rejected.' });
      return;
    }
    if (process.env.PNS_ADMIN_PASSWORD && process.env.PNS_ADMIN_PASSWORD.length > 0) {
      res.status(403).json({ error: 'Administrator credentials are managed via environment configuration.' });
      return;
    }
    if (db.hasAdminAccount()) {
      res.status(403).json({ error: 'First-time setup has already been completed and is locked.' });
      return;
    }

    const username = String(req.body?.username || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const controllerDomain = String(req.body?.controller_url || '').trim();
    const nodeName = String(req.body?.node_name || '').trim();
    const totpSecret = req.body?.totp_secret ? String(req.body.totp_secret).trim() : null;
    const totpCode = req.body?.totp_code ? String(req.body.totp_code).trim() : '';

    if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) {
      res.status(400).json({ error: 'Username must be 3-32 alphanumeric characters (._-).' });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Valid administrator email address is required.' });
      return;
    }
    if (password.length < 10) {
      res.status(400).json({ error: 'Administrator password must be at least 10 characters.' });
      return;
    }
    if (!controllerDomain) {
      res.status(400).json({ error: 'Controller hostname or URL is required.' });
      return;
    }
    if (!/^[a-zA-Z0-9._-]{2,64}$/.test(nodeName)) {
      res.status(400).json({ error: 'Node name must be 2-64 alphanumeric characters (._-).' });
      return;
    }

    let enableTotp = false;
    if (totpSecret) {
      if (!verifyTotpCode(totpSecret, totpCode)) {
        res.status(400).json({ error: 'Invalid 6-digit TOTP verification code for two-factor setup.' });
        return;
      }
      enableTotp = true;
    }

    const normalizedUrl =
      controllerDomain.startsWith('http://') || controllerDomain.startsWith('https://')
        ? controllerDomain.replace(/\/+$/, '')
        : `https://${controllerDomain.replace(/\/+$/, '')}`;

    db.createInitialAdmin({
      username,
      email,
      password,
      totpSecret: enableTotp ? totpSecret : null,
      totpEnabled: enableTotp,
    });
    const settings = db.updateSettings({
      controller_url: normalizedUrl,
      node_name: nodeName,
    });

    const session = signSessionToken(username, settings.session_ttl_sec);
    setSessionCookie(req, res, session.token, settings.session_ttl_sec);

    const audit = db.logAudit({
      category: 'auth',
      severity: 'info',
      actor: username,
      action: 'controller.setup_completed',
      target: nodeName,
      details: `First-time setup completed for ${username} (${email}) on ${normalizedUrl}. Setup endpoint locked.`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('audit:created', audit);

    res.status(201).json({
      authenticated: true,
      username,
      email,
      csrf_token: session.csrf,
      token: session.token,
      totp_enabled: enableTotp,
    });
  });

  // Admin login
  app.post('/api/auth/login', (req, res) => {
    if (!verifySameOriginIfPresent(req)) {
      res.status(403).json({ error: 'Origin mismatch rejected.' });
      return;
    }
    const clientIp = getClientIp(req);
    const rate = loginLimiter.check(clientIp);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSec));
      res.status(429).json({ error: `Too many failed login attempts. Retry in ${rate.retryAfterSec}s.` });
      return;
    }

    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const totpCode = String(req.body?.totp_code || '').trim();

    const envPass = process.env.PNS_ADMIN_PASSWORD;
    let valid = false;
    const admin = db.getAdmin(username);

    if (envPass && envPass.length > 0) {
      const a = Buffer.from(password);
      const b = Buffer.from(envPass);
      valid = a.length === b.length && crypto.timingSafeEqual(a, b);
    } else if (admin) {
      valid = verifyPassword(password, admin.password_hash);
    }

    if (!valid) {
      loginLimiter.recordFailure(clientIp);
      db.logAudit({
        category: 'auth',
        severity: 'warning',
        actor: username || 'unknown',
        action: 'auth.login_failed',
        target: 'admin-console',
        details: 'Invalid administrator credentials provided.',
        ip_address: clientIp,
      });
      res.status(401).json({ error: 'Invalid username or password.' });
      return;
    }

    if (admin?.totp_enabled && admin.totp_secret) {
      if (!totpCode) {
        res.status(401).json({ error: 'Two-factor authentication code required.', totp_required: true });
        return;
      }
      if (!verifyTotpCode(admin.totp_secret, totpCode)) {
        loginLimiter.recordFailure(clientIp);
        db.logAudit({
          category: 'auth',
          severity: 'warning',
          actor: username,
          action: 'auth.totp_failed',
          target: 'admin-console',
          details: 'Invalid TOTP two-factor code entered.',
          ip_address: clientIp,
        });
        res.status(401).json({ error: 'Invalid TOTP verification code.', totp_required: true });
        return;
      }
    }

    loginLimiter.reset(clientIp);
    const settings = db.getSettings();
    const session = signSessionToken(username, settings.session_ttl_sec);
    setSessionCookie(req, res, session.token, settings.session_ttl_sec);

    const audit = db.logAudit({
      category: 'auth',
      severity: 'info',
      actor: username,
      action: 'auth.login_success',
      target: 'admin-console',
      details: 'Administrator authenticated.',
      ip_address: clientIp,
    });
    broadcastEvent('audit:created', audit);

    res.json({
      authenticated: true,
      username,
      email: admin?.email ?? null,
      csrf_token: session.csrf,
      token: session.token,
      totp_enabled: Boolean(admin?.totp_enabled),
    });
  });

  app.post('/api/auth/logout', requireAdmin, (req: AuthedRequest, res) => {
    clearSessionCookie(req, res);
    db.logAudit({
      category: 'auth',
      severity: 'info',
      actor: req.session?.username || 'admin',
      action: 'auth.logout',
      target: 'admin-console',
      details: 'Administrator signed out.',
      ip_address: getClientIp(req),
    });
    res.json({ ok: true });
  });

  app.post('/api/auth/password', requireAdmin, (req: AuthedRequest, res) => {
    if (process.env.PNS_ADMIN_PASSWORD && process.env.PNS_ADMIN_PASSWORD.length > 0) {
      res.status(400).json({ error: 'Password is managed by PNS_ADMIN_PASSWORD environment secret.' });
      return;
    }
    const currentPassword = String(req.body?.current_password || '');
    const newPassword = String(req.body?.new_password || '');
    if (newPassword.length < 10) {
      res.status(400).json({ error: 'New password must be at least 10 characters.' });
      return;
    }
    const admin = db.getAdmin(req.session?.username);
    if (!admin || !verifyPassword(currentPassword, admin.password_hash)) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }
    const now = new Date().toISOString();
    db.db
      .prepare('UPDATE admins SET password_hash = ?, updated_at = ? WHERE id = ?')
      .run(hashPassword(newPassword), now, admin.id);
    db.logAudit({
      category: 'auth',
      severity: 'info',
      actor: admin.username,
      action: 'admin.password_changed',
      target: admin.username,
      details: 'Administrator password rotated.',
      ip_address: getClientIp(req),
    });
    res.json({ ok: true });
  });

  app.post('/api/auth/totp/setup', requireAdmin, async (req: AuthedRequest, res) => {
    const admin = db.getAdmin(req.session?.username);
    if (!admin) {
      res.status(400).json({ error: 'TOTP setup requires a local database admin account.' });
      return;
    }
    const secret = generateTotpSecret();
    const issuer = 'PNS Controller';
    const otpauthUrl = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(admin.username)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&digits=6&period=30`;
    const qrDataUrl = await QRCode.toDataURL(otpauthUrl, {
      margin: 2,
      width: 200,
      color: { dark: '#0A0D12', light: '#F8FAFC' },
    });
    db.db
      .prepare('UPDATE admins SET totp_secret = ?, totp_enabled = 0, updated_at = ? WHERE id = ?')
      .run(secret, new Date().toISOString(), admin.id);
    res.json({ secret, otpauth_url: otpauthUrl, qr_data_url: qrDataUrl });
  });

  app.post('/api/auth/totp/enable', requireAdmin, (req: AuthedRequest, res) => {
    const admin = db.getAdmin(req.session?.username);
    if (!admin || !admin.totp_secret) {
      res.status(400).json({ error: 'Initiate TOTP setup first.' });
      return;
    }
    const code = String(req.body?.code || '');
    if (!verifyTotpCode(admin.totp_secret, code)) {
      res.status(400).json({ error: 'Invalid 6-digit TOTP code. Check device clock synchronization.' });
      return;
    }
    db.db
      .prepare('UPDATE admins SET totp_enabled = 1, updated_at = ? WHERE id = ?')
      .run(new Date().toISOString(), admin.id);
    db.logAudit({
      category: 'auth',
      severity: 'info',
      actor: admin.username,
      action: 'admin.totp_enabled',
      target: admin.username,
      details: 'Two-factor TOTP authentication enabled.',
      ip_address: getClientIp(req),
    });
    res.json({ ok: true, totp_enabled: true });
  });

  app.post('/api/auth/totp/disable', requireAdmin, (req: AuthedRequest, res) => {
    const admin = db.getAdmin(req.session?.username);
    if (!admin) {
      res.status(400).json({ error: 'Admin account not found.' });
      return;
    }
    const code = String(req.body?.code || '');
    if (admin.totp_enabled && admin.totp_secret && !verifyTotpCode(admin.totp_secret, code)) {
      res.status(400).json({ error: 'Provide current valid TOTP code to disable 2FA.' });
      return;
    }
    db.db
      .prepare('UPDATE admins SET totp_enabled = 0, totp_secret = NULL, updated_at = ? WHERE id = ?')
      .run(new Date().toISOString(), admin.id);
    db.logAudit({
      category: 'auth',
      severity: 'warning',
      actor: admin.username,
      action: 'admin.totp_disabled',
      target: admin.username,
      details: 'Two-factor TOTP authentication disabled.',
      ip_address: getClientIp(req),
    });
    res.json({ ok: true, totp_enabled: false });
  });

  // Overview summary (real DB aggregates only)
  app.get('/api/overview', requireAdmin, (_req, res) => {
    db.refreshHeartbeatStatuses();
    const relays = db.db
      .prepare(
        'SELECT id, name, location, primary_ip, status, cpu_percent, memory_percent, disk_percent, uptime_sec, bandwidth_rx_mbps, bandwidth_tx_mbps, total_bytes_rx, total_bytes_tx, last_heartbeat, config_version FROM relays ORDER BY name'
      )
      .all() as Array<Record<string, unknown>>;
    const clients = db.db
      .prepare('SELECT id, name, relay_id, tunnel_ip, status, latency_ms, bandwidth_rx_mbps, bandwidth_tx_mbps, total_bytes_rx, total_bytes_tx FROM clients')
      .all() as Array<Record<string, unknown>>;
    const rules = db.db
      .prepare('SELECT id, enabled, status, protocol, public_port_start, public_port_end, bytes_forwarded, active_connections FROM forwarding_rules')
      .all() as Array<Record<string, unknown>>;
    const recentAudit = db.db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 12').all();
    const telemetry = db.db
      .prepare(
        'SELECT recorded_at as timestamp, SUM(rx_mbps) as rxMbps, SUM(tx_mbps) as txMbps FROM telemetry_samples GROUP BY recorded_at ORDER BY recorded_at DESC LIMIT 60'
      )
      .all()
      .reverse();

    const onlineRelays = relays.filter((r) => r.status === 'online').length;
    const connectedClients = clients.filter((c) => c.status === 'connected').length;
    const activeRules = rules.filter((r) => r.enabled === 1 && r.status === 'active').length;
    const totalRxMbps = relays.reduce((acc, r) => acc + Number(r.bandwidth_rx_mbps || 0), 0);
    const totalTxMbps = relays.reduce((acc, r) => acc + Number(r.bandwidth_tx_mbps || 0), 0);
    const totalBytes = relays.reduce(
      (acc, r) => acc + Number(r.total_bytes_rx || 0) + Number(r.total_bytes_tx || 0),
      0
    );

    res.json({
      stats: {
        total_relays: relays.length,
        online_relays: onlineRelays,
        total_clients: clients.length,
        connected_clients: connectedClients,
        total_rules: rules.length,
        active_rules: activeRules,
        failed_rules: rules.filter((r) => r.status === 'failed').length,
        throughput_rx_mbps: Number(totalRxMbps.toFixed(2)),
        throughput_tx_mbps: Number(totalTxMbps.toFixed(2)),
        total_bandwidth_bytes: totalBytes,
        active_connections: rules.reduce((acc, r) => acc + Number(r.active_connections || 0), 0),
      },
      relays,
      telemetry,
      recent_audit: recentAudit,
    });
  });

  // Relays (only enrolled machines appear here; admins manage location/port-range/sync/deletion)
  app.get('/api/relays', requireAdmin, (_req, res) => {
    db.refreshHeartbeatStatuses();
    const relays = db.db
      .prepare(`
        SELECT r.id, r.name, r.location, r.primary_ip, r.wg_public_key, r.wg_port, r.tunnel_subnet,
               r.status, r.cpu_percent, r.memory_percent, r.disk_percent, r.uptime_sec,
               r.bandwidth_rx_mbps, r.bandwidth_tx_mbps, r.total_bytes_rx, r.total_bytes_tx,
               r.available_port_range, r.last_heartbeat, r.config_version, r.created_at,
               (SELECT COUNT(*) FROM clients c WHERE c.relay_id = r.id) as client_count,
               (SELECT COUNT(*) FROM forwarding_rules f WHERE f.relay_id = r.id AND f.enabled = 1) as active_rule_count
        FROM relays r
        ORDER BY r.created_at ASC
      `)
      .all();
    const publicIps = db.db.prepare('SELECT * FROM public_ips ORDER BY is_primary DESC, ip_address ASC').all();
    res.json({ relays, public_ips: publicIps });
  });

  app.patch('/api/relays/:id', requireAdmin, (req: AuthedRequest, res) => {
    const relay = db.db.prepare('SELECT id, name, location, available_port_range FROM relays WHERE id = ?').get(req.params.id) as
      | { id: string; name: string; location: string; available_port_range: string }
      | undefined;
    if (!relay) {
      res.status(404).json({ error: 'Relay not found.' });
      return;
    }
    const location = req.body?.location ? String(req.body.location).trim() : relay.location;
    const portRange = req.body?.available_port_range
      ? String(req.body.available_port_range).trim()
      : relay.available_port_range;
    db.db
      .prepare('UPDATE relays SET location = ?, available_port_range = ? WHERE id = ?')
      .run(location, portRange, relay.id);
    db.logAudit({
      category: 'infrastructure',
      severity: 'info',
      actor: req.session?.username || 'admin',
      action: 'relay.updated',
      target: relay.name,
      details: `Updated relay metadata (location=${location}, pool=${portRange}).`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('relay:updated', { id: relay.id });
    res.json({ ok: true });
  });

  app.post('/api/relays/:id/sync', requireAdmin, (req: AuthedRequest, res) => {
    const relay = db.db.prepare('SELECT id, name, config_version FROM relays WHERE id = ?').get(req.params.id) as
      | { id: string; name: string; config_version: number }
      | undefined;
    if (!relay) {
      res.status(404).json({ error: 'Relay not found.' });
      return;
    }
    db.db
      .prepare('UPDATE relays SET config_version = config_version + 1 WHERE id = ?')
      .run(relay.id);
    const audit = db.logAudit({
      category: 'infrastructure',
      severity: 'info',
      actor: req.session?.username || 'admin',
      action: 'relay.sync_queued',
      target: relay.name,
      details: `Queued nftables and WireGuard reconciliation v${relay.config_version + 1} for next relay poll.`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('relay:updated', { id: relay.id });
    broadcastEvent('audit:created', audit);
    res.json({ ok: true, config_version: relay.config_version + 1 });
  });

  app.delete('/api/relays/:id', requireAdmin, (req: AuthedRequest, res) => {
    const relay = db.db.prepare('SELECT id, name FROM relays WHERE id = ?').get(req.params.id) as
      | { id: string; name: string }
      | undefined;
    if (!relay) {
      res.status(404).json({ error: 'Relay not found.' });
      return;
    }
    db.db.prepare('DELETE FROM relays WHERE id = ?').run(relay.id);
    const audit = db.logAudit({
      category: 'infrastructure',
      severity: 'warning',
      actor: req.session?.username || 'admin',
      action: 'relay.deleted',
      target: relay.name,
      details: `Removed relay ${relay.name} and cascaded associated public IPs and rules.`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('relay:updated', { id: relay.id, deleted: true });
    broadcastEvent('audit:created', audit);
    res.json({ ok: true });
  });

  // Public IP Management
  app.get('/api/public-ips', requireAdmin, (_req, res) => {
    const ips = db.db
      .prepare(`
        SELECT p.*, r.name as relay_name, r.location as relay_location
        FROM public_ips p
        JOIN relays r ON r.id = p.relay_id
        ORDER BY r.name ASC, p.is_primary DESC, p.ip_address ASC
      `)
      .all();
    const reserved = db.db.prepare('SELECT * FROM reserved_ranges ORDER BY start_port ASC').all();
    const rules = db
      .db.prepare('SELECT id, name, public_ip_id, protocol, public_port_start, public_port_end, enabled, status FROM forwarding_rules ORDER BY public_port_start ASC')
      .all();
    res.json({ public_ips: ips, reserved_ranges: reserved, rules });
  });

  app.post('/api/public-ips', requireAdmin, (req: AuthedRequest, res) => {
    const relayId = String(req.body?.relay_id || '').trim();
    const ipAddress = String(req.body?.ip_address || '').trim();
    const iface = String(req.body?.interface_name || 'eth0').trim();
    const notes = String(req.body?.notes || '').trim();

    if (!isValidIPv4(ipAddress)) {
      res.status(400).json({ error: 'Valid IPv4 address required.' });
      return;
    }
    if (!/^[a-zA-Z0-9.:_-]{2,16}$/.test(iface)) {
      res.status(400).json({ error: 'Invalid network interface name.' });
      return;
    }
    const relay = db.db.prepare('SELECT id, name FROM relays WHERE id = ?').get(relayId) as
      | { id: string; name: string }
      | undefined;
    if (!relay) {
      res.status(404).json({ error: 'Relay not found.' });
      return;
    }

    const id = `ip_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    try {
      db.db
        .prepare('INSERT INTO public_ips (id, relay_id, ip_address, interface_name, is_primary, notes, created_at) VALUES (?, ?, ?, ?, 0, ?, ?)')
        .run(id, relay.id, ipAddress, iface, notes, now);
      db.logAudit({
        category: 'infrastructure',
        severity: 'info',
        actor: req.session?.username || 'admin',
        action: 'public_ip.added',
        target: `${relay.name} (${ipAddress})`,
        details: `Bound public IP ${ipAddress} on interface ${iface}.`,
        ip_address: getClientIp(req),
      });
      broadcastEvent('ip:updated', { id });
      res.status(201).json({ id, relay_id: relay.id, ip_address: ipAddress, interface_name: iface });
    } catch {
      res.status(400).json({ error: 'That public IP is already registered on this relay.' });
    }
  });

  app.delete('/api/public-ips/:id', requireAdmin, (req: AuthedRequest, res) => {
    const ip = db.db.prepare('SELECT id, ip_address, is_primary FROM public_ips WHERE id = ?').get(req.params.id) as
      | { id: string; ip_address: string; is_primary: number }
      | undefined;
    if (!ip) {
      res.status(404).json({ error: 'Public IP not found.' });
      return;
    }
    if (ip.is_primary) {
      res.status(400).json({ error: 'Cannot delete the primary management IP of a relay.' });
      return;
    }
    db.db.prepare('DELETE FROM public_ips WHERE id = ?').run(ip.id);
    db.logAudit({
      category: 'infrastructure',
      severity: 'warning',
      actor: req.session?.username || 'admin',
      action: 'public_ip.removed',
      target: ip.ip_address,
      details: `Removed secondary public IP ${ip.ip_address}.`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('ip:updated', { id: ip.id, deleted: true });
    res.json({ ok: true });
  });

  app.post('/api/reserved-ranges', requireAdmin, (req: AuthedRequest, res) => {
    const publicIpId = String(req.body?.public_ip_id || '').trim();
    const startPort = Number(req.body?.start_port);
    const endPort = Number(req.body?.end_port ?? startPort);
    const protocol = String(req.body?.protocol || 'both') as Protocol;
    const reason = String(req.body?.reason || 'Reserved range').trim();

    if (!['tcp', 'udp', 'both'].includes(protocol)) {
      res.status(400).json({ error: 'Protocol must be tcp, udp, or both.' });
      return;
    }
    if (!Number.isInteger(startPort) || !Number.isInteger(endPort) || startPort < 1 || endPort > 65535 || startPort > endPort) {
      res.status(400).json({ error: 'Invalid reserved port range (1-65535).' });
      return;
    }
    const pubIp = db.db.prepare('SELECT id, ip_address FROM public_ips WHERE id = ?').get(publicIpId) as
      | { id: string; ip_address: string }
      | undefined;
    if (!pubIp) {
      res.status(404).json({ error: 'Public IP not found.' });
      return;
    }

    const conflictingRule = db.db
      .prepare(
        'SELECT name, public_port_start, public_port_end, protocol FROM forwarding_rules WHERE public_ip_id = ? AND NOT (public_port_end < ? OR public_port_start > ?)'
      )
      .all(publicIpId, startPort, endPort) as Array<{
      name: string;
      public_port_start: number;
      public_port_end: number;
      protocol: Protocol;
    }>;

    const hit = conflictingRule.find((r) => r.protocol === 'both' || protocol === 'both' || r.protocol === protocol);
    if (hit) {
      res.status(409).json({
        error: `Cannot reserve ${startPort}-${endPort}: overlaps rule "${hit.name}" (${hit.public_port_start}-${hit.public_port_end}).`,
      });
      return;
    }

    const id = `res_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    db.db
      .prepare('INSERT INTO reserved_ranges (id, public_ip_id, start_port, end_port, protocol, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(id, publicIpId, startPort, endPort, protocol, reason, now);

    db.logAudit({
      category: 'infrastructure',
      severity: 'info',
      actor: req.session?.username || 'admin',
      action: 'ip.range_reserved',
      target: `${pubIp.ip_address}:${startPort}-${endPort}`,
      details: `Reserved ports ${startPort}-${endPort} (${protocol}): ${reason}.`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('ip:updated', { id });
    res.status(201).json({ id, public_ip_id: publicIpId, start_port: startPort, end_port: endPort, protocol, reason });
  });

  app.delete('/api/reserved-ranges/:id', requireAdmin, (_req, res) => {
    db.db.prepare('DELETE FROM reserved_ranges WHERE id = ?').run(_req.params.id);
    broadcastEvent('ip:updated', { id: _req.params.id });
    res.json({ ok: true });
  });

  // Clients (only enrolled clients appear here)
  app.get('/api/clients', requireAdmin, (_req, res) => {
    db.refreshHeartbeatStatuses();
    const clients = db.db
      .prepare(`
        SELECT c.id, c.name, c.hostname, c.os_info, c.arch, c.relay_id, c.tunnel_ip, c.wg_public_key,
               c.keepalive_sec, c.status, c.cpu_percent, c.memory_percent, c.disk_percent, c.uptime_sec,
               c.latency_ms, c.bandwidth_rx_mbps, c.bandwidth_tx_mbps,
               c.total_bytes_rx, c.total_bytes_tx, c.last_handshake, c.last_heartbeat, c.created_at,
               r.name as relay_name, r.primary_ip as relay_ip,
               (SELECT COUNT(*) FROM forwarding_rules f WHERE f.client_id = c.id AND f.enabled = 1) as active_rule_count
        FROM clients c
        LEFT JOIN relays r ON r.id = c.relay_id
        ORDER BY c.created_at ASC
      `)
      .all();
    res.json({ clients });
  });

  app.patch('/api/clients/:id', requireAdmin, (req: AuthedRequest, res) => {
    const client = db.db.prepare('SELECT id, name, relay_id, status FROM clients WHERE id = ?').get(req.params.id) as
      | { id: string; name: string; relay_id: string | null; status: string }
      | undefined;
    if (!client) {
      res.status(404).json({ error: 'Client not found.' });
      return;
    }

    const nextStatus = req.body?.status ? String(req.body.status) : client.status;
    const nextRelayId = req.body?.relay_id ? String(req.body.relay_id) : client.relay_id;

    if (!['connected', 'reconnecting', 'disconnected', 'revoked'].includes(nextStatus)) {
      res.status(400).json({ error: 'Invalid client status.' });
      return;
    }

    db.db.exec('BEGIN IMMEDIATE');
    try {
      db.db.prepare('UPDATE clients SET status = ?, relay_id = ? WHERE id = ?').run(nextStatus, nextRelayId, client.id);
      if (nextStatus === 'revoked') {
        db.db
          .prepare("UPDATE forwarding_rules SET enabled = 0, status = 'disabled', updated_at = ? WHERE client_id = ?")
          .run(new Date().toISOString(), client.id);
      }
      if (nextRelayId) {
        db.db.prepare('UPDATE relays SET config_version = config_version + 1 WHERE id = ?').run(nextRelayId);
      }
      const audit = db.logAudit({
        category: 'infrastructure',
        severity: nextStatus === 'revoked' ? 'warning' : 'info',
        actor: req.session?.username || 'admin',
        action: nextStatus === 'revoked' ? 'client.revoked' : 'client.updated',
        target: client.name,
        details: nextStatus === 'revoked' ? `Revoked access for ${client.name} and disabled forwarding rules.` : `Updated client ${client.name}.`,
        ip_address: getClientIp(req),
      });
      db.db.exec('COMMIT');
      broadcastEvent('client:updated', { id: client.id });
      broadcastEvent('rule:updated', { client_id: client.id });
      broadcastEvent('audit:created', audit);
      res.json({ ok: true });
    } catch (err) {
      db.db.exec('ROLLBACK');
      res.status(400).json({ error: err instanceof Error ? err.message : 'Update failed.' });
    }
  });

  app.delete('/api/clients/:id', requireAdmin, (req: AuthedRequest, res) => {
    const client = db.db.prepare('SELECT id, name, relay_id FROM clients WHERE id = ?').get(req.params.id) as
      | { id: string; name: string; relay_id: string | null }
      | undefined;
    if (!client) {
      res.status(404).json({ error: 'Client not found.' });
      return;
    }
    db.db.prepare('DELETE FROM clients WHERE id = ?').run(client.id);
    if (client.relay_id) {
      db.db.prepare('UPDATE relays SET config_version = config_version + 1 WHERE id = ?').run(client.relay_id);
    }
    const audit = db.logAudit({
      category: 'infrastructure',
      severity: 'warning',
      actor: req.session?.username || 'admin',
      action: 'client.deleted',
      target: client.name,
      details: `Deleted client ${client.name} and associated forwarding rules.`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('client:updated', { id: client.id, deleted: true });
    broadcastEvent('rule:updated', { client_id: client.id });
    broadcastEvent('audit:created', audit);
    res.json({ ok: true });
  });

  // Port Forwarding Rules
  app.get('/api/rules', requireAdmin, (req, res) => {
    const search = String(req.query.q || '').trim().toLowerCase();
    const relayId = String(req.query.relay_id || '').trim();
    const protocol = String(req.query.protocol || '').trim();
    const status = String(req.query.status || '').trim();

    let rows = db.db
      .prepare(`
        SELECT f.*, r.name as relay_name, p.ip_address as public_ip, c.name as client_name, c.tunnel_ip as client_tunnel_ip
        FROM forwarding_rules f
        JOIN relays r ON r.id = f.relay_id
        JOIN public_ips p ON p.id = f.public_ip_id
        JOIN clients c ON c.id = f.client_id
        ORDER BY f.created_at DESC, f.public_port_start ASC
      `)
      .all() as Array<Record<string, unknown>>;

    if (relayId) rows = rows.filter((r) => r.relay_id === relayId);
    if (protocol) rows = rows.filter((r) => r.protocol === protocol);
    if (status) rows = rows.filter((r) => r.status === status);
    if (search) {
      rows = rows.filter((r) => {
        const portText = `${r.public_port_start}-${r.public_port_end}:${r.target_port_start}`;
        return (
          String(r.name).toLowerCase().includes(search) ||
          String(r.public_ip).toLowerCase().includes(search) ||
          String(r.client_name).toLowerCase().includes(search) ||
          String(r.relay_name).toLowerCase().includes(search) ||
          portText.includes(search)
        );
      });
    }

    res.json({ rules: rows });
  });

  app.post('/api/rules', requireAdmin, (req: AuthedRequest, res) => {
    try {
      const created = db.createForwardingRulesTransactional({
        namePrefix: String(req.body?.name || ''),
        relayId: String(req.body?.relay_id || ''),
        publicIpId: String(req.body?.public_ip_id || ''),
        clientId: String(req.body?.client_id || ''),
        protocol: (req.body?.protocol || 'tcp') as Protocol,
        portSpec: String(req.body?.port_spec || ''),
        targetMapping: (req.body?.target_mapping || { mode: 'preserve' }) as TargetMappingInput,
        sourceCidr: String(req.body?.source_cidr || '0.0.0.0/0'),
        enabled: req.body?.enabled !== false,
        allowSystemPorts: Boolean(req.body?.allow_system_ports),
        actor: req.session?.username || 'admin',
        actorIp: getClientIp(req),
      });
      broadcastEvent('rule:updated', { created_count: created.length });
      res.status(201).json({ rules: created });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Rule validation failed.';
      res.status(409).json({ error: msg });
    }
  });

  app.post('/api/rules/bulk', requireAdmin, (req: AuthedRequest, res) => {
    const items = req.body?.items;
    if (!Array.isArray(items) || items.length === 0) {
      res.status(400).json({ error: 'Bulk request requires a non-empty items array.' });
      return;
    }

    const createdAll: unknown[] = [];
    const createdIds: string[] = [];
    try {
      for (const item of items) {
        const created = db.createForwardingRulesTransactional({
          namePrefix: String(item.name || ''),
          relayId: String(item.relay_id || ''),
          publicIpId: String(item.public_ip_id || ''),
          clientId: String(item.client_id || ''),
          protocol: (item.protocol || 'tcp') as Protocol,
          portSpec: String(item.port_spec || ''),
          targetMapping: (item.target_mapping || { mode: 'preserve' }) as TargetMappingInput,
          sourceCidr: String(item.source_cidr || '0.0.0.0/0'),
          enabled: item.enabled !== false,
          allowSystemPorts: Boolean(item.allow_system_ports),
          actor: req.session?.username || 'admin',
          actorIp: getClientIp(req),
        });
        for (const r of created) {
          createdAll.push(r);
          createdIds.push(r.id);
        }
      }
      broadcastEvent('rule:updated', { created_count: createdAll.length });
      res.status(201).json({ rules: createdAll });
    } catch (err) {
      if (createdIds.length > 0) {
        const del = db.db.prepare('DELETE FROM forwarding_rules WHERE id = ?');
        for (const id of createdIds) {
          del.run(id);
        }
        db.logAudit({
          category: 'forwarding',
          severity: 'warning',
          actor: req.session?.username || 'admin',
          action: 'forwarding.bulk_rolled_back',
          target: `${items.length} requested entries`,
          details: `Rolled back ${createdIds.length} partial rules after conflict: ${err instanceof Error ? err.message : 'unknown error'}`,
          ip_address: getClientIp(req),
        });
      }
      res.status(409).json({ error: err instanceof Error ? err.message : 'Bulk creation failed; rolled back.' });
    }
  });

  app.post('/api/rules/auto-allocate', requireAdmin, (req, res) => {
    try {
      const publicIpId = String(req.body?.public_ip_id || '');
      const protocol = String(req.body?.protocol || 'tcp') as Protocol;
      const count = Number(req.body?.count || 1);
      const blockSize = Number(req.body?.block_size || 1);
      const rangeStart = Number(req.body?.range_start || 20000);
      const rangeEnd = Number(req.body?.range_end || 30000);

      const blocks = db.autoAllocatePorts(publicIpId, protocol, count, blockSize, rangeStart, rangeEnd);
      const spec = blocks.map((b) => (b.start === b.end ? `${b.start}` : `${b.start}-${b.end}`)).join(', ');
      res.json({ blocks, port_spec: spec });
    } catch (err) {
      res.status(409).json({ error: err instanceof Error ? err.message : 'Auto-allocation failed.' });
    }
  });

  app.patch('/api/rules/:id', requireAdmin, (req: AuthedRequest, res) => {
    const existing = db.db.prepare('SELECT * FROM forwarding_rules WHERE id = ?').get(req.params.id) as
      | Record<string, unknown>
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Forwarding rule not found.' });
      return;
    }

    const name = req.body?.name !== undefined ? String(req.body.name).trim() : String(existing.name);
    const enabled = req.body?.enabled !== undefined ? (req.body.enabled ? 1 : 0) : Number(existing.enabled);
    const sourceCidr = req.body?.source_cidr !== undefined ? String(req.body.source_cidr).trim() : String(existing.source_cidr);
    const protocol = (req.body?.protocol !== undefined ? String(req.body.protocol) : String(existing.protocol)) as Protocol;

    if (!isValidCIDR(sourceCidr)) {
      res.status(400).json({ error: 'Invalid source CIDR.' });
      return;
    }
    if (!['tcp', 'udp', 'both'].includes(protocol)) {
      res.status(400).json({ error: 'Invalid protocol.' });
      return;
    }

    let pubStart = Number(existing.public_port_start);
    let pubEnd = Number(existing.public_port_end);
    let tgtStart = Number(existing.target_port_start);
    let tgtEnd = Number(existing.target_port_end);

    if (req.body?.port_spec) {
      try {
        const spans = parsePortSpec(String(req.body.port_spec));
        if (spans.length !== 1) {
          res.status(400).json({ error: 'Single-rule edit accepts one port or contiguous range.' });
          return;
        }
        pubStart = spans[0].start;
        pubEnd = spans[0].end;
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid port specification.' });
        return;
      }
    }
    if (req.body?.target_port !== undefined) {
      const t = Number(req.body.target_port);
      if (!Number.isInteger(t) || t < 1 || t > 65535) {
        res.status(400).json({ error: 'Target port must be 1-65535.' });
        return;
      }
      tgtStart = t;
      tgtEnd = pubEnd > pubStart ? Math.min(65535, t + (pubEnd - pubStart)) : t;
    }

    const otherRules = db.db
      .prepare('SELECT id, name, protocol, public_port_start, public_port_end FROM forwarding_rules WHERE public_ip_id = ? AND id != ?')
      .all(existing.public_ip_id as string, existing.id as string) as Array<{
      id: string;
      name: string;
      protocol: Protocol;
      public_port_start: number;
      public_port_end: number;
    }>;

    const overlap = otherRules.find(
      (r) =>
        (r.protocol === 'both' || protocol === 'both' || r.protocol === protocol) &&
        r.public_port_start <= pubEnd &&
        pubStart <= r.public_port_end
    );
    if (overlap) {
      res.status(409).json({ error: `Port conflict with existing rule "${overlap.name}".` });
      return;
    }

    // Updated enabled rules return to 'pending' until the relay acknowledges nftables application
    const status = enabled ? 'pending' : 'disabled';
    const now = new Date().toISOString();
    db.db
      .prepare(`
        UPDATE forwarding_rules
        SET name = ?, protocol = ?, public_port_start = ?, public_port_end = ?,
            target_port_start = ?, target_port_end = ?, source_cidr = ?,
            enabled = ?, status = ?, last_error = '', updated_at = ?
        WHERE id = ?
      `)
      .run(name, protocol, pubStart, pubEnd, tgtStart, tgtEnd, sourceCidr, enabled, status, now, existing.id as string);

    db.db.prepare('UPDATE relays SET config_version = config_version + 1 WHERE id = ?').run(existing.relay_id as string);

    const audit = db.logAudit({
      category: 'forwarding',
      severity: 'info',
      actor: req.session?.username || 'admin',
      action: enabled ? 'forwarding.updated' : 'forwarding.disabled',
      target: name,
      details: `Updated rule "${name}" (${pubStart}${pubEnd > pubStart ? `-${pubEnd}` : ''} -> ${tgtStart}, ${protocol}, ${status}).`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('rule:updated', { id: existing.id });
    broadcastEvent('audit:created', audit);
    res.json({ ok: true });
  });

  app.post('/api/rules/bulk-action', requireAdmin, (req: AuthedRequest, res) => {
    const ids = req.body?.ids;
    const action = String(req.body?.action || '');
    if (!Array.isArray(ids) || ids.length === 0) {
      res.status(400).json({ error: 'Select at least one rule.' });
      return;
    }
    if (!['enable', 'disable', 'delete'].includes(action)) {
      res.status(400).json({ error: 'Action must be enable, disable, or delete.' });
      return;
    }

    db.db.exec('BEGIN IMMEDIATE');
    try {
      const now = new Date().toISOString();
      if (action === 'delete') {
        const stmt = db.db.prepare('DELETE FROM forwarding_rules WHERE id = ?');
        for (const id of ids) stmt.run(String(id));
      } else {
        const enabled = action === 'enable' ? 1 : 0;
        const status = action === 'enable' ? 'pending' : 'disabled';
        const stmt = db.db.prepare('UPDATE forwarding_rules SET enabled = ?, status = ?, last_error = ?, updated_at = ? WHERE id = ?');
        for (const id of ids) stmt.run(enabled, status, '', now, String(id));
      }
      db.db.prepare('UPDATE relays SET config_version = config_version + 1').run();
      const audit = db.logAudit({
        category: 'forwarding',
        severity: action === 'delete' ? 'warning' : 'info',
        actor: req.session?.username || 'admin',
        action: `forwarding.bulk_${action}`,
        target: `${ids.length} rules`,
        details: `Executed bulk ${action} across ${ids.length} forwarding rule(s).`,
        ip_address: getClientIp(req),
      });
      db.db.exec('COMMIT');
      broadcastEvent('rule:updated', { bulk: action, count: ids.length });
      broadcastEvent('audit:created', audit);
      res.json({ ok: true, count: ids.length });
    } catch (err) {
      db.db.exec('ROLLBACK');
      res.status(500).json({ error: err instanceof Error ? err.message : 'Bulk action failed.' });
    }
  });

  app.delete('/api/rules/:id', requireAdmin, (req: AuthedRequest, res) => {
    const existing = db.db.prepare('SELECT id, name, relay_id FROM forwarding_rules WHERE id = ?').get(req.params.id) as
      | { id: string; name: string; relay_id: string }
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Rule not found.' });
      return;
    }
    db.db.prepare('DELETE FROM forwarding_rules WHERE id = ?').run(existing.id);
    db.db.prepare('UPDATE relays SET config_version = config_version + 1 WHERE id = ?').run(existing.relay_id);
    const audit = db.logAudit({
      category: 'forwarding',
      severity: 'warning',
      actor: req.session?.username || 'admin',
      action: 'forwarding.deleted',
      target: existing.name,
      details: `Deleted forwarding rule "${existing.name}".`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('rule:updated', { id: existing.id, deleted: true });
    broadcastEvent('audit:created', audit);
    res.json({ ok: true });
  });

  // Registration Codes
  app.get('/api/codes', requireAdmin, (_req, res) => {
    const codes = db.db
      .prepare(`
        SELECT rc.*, r.name as relay_name
        FROM registration_codes rc
        LEFT JOIN relays r ON r.id = rc.relay_id
        ORDER BY rc.created_at DESC
      `)
      .all();
    res.json({ codes });
  });

  app.post('/api/codes', requireAdmin, (req: AuthedRequest, res) => {
    const nodeType = String(req.body?.node_type || 'client') as 'relay' | 'client';
    const relayId = req.body?.relay_id ? String(req.body.relay_id) : null;
    const label = String(req.body?.label || '').trim();
    const ttlMinutes = Math.min(10080, Math.max(5, Number(req.body?.ttl_minutes || 60)));

    if (!['relay', 'client'].includes(nodeType)) {
      res.status(400).json({ error: 'node_type must be relay or client.' });
      return;
    }
    if (nodeType === 'client' && relayId) {
      const relay = db.db.prepare('SELECT id FROM relays WHERE id = ?').get(relayId);
      if (!relay) {
        res.status(404).json({ error: 'Target relay not found.' });
        return;
      }
    }

    const code = generateRandomCode(nodeType === 'relay' ? 'PNS-R' : 'PNS-C');
    const id = `code_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlMinutes * 60 * 1000).toISOString();

    db.db
      .prepare(
        'INSERT INTO registration_codes (id, code, node_type, relay_id, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      )
      .run(id, code, nodeType, relayId, label, expiresAt, now.toISOString());

    const audit = db.logAudit({
      category: 'registration',
      severity: 'info',
      actor: req.session?.username || 'admin',
      action: 'registration_code.generated',
      target: `${nodeType.toUpperCase()} (${label || 'unlabeled'})`,
      details: `Generated single-use ${nodeType} enrollment code expiring in ${ttlMinutes} minutes.`,
      ip_address: getClientIp(req),
    });
    broadcastEvent('code:updated', { id });
    broadcastEvent('audit:created', audit);

    res.status(201).json({
      id,
      code,
      node_type: nodeType,
      relay_id: relayId,
      label,
      expires_at: expiresAt,
      created_at: now.toISOString(),
    });
  });

  app.post('/api/codes/:id/revoke', requireAdmin, (req: AuthedRequest, res) => {
    const existing = db.db.prepare('SELECT id, code, used_at FROM registration_codes WHERE id = ?').get(req.params.id) as
      | { id: string; code: string; used_at: string | null }
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Registration code not found.' });
      return;
    }
    if (existing.used_at) {
      res.status(400).json({ error: 'Code has already been redeemed.' });
      return;
    }
    db.db.prepare('UPDATE registration_codes SET revoked_at = ? WHERE id = ?').run(new Date().toISOString(), existing.id);
    const audit = db.logAudit({
      category: 'registration',
      severity: 'warning',
      actor: req.session?.username || 'admin',
      action: 'registration_code.revoked',
      target: existing.id,
      details: 'Revoked unused enrollment registration code.',
      ip_address: getClientIp(req),
    });
    broadcastEvent('code:updated', { id: existing.id });
    broadcastEvent('audit:created', audit);
    res.json({ ok: true });
  });

  // Machine Enrollment: Relay
  app.post('/api/v1/enroll/relay', (req, res) => {
    const codeStr = String(req.body?.code || '').trim().toUpperCase();
    const name = String(req.body?.name || '').trim();
    const location = String(req.body?.location || 'Self-Hosted').trim();
    const primaryIp = String(req.body?.primary_ip || '').trim();
    const wgPublicKey = String(req.body?.wg_public_key || '').trim();
    const wgPort = Number(req.body?.wg_port || 51820);

    if (!codeStr.startsWith('PNS-R-')) {
      res.status(400).json({ error: 'Invalid relay enrollment code format.' });
      return;
    }
    if (!name || !isValidIPv4(primaryIp) || !isValidWireGuardPubKey(wgPublicKey)) {
      res.status(400).json({ error: 'Valid relay name, primary_ip, and WireGuard public key required.' });
      return;
    }
    if (!Number.isInteger(wgPort) || wgPort < 1 || wgPort > 65535) {
      res.status(400).json({ error: 'wg_port must be 1-65535.' });
      return;
    }

    db.db.exec('BEGIN IMMEDIATE');
    try {
      const codeRow = db.db
        .prepare('SELECT * FROM registration_codes WHERE code = ? AND node_type = ?')
        .get(codeStr, 'relay') as
        | { id: string; label: string; expires_at: string; used_at: string | null; revoked_at: string | null }
        | undefined;

      if (!codeRow) {
        db.db.exec('ROLLBACK');
        res.status(401).json({ error: 'Registration code not found.' });
        return;
      }
      if (codeRow.used_at || codeRow.revoked_at || new Date(codeRow.expires_at).getTime() < Date.now()) {
        db.db.exec('ROLLBACK');
        res.status(401).json({ error: 'Registration code is expired, revoked, or already redeemed.' });
        return;
      }

      const relayId = `rel_${crypto.randomUUID().slice(0, 10)}`;
      const ipId = `ip_${crypto.randomUUID().slice(0, 10)}`;
      const tok = generateMachineToken();
      const subnet = db.allocateTunnelSubnetForRelay();
      const now = new Date().toISOString();
      const finalName = codeRow.label || name;

      db.db
        .prepare(`
          INSERT INTO relays (
            id, name, location, primary_ip, wg_public_key, wg_port, tunnel_subnet, token_hash,
            status, available_port_range, last_heartbeat, config_version, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'online', '1024-65000', ?, 1, ?)
        `)
        .run(relayId, finalName, location, primaryIp, wgPublicKey, wgPort, subnet, tok.hash, now, now);

      db.db
        .prepare('INSERT INTO public_ips (id, relay_id, ip_address, interface_name, is_primary, notes, created_at) VALUES (?, ?, ?, ?, 1, ?, ?)')
        .run(ipId, relayId, primaryIp, 'eth0', 'Primary enrolled relay IP', now);

      db.db
        .prepare('INSERT INTO reserved_ranges (id, public_ip_id, start_port, end_port, protocol, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(`res_${crypto.randomUUID().slice(0, 10)}`, ipId, wgPort, wgPort, 'udp', 'Relay WireGuard listener', now);

      db.db
        .prepare('UPDATE registration_codes SET used_at = ?, used_by_machine = ? WHERE id = ?')
        .run(now, finalName, codeRow.id);

      const audit = db.logAudit({
        category: 'registration',
        severity: 'info',
        actor: finalName,
        action: 'relay.enrolled',
        target: finalName,
        details: `Relay ${finalName} (${primaryIp}) enrolled via single-use code on subnet ${subnet}.`,
        ip_address: getClientIp(req),
      });
      db.db.exec('COMMIT');

      broadcastEvent('relay:updated', { id: relayId });
      broadcastEvent('code:updated', { id: codeRow.id });
      broadcastEvent('audit:created', audit);

      res.status(201).json({
        relay_id: relayId,
        machine_token: tok.token,
        tunnel_subnet: subnet,
        wg_port: wgPort,
      });
    } catch (err) {
      db.db.exec('ROLLBACK');
      res.status(400).json({ error: err instanceof Error ? err.message : 'Enrollment failed.' });
    }
  });

  // Machine Enrollment: Client
  app.post('/api/v1/enroll/client', (req, res) => {
    const codeStr = String(req.body?.code || '').trim().toUpperCase();
    const name = String(req.body?.name || req.body?.hostname || '').trim();
    const hostname = String(req.body?.hostname || name).trim();
    const osInfo = String(req.body?.os_info || 'Linux').trim();
    const arch = String(req.body?.arch || 'amd64').trim();
    const wgPublicKey = String(req.body?.wg_public_key || '').trim();

    if (!codeStr.startsWith('PNS-C-')) {
      res.status(400).json({ error: 'Invalid client enrollment code format.' });
      return;
    }
    if (!name || !isValidWireGuardPubKey(wgPublicKey)) {
      res.status(400).json({ error: 'Valid client hostname and WireGuard public key required.' });
      return;
    }

    db.db.exec('BEGIN IMMEDIATE');
    try {
      const codeRow = db.db
        .prepare('SELECT * FROM registration_codes WHERE code = ? AND node_type = ?')
        .get(codeStr, 'client') as
        | { id: string; relay_id: string | null; label: string; expires_at: string; used_at: string | null; revoked_at: string | null }
        | undefined;

      if (!codeRow) {
        db.db.exec('ROLLBACK');
        res.status(401).json({ error: 'Registration code not found.' });
        return;
      }
      if (codeRow.used_at || codeRow.revoked_at || new Date(codeRow.expires_at).getTime() < Date.now()) {
        db.db.exec('ROLLBACK');
        res.status(401).json({ error: 'Registration code is expired, revoked, or already redeemed.' });
        return;
      }

      const targetRelay = (codeRow.relay_id
        ? db.db.prepare('SELECT * FROM relays WHERE id = ?').get(codeRow.relay_id)
        : db.db.prepare("SELECT * FROM relays WHERE status = 'online' ORDER BY created_at ASC LIMIT 1").get()) as
        | { id: string; name: string; primary_ip: string; wg_public_key: string; wg_port: number; tunnel_subnet: string }
        | undefined;

      if (!targetRelay) {
        db.db.exec('ROLLBACK');
        res.status(409).json({ error: 'No enrolled online relay server available to assign client.' });
        return;
      }

      const tunnelIp = db.allocateTunnelIpForRelay(targetRelay.id);
      const clientId = `cli_${crypto.randomUUID().slice(0, 10)}`;
      const tok = generateMachineToken();
      const now = new Date().toISOString();
      const settings = db.getSettings();

      db.db
        .prepare(`
          INSERT INTO clients (
            id, name, hostname, os_info, arch, relay_id, tunnel_ip, wg_public_key, token_hash,
            keepalive_sec, status, last_heartbeat, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected', ?, ?)
        `)
        .run(
          clientId,
          codeRow.label || name,
          hostname,
          osInfo,
          arch,
          targetRelay.id,
          tunnelIp,
          wgPublicKey,
          tok.hash,
          settings.default_keepalive_sec,
          now,
          now
        );

      db.db.prepare('UPDATE relays SET config_version = config_version + 1 WHERE id = ?').run(targetRelay.id);
      db.db
        .prepare('UPDATE registration_codes SET used_at = ?, used_by_machine = ? WHERE id = ?')
        .run(now, hostname, codeRow.id);

      const audit = db.logAudit({
        category: 'registration',
        severity: 'info',
        actor: hostname,
        action: 'client.enrolled',
        target: `${hostname} -> ${targetRelay.name}`,
        details: `Client ${hostname} enrolled with tunnel IP ${tunnelIp}.`,
        ip_address: getClientIp(req),
      });
      db.db.exec('COMMIT');

      broadcastEvent('client:updated', { id: clientId });
      broadcastEvent('code:updated', { id: codeRow.id });
      broadcastEvent('audit:created', audit);

      res.status(201).json({
        client_id: clientId,
        machine_token: tok.token,
        tunnel_ip: tunnelIp,
        keepalive_sec: settings.default_keepalive_sec,
        relay: {
          id: targetRelay.id,
          name: targetRelay.name,
          endpoint: `${targetRelay.primary_ip}:${targetRelay.wg_port}`,
          wg_public_key: targetRelay.wg_public_key,
          tunnel_subnet: targetRelay.tunnel_subnet,
        },
      });
    } catch (err) {
      db.db.exec('ROLLBACK');
      res.status(400).json({ error: err instanceof Error ? err.message : 'Client enrollment failed.' });
    }
  });

  // Relay config sync endpoint (transitions pending rules to applying when fetched)
  app.get('/api/v1/relay/sync', (req, res) => {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Relay bearer token required.' });
      return;
    }
    const tokenHash = sha256Hex(auth.slice(7).trim());
    const relay = db.db.prepare('SELECT * FROM relays WHERE token_hash = ?').get(tokenHash) as
      | { id: string; name: string; tunnel_subnet: string; wg_port: number; config_version: number }
      | undefined;
    if (!relay) {
      res.status(401).json({ error: 'Invalid relay token.' });
      return;
    }

    db.db
      .prepare("UPDATE forwarding_rules SET status = 'applying' WHERE relay_id = ? AND enabled = 1 AND status = 'pending'")
      .run(relay.id);

    const peers = db.db
      .prepare("SELECT id, tunnel_ip, wg_public_key, keepalive_sec FROM clients WHERE relay_id = ? AND status != 'revoked'")
      .all(relay.id);
    const rules = db.db
      .prepare(`
        SELECT f.id, f.protocol, f.public_port_start, f.public_port_end,
               f.target_port_start, f.target_port_end, f.source_cidr,
               p.ip_address as public_ip, c.tunnel_ip as client_tunnel_ip
        FROM forwarding_rules f
        JOIN public_ips p ON p.id = f.public_ip_id
        JOIN clients c ON c.id = f.client_id
        WHERE f.relay_id = ? AND f.enabled = 1 AND c.status != 'revoked'
      `)
      .all(relay.id);

    res.json({
      relay_id: relay.id,
      config_version: relay.config_version,
      wg_port: relay.wg_port,
      tunnel_subnet: relay.tunnel_subnet,
      peers,
      rules,
    });
  });

  // Relay confirmation callback after applying nftables ruleset
  app.post('/api/v1/relay/rules/ack', (req, res) => {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Relay bearer token required.' });
      return;
    }
    const tokenHash = sha256Hex(auth.slice(7).trim());
    const relay = db.db.prepare('SELECT id, name FROM relays WHERE token_hash = ?').get(tokenHash) as
      | { id: string; name: string }
      | undefined;
    if (!relay) {
      res.status(401).json({ error: 'Invalid relay token.' });
      return;
    }

    const appliedIds = Array.isArray(req.body?.applied_ids) ? req.body.applied_ids.map(String) : [];
    const failed = Array.isArray(req.body?.failed) ? req.body.failed : [];
    const counters = req.body?.counters && typeof req.body.counters === 'object' ? req.body.counters : undefined;

    db.ackRelayRules(relay.id, relay.name, appliedIds, failed, counters);
    broadcastEvent('rule:updated', { relay_id: relay.id });
    res.json({ ok: true });
  });

  app.post('/api/v1/relay/heartbeat', (req, res) => {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Relay bearer token required.' });
      return;
    }
    const tokenHash = sha256Hex(auth.slice(7).trim());
    const relay = db.db.prepare('SELECT id FROM relays WHERE token_hash = ?').get(tokenHash) as { id: string } | undefined;
    if (!relay) {
      res.status(401).json({ error: 'Invalid relay token.' });
      return;
    }
    const cpu = Number(req.body?.cpu_percent || 0);
    const mem = Number(req.body?.memory_percent || 0);
    const disk = Number(req.body?.disk_percent || 0);
    const uptime = Math.max(0, Math.floor(Number(req.body?.uptime_sec || 0)));
    const rxMbps = Number(req.body?.bandwidth_rx_mbps || 0);
    const txMbps = Number(req.body?.bandwidth_tx_mbps || 0);
    const totalRx = Math.max(0, Math.floor(Number(req.body?.total_bytes_rx || 0)));
    const totalTx = Math.max(0, Math.floor(Number(req.body?.total_bytes_tx || 0)));
    const now = new Date().toISOString();

    db.db
      .prepare(`
        UPDATE relays
        SET status = 'online', cpu_percent = ?, memory_percent = ?, disk_percent = ?, uptime_sec = ?,
            bandwidth_rx_mbps = ?, bandwidth_tx_mbps = ?, total_bytes_rx = ?, total_bytes_tx = ?, last_heartbeat = ?
        WHERE id = ?
      `)
      .run(cpu, mem, disk, uptime, rxMbps, txMbps, totalRx, totalTx, now, relay.id);

    db.recordTelemetrySample({
      relayId: relay.id,
      rxMbps,
      txMbps,
      cpuPercent: cpu,
      memoryPercent: mem,
      diskPercent: disk,
    });

    // Optional WireGuard peer handshake metrics reported by relay
    if (Array.isArray(req.body?.peers)) {
      const peerStmt = db.db.prepare(
        'UPDATE clients SET last_handshake = ?, total_bytes_rx = ?, total_bytes_tx = ? WHERE wg_public_key = ? AND relay_id = ?'
      );
      for (const p of req.body.peers) {
        if (p.wg_public_key) {
          peerStmt.run(
            p.last_handshake || now,
            Math.max(0, Number(p.rx_bytes || 0)),
            Math.max(0, Number(p.tx_bytes || 0)),
            String(p.wg_public_key),
            relay.id
          );
        }
      }
    }

    broadcastEvent('telemetry:tick', buildTelemetryFrame().data);
    res.json({ ok: true });
  });

  app.post('/api/v1/agent/heartbeat', (req, res) => {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Agent bearer token required.' });
      return;
    }
    const tokenHash = sha256Hex(auth.slice(7).trim());
    const client = db.db.prepare('SELECT id, status FROM clients WHERE token_hash = ?').get(tokenHash) as
      | { id: string; status: string }
      | undefined;
    if (!client || client.status === 'revoked') {
      res.status(401).json({ error: 'Invalid or revoked client token.' });
      return;
    }
    const cpu = Number(req.body?.cpu_percent || 0);
    const mem = Number(req.body?.memory_percent || 0);
    const disk = Number(req.body?.disk_percent || 0);
    const uptime = Math.max(0, Math.floor(Number(req.body?.uptime_sec || 0)));
    const latencyMs = Number(req.body?.latency_ms || 0);
    const rxMbps = Number(req.body?.bandwidth_rx_mbps || 0);
    const txMbps = Number(req.body?.bandwidth_tx_mbps || 0);
    const totalRx = Math.max(0, Math.floor(Number(req.body?.total_bytes_rx || 0)));
    const totalTx = Math.max(0, Math.floor(Number(req.body?.total_bytes_tx || 0)));
    const now = new Date().toISOString();

    db.db
      .prepare(`
        UPDATE clients
        SET status = 'connected', cpu_percent = ?, memory_percent = ?, disk_percent = ?, uptime_sec = ?,
            latency_ms = ?, bandwidth_rx_mbps = ?, bandwidth_tx_mbps = ?,
            total_bytes_rx = ?, total_bytes_tx = ?, last_handshake = ?, last_heartbeat = ?
        WHERE id = ?
      `)
      .run(cpu, mem, disk, uptime, latencyMs, rxMbps, txMbps, totalRx, totalTx, now, now, client.id);

    broadcastEvent('client:heartbeat', { id: client.id });
    res.json({ ok: true });
  });

  // Audit Logs
  app.get('/api/audit-logs', requireAdmin, (req, res) => {
    const category = String(req.query.category || '').trim();
    const severity = String(req.query.severity || '').trim();
    const q = String(req.query.q || '').trim().toLowerCase();

    let logs = db.db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 250').all() as Array<
      Record<string, unknown>
    >;
    if (category) logs = logs.filter((l) => l.category === category);
    if (severity) logs = logs.filter((l) => l.severity === severity);
    if (q) {
      logs = logs.filter(
        (l) =>
          String(l.action).toLowerCase().includes(q) ||
          String(l.target).toLowerCase().includes(q) ||
          String(l.details).toLowerCase().includes(q) ||
          String(l.actor).toLowerCase().includes(q)
      );
    }
    res.json({ logs });
  });

  // Settings, Backup & Restore
  app.get('/api/settings', requireAdmin, (_req, res) => {
    const settings = db.getSettings();
    const admin = db.getAdmin();
    res.json({
      settings,
      security: {
        totp_enabled: Boolean(admin?.totp_enabled),
        env_managed_password: Boolean(process.env.PNS_ADMIN_PASSWORD && process.env.PNS_ADMIN_PASSWORD.length > 0),
        admin_username: admin?.username || 'admin',
        admin_email: admin?.email || '',
      },
    });
  });

  app.put('/api/settings', requireAdmin, (req: AuthedRequest, res) => {
    const updated = db.updateSettings(req.body || {});
    const audit = db.logAudit({
      category: 'system',
      severity: 'info',
      actor: req.session?.username || 'admin',
      action: 'settings.updated',
      target: 'pns-controller',
      details: 'Updated system controller configuration settings.',
      ip_address: getClientIp(req),
    });
    broadcastEvent('audit:created', audit);
    res.json({ settings: updated });
  });

  app.get('/api/backup', requireAdmin, (req: AuthedRequest, res) => {
    const snapshot = db.exportBackup();
    db.logAudit({
      category: 'system',
      severity: 'info',
      actor: req.session?.username || 'admin',
      action: 'system.backup_exported',
      target: 'pns-controller',
      details: 'Exported full JSON configuration backup.',
      ip_address: getClientIp(req),
    });
    res.json(snapshot);
  });

  app.post('/api/restore', requireAdmin, (req: AuthedRequest, res) => {
    try {
      db.restoreBackup(req.body);
      const audit = db.logAudit({
        category: 'system',
        severity: 'warning',
        actor: req.session?.username || 'admin',
        action: 'system.backup_restored',
        target: 'pns-controller',
        details: 'Restored infrastructure topology and forwarding rules from backup snapshot.',
        ip_address: getClientIp(req),
      });
      broadcastEvent('relay:updated', { restored: true });
      broadcastEvent('client:updated', { restored: true });
      broadcastEvent('rule:updated', { restored: true });
      broadcastEvent('audit:created', audit);
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Restore failed.' });
    }
  });

  function buildTelemetryFrame() {
    db.refreshHeartbeatStatuses();
    const relays = db.db
      .prepare('SELECT id, name, status, cpu_percent, memory_percent, disk_percent, bandwidth_rx_mbps, bandwidth_tx_mbps FROM relays')
      .all() as Array<{
      id: string;
      name: string;
      status: string;
      cpu_percent: number;
      memory_percent: number;
      disk_percent: number;
      bandwidth_rx_mbps: number;
      bandwidth_tx_mbps: number;
    }>;
    const clients = db.db
      .prepare('SELECT id, name, relay_id, status, latency_ms, bandwidth_rx_mbps, bandwidth_tx_mbps FROM clients')
      .all() as Array<{
      id: string;
      name: string;
      relay_id: string | null;
      status: string;
      latency_ms: number;
      bandwidth_rx_mbps: number;
      bandwidth_tx_mbps: number;
    }>;
    const rulesCount = (
      db.db.prepare("SELECT COUNT(*) as c FROM forwarding_rules WHERE enabled = 1 AND status = 'active'").get() as {
        c: number;
      }
    ).c;

    const totalRx = relays.reduce((s, r) => s + Number(r.bandwidth_rx_mbps || 0), 0);
    const totalTx = relays.reduce((s, r) => s + Number(r.bandwidth_tx_mbps || 0), 0);

    return {
      type: 'telemetry:tick',
      timestamp: new Date().toISOString(),
      data: {
        has_relays: relays.length > 0,
        throughput_rx_mbps: Number(totalRx.toFixed(2)),
        throughput_tx_mbps: Number(totalTx.toFixed(2)),
        active_rules: rulesCount,
        relays,
        clients,
      },
    };
  }

  function attachWebSocket(server: http.Server): WebSocketServer {
    const wss = new WebSocketServer({ noServer: true });

    server.on('upgrade', (request, socket, head) => {
      const url = new URL(request.url || '/', 'http://localhost');
      if (url.pathname !== '/ws/monitor') {
        return;
      }
      const cookies = parseCookies(request.headers.cookie);
      const authHeader = request.headers.authorization;
      const bearer = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
      const session = verifySessionToken(bearer || cookies.pns_session);
      if (!session) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }

      wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request);
      });
    });

    wss.on('connection', (ws) => {
      wsClients.add(ws);
      ws.send(JSON.stringify(buildTelemetryFrame()));
      ws.on('close', () => {
        wsClients.delete(ws);
      });
    });

    const interval = setInterval(() => {
      if (wsClients.size === 0) return;
      const frame = JSON.stringify(buildTelemetryFrame());
      for (const ws of wsClients) {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(frame);
        }
      }
    }, 5000);
    interval.unref();

    server.on('close', () => {
      clearInterval(interval);
      wss.close();
    });
    wss.on('close', () => clearInterval(interval));
    return wss;
  }

  return { app, db, attachWebSocket, broadcastEvent };
}
