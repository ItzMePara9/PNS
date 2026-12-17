import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  generateMachineToken,
  generateWireGuardPublicKey,
  hashPassword,
  isValidCIDR,
  isValidIPv4,
} from './security.ts';
import {
  detectSystemServiceConflicts,
  findFreePortBlocks,
  parsePortSpec,
  protocolsConflict,
  resolveTargetSpan,
  spansOverlap,
  type Protocol,
  type TargetMappingInput,
} from './forwarding.ts';

export interface RelayRecord {
  id: string;
  name: string;
  location: string;
  primary_ip: string;
  wg_public_key: string;
  wg_port: number;
  tunnel_subnet: string;
  status: 'online' | 'degraded' | 'offline';
  cpu_percent: number;
  memory_percent: number;
  disk_percent: number;
  uptime_sec: number;
  bandwidth_rx_mbps: number;
  bandwidth_tx_mbps: number;
  total_bytes_rx: number;
  total_bytes_tx: number;
  available_port_range: string;
  last_heartbeat: string | null;
  config_version: number;
  created_at: string;
}

export interface PublicIpRecord {
  id: string;
  relay_id: string;
  ip_address: string;
  interface_name: string;
  is_primary: number;
  notes: string;
  created_at: string;
}

export interface ReservedRangeRecord {
  id: string;
  public_ip_id: string;
  start_port: number;
  end_port: number;
  protocol: Protocol;
  reason: string;
  created_at: string;
}

export interface ClientRecord {
  id: string;
  name: string;
  hostname: string;
  os_info: string;
  arch: string;
  relay_id: string | null;
  tunnel_ip: string;
  wg_public_key: string;
  keepalive_sec: number;
  status: 'connected' | 'reconnecting' | 'disconnected' | 'revoked';
  cpu_percent: number;
  memory_percent: number;
  disk_percent: number;
  uptime_sec: number;
  latency_ms: number;
  bandwidth_rx_mbps: number;
  bandwidth_tx_mbps: number;
  total_bytes_rx: number;
  total_bytes_tx: number;
  last_handshake: string | null;
  last_heartbeat: string | null;
  created_at: string;
}

export type RuleStatus = 'pending' | 'applying' | 'active' | 'failed' | 'disabled';

export interface ForwardingRuleRecord {
  id: string;
  name: string;
  relay_id: string;
  public_ip_id: string;
  client_id: string;
  protocol: Protocol;
  public_port_start: number;
  public_port_end: number;
  target_port_start: number;
  target_port_end: number;
  source_cidr: string;
  enabled: number;
  status: RuleStatus;
  last_error: string;
  bytes_forwarded: number;
  active_connections: number;
  applied_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface RegistrationCodeRecord {
  id: string;
  code: string;
  node_type: 'relay' | 'client';
  relay_id: string | null;
  label: string;
  expires_at: string;
  used_at: string | null;
  revoked_at: string | null;
  used_by_machine: string | null;
  created_at: string;
}

export interface AuditLogRecord {
  id: string;
  category: 'auth' | 'forwarding' | 'registration' | 'infrastructure' | 'system';
  severity: 'info' | 'warning' | 'error';
  actor: string;
  action: string;
  target: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export interface SystemSettingsRecord {
  controller_url: string;
  node_name: string;
  default_keepalive_sec: number;
  session_ttl_sec: number;
  login_rate_limit_max: number;
  heartbeat_timeout_sec: number;
  allow_system_ports: boolean;
  auto_sync_interval_sec: number;
  current_version: string;
  update_channel: 'stable' | 'rc';
}

export class PnsDatabase {
  public readonly db: DatabaseSync;

  constructor(dbPath?: string) {
    const resolvedPath = dbPath ?? process.env.PNS_DB_PATH ?? path.resolve(process.cwd(), 'data', 'pns.db');
    if (resolvedPath !== ':memory:') {
      fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });
    }
    this.db = new DatabaseSync(resolvedPath);
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.migrate();
    this.initSettings();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS admins (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        totp_secret TEXT,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS relays (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        location TEXT NOT NULL,
        primary_ip TEXT NOT NULL,
        wg_public_key TEXT NOT NULL,
        wg_port INTEGER NOT NULL DEFAULT 51820,
        tunnel_subnet TEXT NOT NULL DEFAULT '10.200.0.0/24',
        token_hash TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'offline',
        cpu_percent REAL NOT NULL DEFAULT 0,
        memory_percent REAL NOT NULL DEFAULT 0,
        disk_percent REAL NOT NULL DEFAULT 0,
        uptime_sec INTEGER NOT NULL DEFAULT 0,
        bandwidth_rx_mbps REAL NOT NULL DEFAULT 0,
        bandwidth_tx_mbps REAL NOT NULL DEFAULT 0,
        total_bytes_rx INTEGER NOT NULL DEFAULT 0,
        total_bytes_tx INTEGER NOT NULL DEFAULT 0,
        available_port_range TEXT NOT NULL DEFAULT '1024-65000',
        last_heartbeat TEXT,
        config_version INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS public_ips (
        id TEXT PRIMARY KEY,
        relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
        ip_address TEXT NOT NULL,
        interface_name TEXT NOT NULL DEFAULT 'eth0',
        is_primary INTEGER NOT NULL DEFAULT 0,
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        UNIQUE(relay_id, ip_address)
      );

      CREATE TABLE IF NOT EXISTS reserved_ranges (
        id TEXT PRIMARY KEY,
        public_ip_id TEXT NOT NULL REFERENCES public_ips(id) ON DELETE CASCADE,
        start_port INTEGER NOT NULL,
        end_port INTEGER NOT NULL,
        protocol TEXT NOT NULL DEFAULT 'both',
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS clients (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        hostname TEXT NOT NULL,
        os_info TEXT NOT NULL,
        arch TEXT NOT NULL DEFAULT 'amd64',
        relay_id TEXT REFERENCES relays(id) ON DELETE SET NULL,
        tunnel_ip TEXT NOT NULL UNIQUE,
        wg_public_key TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        keepalive_sec INTEGER NOT NULL DEFAULT 25,
        status TEXT NOT NULL DEFAULT 'disconnected',
        cpu_percent REAL NOT NULL DEFAULT 0,
        memory_percent REAL NOT NULL DEFAULT 0,
        disk_percent REAL NOT NULL DEFAULT 0,
        uptime_sec INTEGER NOT NULL DEFAULT 0,
        latency_ms REAL NOT NULL DEFAULT 0,
        bandwidth_rx_mbps REAL NOT NULL DEFAULT 0,
        bandwidth_tx_mbps REAL NOT NULL DEFAULT 0,
        total_bytes_rx INTEGER NOT NULL DEFAULT 0,
        total_bytes_tx INTEGER NOT NULL DEFAULT 0,
        last_handshake TEXT,
        last_heartbeat TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS forwarding_rules (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
        public_ip_id TEXT NOT NULL REFERENCES public_ips(id) ON DELETE CASCADE,
        client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        protocol TEXT NOT NULL,
        public_port_start INTEGER NOT NULL,
        public_port_end INTEGER NOT NULL,
        target_port_start INTEGER NOT NULL,
        target_port_end INTEGER NOT NULL,
        source_cidr TEXT NOT NULL DEFAULT '0.0.0.0/0',
        enabled INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'pending',
        last_error TEXT NOT NULL DEFAULT '',
        bytes_forwarded INTEGER NOT NULL DEFAULT 0,
        active_connections INTEGER NOT NULL DEFAULT 0,
        applied_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS registration_codes (
        id TEXT PRIMARY KEY,
        code TEXT NOT NULL UNIQUE,
        node_type TEXT NOT NULL,
        relay_id TEXT REFERENCES relays(id) ON DELETE SET NULL,
        label TEXT NOT NULL DEFAULT '',
        expires_at TEXT NOT NULL,
        used_at TEXT,
        revoked_at TEXT,
        used_by_machine TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS telemetry_samples (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
        rx_mbps REAL NOT NULL DEFAULT 0,
        tx_mbps REAL NOT NULL DEFAULT 0,
        cpu_percent REAL NOT NULL DEFAULT 0,
        memory_percent REAL NOT NULL DEFAULT 0,
        disk_percent REAL NOT NULL DEFAULT 0,
        recorded_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        details TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_rules_ip_ports ON forwarding_rules(public_ip_id, public_port_start, public_port_end);
      CREATE INDEX IF NOT EXISTS idx_rules_relay ON forwarding_rules(relay_id);
      CREATE INDEX IF NOT EXISTS idx_telemetry_relay_time ON telemetry_samples(relay_id, recorded_at DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
    `);
  }

  private initSettings(): void {
    const existingSettings = this.db.prepare('SELECT COUNT(*) as c FROM settings WHERE key = ?').get('system') as {
      c: number;
    };
    if (existingSettings.c === 0) {
      const defaults: SystemSettingsRecord = {
        controller_url: process.env.APP_URL || '',
        node_name: 'pns-controller-01',
        default_keepalive_sec: 25,
        session_ttl_sec: 43200,
        login_rate_limit_max: 10,
        heartbeat_timeout_sec: 45,
        allow_system_ports: false,
        auto_sync_interval_sec: 15,
        current_version: '1.0.0',
        update_channel: 'stable',
      };
      this.db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('system', JSON.stringify(defaults));
    }
  }

  /**
   * Computes authentic machine online/offline state strictly from heartbeat timestamps.
   * Expired relays automatically transition to offline; expired clients transition to disconnected.
   */
  public refreshHeartbeatStatuses(): void {
    const settings = this.getSettings();
    const cutoff = new Date(Date.now() - settings.heartbeat_timeout_sec * 1000).toISOString();
    this.db
      .prepare("UPDATE relays SET status = 'offline', bandwidth_rx_mbps = 0, bandwidth_tx_mbps = 0 WHERE status != 'offline' AND (last_heartbeat IS NULL OR last_heartbeat < ?)")
      .run(cutoff);
    this.db
      .prepare("UPDATE clients SET status = 'disconnected', bandwidth_rx_mbps = 0, bandwidth_tx_mbps = 0 WHERE status = 'connected' AND (last_heartbeat IS NULL OR last_heartbeat < ?)")
      .run(cutoff);
  }

  public getSettings(): SystemSettingsRecord {
    const row = this.db.prepare('SELECT value FROM settings WHERE key = ?').get('system') as { value: string } | undefined;
    if (!row) {
      return {
        controller_url: process.env.APP_URL || '',
        node_name: 'pns-controller-01',
        default_keepalive_sec: 25,
        session_ttl_sec: 43200,
        login_rate_limit_max: 10,
        heartbeat_timeout_sec: 45,
        allow_system_ports: false,
        auto_sync_interval_sec: 15,
        current_version: '1.0.0',
        update_channel: 'stable',
      };
    }
    return JSON.parse(row.value) as SystemSettingsRecord;
  }

  public updateSettings(patch: Partial<SystemSettingsRecord>): SystemSettingsRecord {
    const current = this.getSettings();
    const updated: SystemSettingsRecord = {
      ...current,
      ...patch,
      default_keepalive_sec: Math.min(300, Math.max(5, Number(patch.default_keepalive_sec ?? current.default_keepalive_sec))),
      session_ttl_sec: Math.min(604800, Math.max(900, Number(patch.session_ttl_sec ?? current.session_ttl_sec))),
      login_rate_limit_max: Math.min(50, Math.max(3, Number(patch.login_rate_limit_max ?? current.login_rate_limit_max))),
      heartbeat_timeout_sec: Math.min(600, Math.max(15, Number(patch.heartbeat_timeout_sec ?? current.heartbeat_timeout_sec))),
      auto_sync_interval_sec: Math.min(300, Math.max(5, Number(patch.auto_sync_interval_sec ?? current.auto_sync_interval_sec))),
    };
    this.db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run('system', JSON.stringify(updated));
    return updated;
  }

  public logAudit(entry: Omit<AuditLogRecord, 'id' | 'created_at'>): AuditLogRecord {
    const id = `aud_${crypto.randomUUID().slice(0, 12)}`;
    const created_at = new Date().toISOString();
    this.db
      .prepare(
        'INSERT INTO audit_logs (id, category, severity, actor, action, target, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .run(id, entry.category, entry.severity, entry.actor, entry.action, entry.target, entry.details, entry.ip_address, created_at);
    return { id, ...entry, created_at };
  }

  public hasAdminAccount(): boolean {
    const row = this.db.prepare('SELECT COUNT(*) as c FROM admins').get() as { c: number };
    return row.c > 0;
  }

  public getAdmin(username?: string):
    | { id: string; username: string; email: string; password_hash: string; totp_secret: string | null; totp_enabled: number }
    | undefined {
    if (username) {
      return this.db.prepare('SELECT * FROM admins WHERE username = ?').get(username) as
        | { id: string; username: string; email: string; password_hash: string; totp_secret: string | null; totp_enabled: number }
        | undefined;
    }
    return this.db.prepare('SELECT * FROM admins LIMIT 1').get() as
      | { id: string; username: string; email: string; password_hash: string; totp_secret: string | null; totp_enabled: number }
      | undefined;
  }

  public createInitialAdmin(input: {
    username: string;
    email: string;
    password: string;
    totpSecret?: string | null;
    totpEnabled?: boolean;
  }): void {
    const now = new Date().toISOString();
    const hash = hashPassword(input.password);
    this.db
      .prepare(
        'INSERT INTO admins (id, username, email, password_hash, totp_secret, totp_enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .run(
        'adm_primary',
        input.username,
        input.email,
        hash,
        input.totpSecret ?? null,
        input.totpEnabled ? 1 : 0,
        now,
        now
      );
  }

  public allocateTunnelSubnetForRelay(): string {
    const used = new Set(
      (this.db.prepare('SELECT tunnel_subnet FROM relays').all() as Array<{ tunnel_subnet: string }>).map(
        (r) => r.tunnel_subnet
      )
    );
    for (let third = 200; third <= 254; third++) {
      const candidate = `10.${third}.0.0/24`;
      if (!used.has(candidate)) return candidate;
    }
    throw new Error('Exhausted /24 tunnel subnets in 10.200-254.0.0/24 pool.');
  }

  public allocateTunnelIpForRelay(relayId: string): string {
    const relay = this.db.prepare('SELECT tunnel_subnet FROM relays WHERE id = ?').get(relayId) as
      | { tunnel_subnet: string }
      | undefined;
    const prefix = relay?.tunnel_subnet?.split('.').slice(0, 3).join('.') || '10.200.0';
    const used = new Set(
      (this.db.prepare('SELECT tunnel_ip FROM clients').all() as Array<{ tunnel_ip: string }>).map((r) => r.tunnel_ip)
    );
    for (let host = 2; host <= 254; host++) {
      const candidate = `${prefix}.${host}`;
      if (!used.has(candidate)) {
        return candidate;
      }
    }
    throw new Error(`No available tunnel IP addresses remaining in subnet ${prefix}.0/24.`);
  }

  public createForwardingRulesTransactional(input: {
    namePrefix: string;
    relayId: string;
    publicIpId: string;
    clientId: string;
    protocol: Protocol;
    portSpec: string;
    targetMapping: TargetMappingInput;
    sourceCidr: string;
    enabled: boolean;
    allowSystemPorts?: boolean;
    actor: string;
    actorIp: string;
  }): ForwardingRuleRecord[] {
    if (!isValidCIDR(input.sourceCidr)) {
      throw new Error(`Invalid source CIDR "${input.sourceCidr}".`);
    }

    const relay = this.db.prepare('SELECT id, name FROM relays WHERE id = ?').get(input.relayId) as
      | { id: string; name: string }
      | undefined;
    if (!relay) throw new Error('Selected relay server does not exist.');

    const pubIp = this.db
      .prepare('SELECT id, relay_id, ip_address FROM public_ips WHERE id = ?')
      .get(input.publicIpId) as { id: string; relay_id: string; ip_address: string } | undefined;
    if (!pubIp || pubIp.relay_id !== relay.id) {
      throw new Error('Selected public IP does not belong to the chosen relay server.');
    }

    const client = this.db
      .prepare('SELECT id, name, relay_id, status FROM clients WHERE id = ?')
      .get(input.clientId) as { id: string; name: string; relay_id: string | null; status: string } | undefined;
    if (!client) throw new Error('Selected destination client does not exist.');
    if (client.status === 'revoked') throw new Error('Cannot forward traffic to a revoked client.');

    const spans = parsePortSpec(input.portSpec);
    const settings = this.getSettings();
    const allowSys = Boolean(input.allowSystemPorts ?? settings.allow_system_ports);

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existingRules = this.db
        .prepare('SELECT id, name, protocol, public_port_start, public_port_end FROM forwarding_rules WHERE public_ip_id = ?')
        .all(pubIp.id) as Array<{
        id: string;
        name: string;
        protocol: Protocol;
        public_port_start: number;
        public_port_end: number;
      }>;

      const reservedRanges = this.db
        .prepare('SELECT start_port, end_port, protocol, reason FROM reserved_ranges WHERE public_ip_id = ?')
        .all(pubIp.id) as Array<{ start_port: number; end_port: number; protocol: Protocol; reason: string }>;

      const created: ForwardingRuleRecord[] = [];
      const now = new Date().toISOString();

      const insertStmt = this.db.prepare(`
        INSERT INTO forwarding_rules (
          id, name, relay_id, public_ip_id, client_id, protocol,
          public_port_start, public_port_end, target_port_start, target_port_end,
          source_cidr, enabled, status, last_error, bytes_forwarded, active_connections, applied_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, 0, NULL, ?, ?)
      `);

      spans.forEach((span, idx) => {
        const sysConflicts = detectSystemServiceConflicts(span, allowSys);
        if (sysConflicts.length > 0) {
          throw new Error(
            `Port ${sysConflicts[0].port} conflicts with system service "${sysConflicts[0].service}".`
          );
        }

        const resConflict = reservedRanges.find(
          (r) =>
            protocolsConflict(r.protocol, input.protocol) &&
            spansOverlap(span, { start: r.start_port, end: r.end_port })
        );
        if (resConflict) {
          throw new Error(
            `Ports ${span.start}-${span.end} overlap reserved range ${resConflict.start_port}-${resConflict.end_port} (${resConflict.reason}).`
          );
        }

        const ruleConflict = existingRules.find(
          (r) =>
            protocolsConflict(r.protocol, input.protocol) &&
            spansOverlap(span, { start: r.public_port_start, end: r.public_port_end })
        );
        if (ruleConflict) {
          throw new Error(
            `Ports ${span.start}-${span.end} (${input.protocol}) overlap existing rule "${ruleConflict.name}" (${ruleConflict.public_port_start}-${ruleConflict.public_port_end} ${ruleConflict.protocol}).`
          );
        }

        const targetSpan = resolveTargetSpan(span, input.targetMapping);
        const ruleId = `rule_${crypto.randomUUID().slice(0, 12)}`;
        const label =
          spans.length > 1
            ? `${input.namePrefix.trim() || 'Forward'} (${span.start}${span.end > span.start ? `-${span.end}` : ''})`
            : input.namePrefix.trim() || `Forward ${span.start}${span.end > span.start ? `-${span.end}` : ''}`;

        // Rules always start as 'pending' until the assigned relay applies nftables and confirms via /api/v1/relay/rules/ack
        const status: RuleStatus = input.enabled ? 'pending' : 'disabled';
        insertStmt.run(
          ruleId,
          label,
          relay.id,
          pubIp.id,
          client.id,
          input.protocol,
          span.start,
          span.end,
          targetSpan.start,
          targetSpan.end,
          input.sourceCidr.trim(),
          input.enabled ? 1 : 0,
          status,
          now,
          now
        );

        existingRules.push({
          id: ruleId,
          name: label,
          protocol: input.protocol,
          public_port_start: span.start,
          public_port_end: span.end,
        });

        created.push({
          id: ruleId,
          name: label,
          relay_id: relay.id,
          public_ip_id: pubIp.id,
          client_id: client.id,
          protocol: input.protocol,
          public_port_start: span.start,
          public_port_end: span.end,
          target_port_start: targetSpan.start,
          target_port_end: targetSpan.end,
          source_cidr: input.sourceCidr.trim(),
          enabled: input.enabled ? 1 : 0,
          status,
          last_error: '',
          bytes_forwarded: 0,
          active_connections: 0,
          applied_at: null,
          created_at: now,
          updated_at: now,
        });

        if (idx === spans.length - 1) {
          this.db.prepare('UPDATE relays SET config_version = config_version + 1 WHERE id = ?').run(relay.id);
        }
      });

      this.logAudit({
        category: 'forwarding',
        severity: 'info',
        actor: input.actor,
        action: created.length > 1 ? 'forwarding.bulk_queued' : 'forwarding.queued',
        target: `${pubIp.ip_address} -> ${client.name}`,
        details: `Queued ${created.length} forwarding rule(s) for ports "${input.portSpec}" (${input.protocol}) awaiting relay nftables confirmation.`,
        ip_address: input.actorIp,
      });

      this.db.exec('COMMIT');
      return created;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  public ackRelayRules(
    relayId: string,
    relayName: string,
    appliedIds: string[],
    failed: Array<{ id: string; error: string }>,
    counters?: Record<string, { bytes?: number; connections?: number }>
  ): void {
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const okStmt = this.db.prepare(
        "UPDATE forwarding_rules SET status = 'active', last_error = '', applied_at = ?, updated_at = ? WHERE id = ? AND relay_id = ? AND enabled = 1"
      );
      for (const id of appliedIds) {
        okStmt.run(now, now, id, relayId);
      }

      const failStmt = this.db.prepare(
        "UPDATE forwarding_rules SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ? AND relay_id = ?"
      );
      for (const f of failed) {
        failStmt.run(f.error.slice(0, 500), now, f.id, relayId);
      }

      if (counters) {
        const cntStmt = this.db.prepare(
          'UPDATE forwarding_rules SET bytes_forwarded = ?, active_connections = ? WHERE id = ? AND relay_id = ?'
        );
        for (const [id, c] of Object.entries(counters)) {
          cntStmt.run(Math.max(0, Number(c.bytes || 0)), Math.max(0, Number(c.connections || 0)), id, relayId);
        }
      }

      if (failed.length > 0) {
        this.logAudit({
          category: 'forwarding',
          severity: 'error',
          actor: relayName,
          action: 'forwarding.apply_failed',
          target: relayName,
          details: `${failed.length} rule(s) failed nftables apply: ${failed[0].error}`,
          ip_address: 'relay',
        });
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  public recordTelemetrySample(sample: {
    relayId: string;
    rxMbps: number;
    txMbps: number;
    cpuPercent: number;
    memoryPercent: number;
    diskPercent: number;
  }): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        'INSERT INTO telemetry_samples (relay_id, rx_mbps, tx_mbps, cpu_percent, memory_percent, disk_percent, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      )
      .run(sample.relayId, sample.rxMbps, sample.txMbps, sample.cpuPercent, sample.memoryPercent, sample.diskPercent, now);

    // Prune older than latest 500 samples per relay
    this.db
      .prepare(
        'DELETE FROM telemetry_samples WHERE relay_id = ? AND id NOT IN (SELECT id FROM telemetry_samples WHERE relay_id = ? ORDER BY id DESC LIMIT 500)'
      )
      .run(sample.relayId, sample.relayId);
  }

  public autoAllocatePorts(publicIpId: string, protocol: Protocol, count: number, blockSize: number, rangeStart: number, rangeEnd: number) {
    const existingRules = this.db
      .prepare('SELECT public_port_start, public_port_end, protocol FROM forwarding_rules WHERE public_ip_id = ?')
      .all(publicIpId) as Array<{ public_port_start: number; public_port_end: number; protocol: Protocol }>;
    const reserved = this.db
      .prepare('SELECT start_port, end_port, protocol FROM reserved_ranges WHERE public_ip_id = ?')
      .all(publicIpId) as Array<{ start_port: number; end_port: number; protocol: Protocol }>;

    const occupied = [
      ...existingRules.map((r) => ({ start: r.public_port_start, end: r.public_port_end, protocol: r.protocol })),
      ...reserved.map((r) => ({ start: r.start_port, end: r.end_port, protocol: r.protocol })),
    ];

    return findFreePortBlocks(rangeStart, rangeEnd, occupied, protocol, count, blockSize);
  }

  public exportBackup(): Record<string, unknown> {
    return {
      version: '1.0.0',
      exported_at: new Date().toISOString(),
      settings: this.getSettings(),
      relays: this.db
        .prepare(
          'SELECT id, name, location, primary_ip, wg_public_key, wg_port, tunnel_subnet, available_port_range, config_version, created_at FROM relays'
        )
        .all(),
      public_ips: this.db.prepare('SELECT * FROM public_ips').all(),
      reserved_ranges: this.db.prepare('SELECT * FROM reserved_ranges').all(),
      clients: this.db
        .prepare(
          'SELECT id, name, hostname, os_info, arch, relay_id, tunnel_ip, wg_public_key, keepalive_sec, status, created_at FROM clients'
        )
        .all(),
      forwarding_rules: this.db.prepare('SELECT * FROM forwarding_rules').all(),
    };
  }

  public restoreBackup(snapshot: {
    settings?: Partial<SystemSettingsRecord>;
    relays?: Array<Partial<RelayRecord> & { id: string; name: string; primary_ip: string }>;
    public_ips?: PublicIpRecord[];
    reserved_ranges?: ReservedRangeRecord[];
    clients?: Array<Partial<ClientRecord> & { id: string; name: string; tunnel_ip: string }>;
    forwarding_rules?: ForwardingRuleRecord[];
  }): void {
    if (!snapshot || typeof snapshot !== 'object') {
      throw new Error('Invalid backup payload.');
    }
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.exec('DELETE FROM forwarding_rules; DELETE FROM reserved_ranges; DELETE FROM public_ips; DELETE FROM clients; DELETE FROM telemetry_samples; DELETE FROM relays;');

      const now = new Date().toISOString();
      if (snapshot.settings) {
        this.updateSettings(snapshot.settings);
      }

      if (Array.isArray(snapshot.relays)) {
        const stmt = this.db.prepare(`
          INSERT INTO relays (
            id, name, location, primary_ip, wg_public_key, wg_port, tunnel_subnet, token_hash,
            status, available_port_range, config_version, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'offline', ?, ?, ?)
        `);
        for (const r of snapshot.relays) {
          if (!r.id || !r.name || !isValidIPv4(r.primary_ip)) {
            throw new Error(`Invalid relay in backup: ${r.name ?? r.id}`);
          }
          stmt.run(
            r.id,
            r.name,
            r.location ?? 'Self-Hosted',
            r.primary_ip,
            r.wg_public_key ?? generateWireGuardPublicKey(),
            r.wg_port ?? 51820,
            r.tunnel_subnet ?? '10.200.0.0/24',
            generateMachineToken().hash,
            r.available_port_range ?? '1024-65000',
            r.config_version ?? 1,
            r.created_at ?? now
          );
        }
      }

      if (Array.isArray(snapshot.public_ips)) {
        const stmt = this.db.prepare(
          'INSERT INTO public_ips (id, relay_id, ip_address, interface_name, is_primary, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
        );
        for (const ip of snapshot.public_ips) {
          if (!isValidIPv4(ip.ip_address)) throw new Error(`Invalid public IP in backup: ${ip.ip_address}`);
          stmt.run(ip.id, ip.relay_id, ip.ip_address, ip.interface_name || 'eth0', ip.is_primary ? 1 : 0, ip.notes || '', ip.created_at || now);
        }
      }

      if (Array.isArray(snapshot.reserved_ranges)) {
        const stmt = this.db.prepare(
          'INSERT INTO reserved_ranges (id, public_ip_id, start_port, end_port, protocol, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
        );
        for (const rr of snapshot.reserved_ranges) {
          stmt.run(rr.id, rr.public_ip_id, rr.start_port, rr.end_port, rr.protocol || 'both', rr.reason || 'Reserved', rr.created_at || now);
        }
      }

      if (Array.isArray(snapshot.clients)) {
        const stmt = this.db.prepare(`
          INSERT INTO clients (
            id, name, hostname, os_info, arch, relay_id, tunnel_ip, wg_public_key, token_hash,
            keepalive_sec, status, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        for (const c of snapshot.clients) {
          if (!isValidIPv4(c.tunnel_ip)) throw new Error(`Invalid client tunnel IP in backup: ${c.tunnel_ip}`);
          stmt.run(
            c.id,
            c.name,
            c.hostname ?? c.name,
            c.os_info ?? 'Linux',
            c.arch ?? 'amd64',
            c.relay_id ?? null,
            c.tunnel_ip,
            c.wg_public_key ?? generateWireGuardPublicKey(),
            generateMachineToken().hash,
            c.keepalive_sec ?? 25,
            c.status === 'revoked' ? 'revoked' : 'disconnected',
            c.created_at ?? now
          );
        }
      }

      if (Array.isArray(snapshot.forwarding_rules)) {
        const stmt = this.db.prepare(`
          INSERT INTO forwarding_rules (
            id, name, relay_id, public_ip_id, client_id, protocol,
            public_port_start, public_port_end, target_port_start, target_port_end,
            source_cidr, enabled, status, last_error, bytes_forwarded, active_connections, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)
        `);
        for (const rule of snapshot.forwarding_rules) {
          stmt.run(
            rule.id,
            rule.name,
            rule.relay_id,
            rule.public_ip_id,
            rule.client_id,
            rule.protocol,
            rule.public_port_start,
            rule.public_port_end,
            rule.target_port_start,
            rule.target_port_end,
            rule.source_cidr || '0.0.0.0/0',
            rule.enabled ? 1 : 0,
            rule.enabled ? 'pending' : 'disabled',
            rule.bytes_forwarded || 0,
            rule.active_connections || 0,
            rule.created_at || now,
            rule.updated_at || now
          );
        }
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }
}
