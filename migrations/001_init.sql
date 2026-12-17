-- PNS (Para Network Service) PostgreSQL Initial Schema
-- Version: 1.0.0

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS admins (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS relays (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    location TEXT NOT NULL DEFAULT 'Self-Hosted',
    primary_ip INET NOT NULL,
    wg_public_key TEXT NOT NULL,
    wg_port INTEGER NOT NULL DEFAULT 51820 CHECK (wg_port BETWEEN 1 AND 65535),
    tunnel_subnet CIDR NOT NULL DEFAULT '10.200.0.0/24',
    token_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'degraded', 'offline')),
    cpu_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    memory_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    disk_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    uptime_sec BIGINT NOT NULL DEFAULT 0,
    bandwidth_rx_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    bandwidth_tx_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    total_bytes_rx BIGINT NOT NULL DEFAULT 0,
    total_bytes_tx BIGINT NOT NULL DEFAULT 0,
    available_port_range TEXT NOT NULL DEFAULT '1024-65000',
    last_heartbeat TIMESTAMPTZ,
    config_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public_ips (
    id TEXT PRIMARY KEY,
    relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
    ip_address INET NOT NULL,
    interface_name TEXT NOT NULL DEFAULT 'eth0',
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (relay_id, ip_address)
);

CREATE TABLE IF NOT EXISTS reserved_ranges (
    id TEXT PRIMARY KEY,
    public_ip_id TEXT NOT NULL REFERENCES public_ips(id) ON DELETE CASCADE,
    start_port INTEGER NOT NULL CHECK (start_port BETWEEN 1 AND 65535),
    end_port INTEGER NOT NULL CHECK (end_port BETWEEN 1 AND 65535 AND end_port >= start_port),
    protocol TEXT NOT NULL DEFAULT 'both' CHECK (protocol IN ('tcp', 'udp', 'both')),
    reason TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    hostname TEXT NOT NULL,
    os_info TEXT NOT NULL,
    arch TEXT NOT NULL DEFAULT 'amd64',
    relay_id TEXT REFERENCES relays(id) ON DELETE SET NULL,
    tunnel_ip INET NOT NULL UNIQUE,
    wg_public_key TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    keepalive_sec INTEGER NOT NULL DEFAULT 25 CHECK (keepalive_sec BETWEEN 5 AND 300),
    status TEXT NOT NULL DEFAULT 'disconnected' CHECK (status IN ('connected', 'reconnecting', 'disconnected', 'revoked')),
    cpu_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    memory_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    disk_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    uptime_sec BIGINT NOT NULL DEFAULT 0,
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    bandwidth_rx_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    bandwidth_tx_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    total_bytes_rx BIGINT NOT NULL DEFAULT 0,
    total_bytes_tx BIGINT NOT NULL DEFAULT 0,
    last_handshake TIMESTAMPTZ,
    last_heartbeat TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS forwarding_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
    public_ip_id TEXT NOT NULL REFERENCES public_ips(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'both')),
    public_port_start INTEGER NOT NULL CHECK (public_port_start BETWEEN 1 AND 65535),
    public_port_end INTEGER NOT NULL CHECK (public_port_end BETWEEN 1 AND 65535 AND public_port_end >= public_port_start),
    target_port_start INTEGER NOT NULL CHECK (target_port_start BETWEEN 1 AND 65535),
    target_port_end INTEGER NOT NULL CHECK (target_port_end BETWEEN 1 AND 65535 AND target_port_end >= target_port_start),
    source_cidr CIDR NOT NULL DEFAULT '0.0.0.0/0',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applying', 'active', 'failed', 'disabled')),
    last_error TEXT NOT NULL DEFAULT '',
    bytes_forwarded BIGINT NOT NULL DEFAULT 0,
    active_connections INTEGER NOT NULL DEFAULT 0,
    applied_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS registration_codes (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    node_type TEXT NOT NULL CHECK (node_type IN ('relay', 'client')),
    relay_id TEXT REFERENCES relays(id) ON DELETE SET NULL,
    label TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    used_by_machine TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS telemetry_samples (
    id BIGSERIAL PRIMARY KEY,
    relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
    rx_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    tx_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    cpu_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    memory_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    disk_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL CHECK (category IN ('auth', 'forwarding', 'registration', 'infrastructure', 'system')),
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'error')),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rules_ip_ports ON forwarding_rules(public_ip_id, public_port_start, public_port_end);
CREATE INDEX IF NOT EXISTS idx_rules_relay ON forwarding_rules(relay_id);
CREATE INDEX IF NOT EXISTS idx_telemetry_relay_time ON telemetry_samples(relay_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
