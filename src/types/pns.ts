export type NavPage =
  | 'overview'
  | 'relays'
  | 'clients'
  | 'forwarding'
  | 'ips'
  | 'monitor'
  | 'codes'
  | 'audit'
  | 'settings';

export type Protocol = 'tcp' | 'udp' | 'both';
export type RuleStatus = 'pending' | 'applying' | 'active' | 'failed' | 'disabled';

export interface AuthStatus {
  needs_setup: boolean;
  env_managed: boolean;
  authenticated: boolean;
  username: string | null;
  email: string | null;
  csrf_token: string | null;
  totp_enabled: boolean;
}

export interface Relay {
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
  client_count?: number;
  active_rule_count?: number;
}

export interface PublicIp {
  id: string;
  relay_id: string;
  relay_name?: string;
  relay_location?: string;
  ip_address: string;
  interface_name: string;
  is_primary: number | boolean;
  notes: string;
  created_at: string;
}

export interface ReservedRange {
  id: string;
  public_ip_id: string;
  start_port: number;
  end_port: number;
  protocol: Protocol;
  reason: string;
  created_at: string;
}

export interface ClientNode {
  id: string;
  name: string;
  hostname: string;
  os_info: string;
  arch: string;
  relay_id: string | null;
  relay_name?: string | null;
  relay_ip?: string | null;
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
  active_rule_count?: number;
}

export interface ForwardingRule {
  id: string;
  name: string;
  relay_id: string;
  relay_name?: string;
  public_ip_id: string;
  public_ip?: string;
  client_id: string;
  client_name?: string;
  client_tunnel_ip?: string;
  protocol: Protocol;
  public_port_start: number;
  public_port_end: number;
  target_port_start: number;
  target_port_end: number;
  source_cidr: string;
  enabled: number | boolean;
  status: RuleStatus;
  last_error: string;
  bytes_forwarded: number;
  active_connections: number;
  applied_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface RegistrationCode {
  id: string;
  code: string;
  node_type: 'relay' | 'client';
  relay_id: string | null;
  relay_name?: string | null;
  label: string;
  expires_at: string;
  used_at: string | null;
  revoked_at: string | null;
  used_by_machine: string | null;
  created_at: string;
}

export interface AuditLog {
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

export interface SystemSettings {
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

export interface TelemetryPoint {
  timestamp: string;
  rxMbps: number;
  txMbps: number;
}

export interface OverviewData {
  stats: {
    total_relays: number;
    online_relays: number;
    total_clients: number;
    connected_clients: number;
    total_rules: number;
    active_rules: number;
    failed_rules: number;
    throughput_rx_mbps: number;
    throughput_tx_mbps: number;
    total_bandwidth_bytes: number;
    active_connections: number;
  };
  relays: Relay[];
  telemetry: TelemetryPoint[];
  recent_audit: AuditLog[];
}
