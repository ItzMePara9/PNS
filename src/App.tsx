import React, { useCallback, useEffect, useRef, useState } from 'react';
import { api } from './lib/api';
import type {
  AuditLog,
  AuthStatus,
  ClientNode,
  ForwardingRule,
  NavPage,
  OverviewData,
  PublicIp,
  RegistrationCode,
  Relay,
  ReservedRange,
  SystemSettings,
  TelemetryPoint,
} from './types/pns';
import { AuthGate } from './components/AuthGate';
import { Layout } from './components/Layout';
import { ToastRegion, type ToastMessage } from './components/ui/Primitives';
import { OverviewPage } from './pages/OverviewPage';
import { RelaysPage } from './pages/RelaysPage';
import { ClientsPage } from './pages/ClientsPage';
import { PortForwardingPage } from './pages/PortForwardingPage';
import { IpManagementPage } from './pages/IpManagementPage';
import { NetworkMonitorPage } from './pages/NetworkMonitorPage';
import { RegistrationCodesPage } from './pages/RegistrationCodesPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { SettingsPage } from './pages/SettingsPage';

export default function App() {
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [authLoading, setAuthLoading] = useState(true);

  const [activePage, setActivePage] = useState<NavPage>('overview');
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [relays, setRelays] = useState<Relay[]>([]);
  const [publicIps, setPublicIps] = useState<PublicIp[]>([]);
  const [reservedRanges, setReservedRanges] = useState<ReservedRange[]>([]);
  const [clients, setClients] = useState<ClientNode[]>([]);
  const [rules, setRules] = useState<ForwardingRule[]>([]);
  const [codes, setCodes] = useState<RegistrationCode[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [settings, setSettings] = useState<SystemSettings | null>(null);

  const [dataLoading, setDataLoading] = useState(false);
  const [dataError, setDataError] = useState<string | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [telemetry, setTelemetry] = useState<TelemetryPoint[]>([]);

  const [enrollRelayModalOpen, setEnrollRelayModalOpen] = useState(false);
  const [enrollClientModalOpen, setEnrollClientModalOpen] = useState(false);
  const [ruleModalOpen, setRuleModalOpen] = useState(false);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);

  const pushToast = useCallback((kind: 'success' | 'error' | 'info', text: string) => {
    const id = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 5000);
  }, []);

  const checkAuth = useCallback(async () => {
    try {
      const status = await api.getAuthStatus();
      setAuthStatus(status);
    } catch {
      setAuthStatus({
        needs_setup: false,
        env_managed: false,
        authenticated: false,
        username: null,
        email: null,
        csrf_token: null,
        totp_enabled: false,
      });
    } finally {
      setAuthLoading(false);
    }
  }, []);

  const loadAllData = useCallback(async () => {
    setDataLoading(true);
    setDataError(null);
    try {
      const [ovRes, relRes, cliRes, rulRes, ipRes, codRes, audRes, setRes] = await Promise.all([
        api.request<OverviewData>('/api/overview'),
        api.request<{ relays: Relay[]; public_ips: PublicIp[] }>('/api/relays'),
        api.request<{ clients: ClientNode[] }>('/api/clients'),
        api.request<{ rules: ForwardingRule[] }>('/api/rules'),
        api.request<{ public_ips: PublicIp[]; reserved_ranges: ReservedRange[] }>('/api/public-ips'),
        api.request<{ codes: RegistrationCode[] }>('/api/codes'),
        api.request<{ logs: AuditLog[] }>('/api/audit-logs'),
        api.request<{ settings: SystemSettings }>('/api/settings'),
      ]);

      setOverview(ovRes);
      setTelemetry(Array.isArray(ovRes.telemetry) ? ovRes.telemetry : []);
      setRelays(relRes.relays);
      setPublicIps(ipRes.public_ips);
      setReservedRanges(ipRes.reserved_ranges);
      setClients(cliRes.clients);
      setRules(rulRes.rules);
      setCodes(codRes.codes);
      setAuditLogs(audRes.logs);
      setSettings(setRes.settings);
    } catch (err) {
      const e = err as Error & { status?: number };
      if (e.status === 401) {
        api.clearSessionTokens();
        await checkAuth();
      } else {
        setDataError(e.message);
      }
    } finally {
      setDataLoading(false);
    }
  }, [checkAuth]);

  useEffect(() => {
    void checkAuth();
  }, [checkAuth]);

  useEffect(() => {
    if (!authStatus?.authenticated) return;
    void loadAllData();
  }, [authStatus?.authenticated, loadAllData]);

  useEffect(() => {
    if (!authStatus?.authenticated) {
      wsRef.current?.close();
      wsRef.current = null;
      setWsConnected(false);
      return;
    }

    let cancelled = false;

    function connect() {
      if (cancelled) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${proto}//${window.location.host}/ws/monitor`);
      wsRef.current = ws;

      ws.onopen = () => {
        if (!cancelled) setWsConnected(true);
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data) as {
            type: string;
            timestamp: string;
            data?: {
              has_relays?: boolean;
              throughput_rx_mbps?: number;
              throughput_tx_mbps?: number;
            };
          };
          if (msg.type === 'telemetry:tick' && msg.data?.has_relays) {
            setTelemetry((prev) => [
              ...prev.slice(-59),
              {
                timestamp: msg.timestamp,
                rxMbps: Number(msg.data?.throughput_rx_mbps || 0),
                txMbps: Number(msg.data?.throughput_tx_mbps || 0),
              },
            ]);
          } else if (
            ['relay:updated', 'client:updated', 'rule:updated', 'ip:updated', 'code:updated', 'audit:created'].includes(
              msg.type
            )
          ) {
            void loadAllData();
          }
        } catch {
          // Ignore malformed WS message
        }
      };

      ws.onclose = () => {
        if (!cancelled) {
          setWsConnected(false);
          reconnectTimerRef.current = window.setTimeout(connect, 3000);
        }
      };
    }

    connect();
    return () => {
      cancelled = true;
      if (reconnectTimerRef.current) window.clearTimeout(reconnectTimerRef.current);
      wsRef.current?.close();
    };
  }, [authStatus?.authenticated, loadAllData]);

  async function handleLogout() {
    try {
      await api.request('/api/auth/logout', { method: 'POST' });
    } catch {
      // Ignore logout failures
    }
    api.clearSessionTokens();
    setTelemetry([]);
    await checkAuth();
  }

  function handlePrimaryAction() {
    if (activePage === 'relays') {
      setEnrollRelayModalOpen(true);
    } else if (activePage === 'clients') {
      setEnrollClientModalOpen(true);
    } else {
      setActivePage('forwarding');
      setRuleModalOpen(true);
    }
  }

  const primaryActionLabel =
    activePage === 'relays'
      ? 'Enroll Relay'
      : activePage === 'clients'
        ? 'Enroll Client'
        : 'New Rule';

  const controllerUrl = settings?.controller_url || window.location.origin;

  if (authLoading || !authStatus) {
    return (
      <div className="min-h-screen bg-[#0A0D12] text-slate-400 flex items-center justify-center text-xs font-mono">
        Loading PNS Controller...
      </div>
    );
  }

  if (!authStatus.authenticated) {
    return (
      <AuthGate
        status={authStatus}
        onAuthenticated={() => {
          void checkAuth();
        }}
      />
    );
  }

  return (
    <>
      <Layout
        activePage={activePage}
        onNavigate={setActivePage}
        username={authStatus.username || 'admin'}
        nodeName={settings?.node_name}
        wsConnected={wsConnected}
        onPrimaryAction={handlePrimaryAction}
        primaryActionLabel={primaryActionLabel}
        onLogout={handleLogout}
      >
        {activePage === 'overview' && (
          <OverviewPage
            data={overview}
            telemetry={telemetry}
            loading={dataLoading}
            error={dataError}
            onNavigate={setActivePage}
            onRetry={loadAllData}
          />
        )}

        {activePage === 'relays' && (
          <RelaysPage
            relays={relays}
            publicIps={publicIps}
            loading={dataLoading}
            onReload={loadAllData}
            onToast={pushToast}
            enrollModalOpen={enrollRelayModalOpen}
            setEnrollModalOpen={setEnrollRelayModalOpen}
            controllerUrl={controllerUrl}
          />
        )}

        {activePage === 'clients' && (
          <ClientsPage
            clients={clients}
            relays={relays}
            loading={dataLoading}
            onReload={loadAllData}
            onToast={pushToast}
            enrollModalOpen={enrollClientModalOpen}
            setEnrollModalOpen={setEnrollClientModalOpen}
            controllerUrl={controllerUrl}
          />
        )}

        {activePage === 'forwarding' && (
          <PortForwardingPage
            rules={rules}
            relays={relays}
            publicIps={publicIps}
            clients={clients}
            loading={dataLoading}
            onReload={loadAllData}
            onToast={pushToast}
            createModalOpen={ruleModalOpen}
            setCreateModalOpen={setRuleModalOpen}
          />
        )}

        {activePage === 'ips' && (
          <IpManagementPage
            publicIps={publicIps}
            reservedRanges={reservedRanges}
            rules={rules}
            relays={relays}
            loading={dataLoading}
            onReload={loadAllData}
            onToast={pushToast}
          />
        )}

        {activePage === 'monitor' && (
          <NetworkMonitorPage
            relays={relays}
            clients={clients}
            telemetry={telemetry}
            wsConnected={wsConnected}
          />
        )}

        {activePage === 'codes' && (
          <RegistrationCodesPage
            codes={codes}
            relays={relays}
            loading={dataLoading}
            onReload={loadAllData}
            onToast={pushToast}
            controllerUrl={controllerUrl}
          />
        )}

        {activePage === 'audit' && <AuditLogsPage logs={auditLogs} loading={dataLoading} />}

        {activePage === 'settings' && <SettingsPage onReload={loadAllData} onToast={pushToast} />}
      </Layout>

      <ToastRegion
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </>
  );
}
