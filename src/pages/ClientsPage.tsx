import React, { useMemo, useState } from 'react';
import { MonitorSmartphone, ShieldOff, RotateCcw, Trash2, KeyRound, Plus, Search, Copy } from 'lucide-react';
import type { ClientNode, RegistrationCode, Relay } from '../types/pns';
import { api, formatBytes, formatMbps, formatRelativeTime, formatUptime } from '../lib/api';
import {
  Button,
  ConfirmDialog,
  Dialog,
  EmptyState,
  Input,
  Select,
  SortableHeader,
  StatusDot,
  TableSkeleton,
} from '../components/ui/Primitives';

type ClientSortCol = 'name' | 'tunnel_ip' | 'status' | 'latency' | 'handshake';

export function ClientsPage({
  clients,
  relays,
  loading,
  onReload,
  onToast,
  enrollModalOpen,
  setEnrollModalOpen,
  controllerUrl,
}: {
  clients: ClientNode[];
  relays: Relay[];
  loading: boolean;
  onReload: () => Promise<void>;
  onToast: (kind: 'success' | 'error' | 'info', text: string) => void;
  enrollModalOpen: boolean;
  setEnrollModalOpen: (open: boolean) => void;
  controllerUrl: string;
}) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [relayFilter, setRelayFilter] = useState('');
  const [sortCol, setSortCol] = useState<ClientSortCol>('name');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  const [label, setLabel] = useState('');
  const [targetRelayId, setTargetRelayId] = useState(relays[0]?.id || '');
  const [ttlMinutes, setTtlMinutes] = useState('60');
  const [issuedCode, setIssuedCode] = useState<RegistrationCode | null>(null);
  const [busy, setBusy] = useState(false);

  const [inspectClient, setInspectClient] = useState<ClientNode | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ClientNode | null>(null);

  function toggleSort(col: ClientSortCol) {
    if (sortCol === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortCol(col);
      setSortDir('asc');
    }
  }

  const sortedClients = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = clients.filter((c) => {
      if (statusFilter && c.status !== statusFilter) return false;
      if (relayFilter && c.relay_id !== relayFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.hostname.toLowerCase().includes(q) ||
        c.tunnel_ip.toLowerCase().includes(q)
      );
    });
    const mult = sortDir === 'asc' ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (sortCol) {
        case 'name':
          return a.name.localeCompare(b.name) * mult;
        case 'tunnel_ip':
          return a.tunnel_ip.localeCompare(b.tunnel_ip) * mult;
        case 'status':
          return a.status.localeCompare(b.status) * mult;
        case 'latency':
          return (a.latency_ms - b.latency_ms) * mult;
        case 'handshake':
          return (new Date(a.last_handshake || 0).getTime() - new Date(b.last_handshake || 0).getTime()) * mult;
      }
    });
  }, [clients, search, statusFilter, relayFilter, sortCol, sortDir]);

  async function handleGenerateClientToken(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.request<RegistrationCode>('/api/codes', {
        method: 'POST',
        body: JSON.stringify({
          node_type: 'client',
          relay_id: targetRelayId || relays[0]?.id || null,
          label,
          ttl_minutes: Number(ttlMinutes),
        }),
      });
      setIssuedCode(res);
      setLabel('');
      onToast('success', `Generated client enrollment token ${res.code}.`);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to issue client token.');
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleRevoke(client: ClientNode) {
    const nextStatus = client.status === 'revoked' ? 'connected' : 'revoked';
    try {
      await api.request(`/api/clients/${client.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      onToast(
        nextStatus === 'revoked' ? 'info' : 'success',
        nextStatus === 'revoked'
          ? `Revoked access for ${client.name} and disabled forwarding rules.`
          : `Restored access for ${client.name}.`
      );
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to update client status.');
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await api.request(`/api/clients/${deleteTarget.id}`, { method: 'DELETE' });
      onToast('info', `Deleted client ${deleteTarget.name}.`);
      setDeleteTarget(null);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to delete client.');
    } finally {
      setBusy(false);
    }
  }

  function copyCmd(cmd: string) {
    navigator.clipboard.writeText(cmd).then(
      () => onToast('info', 'Copied command to clipboard.'),
      () => onToast('error', 'Clipboard write denied.')
    );
  }

  if (loading && clients.length === 0) {
    return <TableSkeleton rows={5} />;
  }

  const originUrl = controllerUrl || window.location.origin;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[260px]">
          <div className="relative flex-1 max-w-xs">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter name, hostname, tunnel IP..."
              className="pl-8 h-8"
            />
          </div>
          <Select value={relayFilter} onChange={(e) => setRelayFilter(e.target.value)} className="w-40 h-8">
            <option value="">All Relays</option>
            {relays.map((r) => (
              <option key={r.id} value={r.id}>{r.name}</option>
            ))}
          </Select>
          <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="w-36 h-8">
            <option value="">All Status</option>
            <option value="connected">Connected</option>
            <option value="reconnecting">Reconnecting</option>
            <option value="disconnected">Disconnected</option>
            <option value="revoked">Revoked</option>
          </Select>
        </div>

        <Button
          variant="primary"
          size="sm"
          onClick={() => {
            setIssuedCode(null);
            setEnrollModalOpen(true);
          }}
        >
          <Plus className="w-3.5 h-3.5" />
          Enroll Client
        </Button>
      </div>

      {sortedClients.length === 0 ? (
        <EmptyState
          icon={MonitorSmartphone}
          title={clients.length === 0 ? 'No clients enrolled' : 'No matching client nodes'}
          description={
            clients.length === 0
              ? 'Generate an enrollment code and run `pns connect <PNS-C-...>` on a private Linux host.'
              : 'Adjust search or status filter criteria.'
          }
          actionLabel={clients.length === 0 ? 'Enroll Client' : undefined}
          onAction={clients.length === 0 ? () => setEnrollModalOpen(true) : undefined}
        />
      ) : (
        <div className="bg-[#11161F] border border-[#1E2533] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#1E2533] bg-[#0D1118]">
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Client" column="name" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Relay</th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Tunnel IP" column="tunnel_ip" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Status" column="status" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="RTT" column="latency" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Host / Traffic</th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Handshake" column="handshake" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A212E]">
                {sortedClients.map((c) => (
                  <tr key={c.id} className="hover:bg-[#151C28] transition-colors">
                    <td className="py-2.5 px-4">
                      <div className="font-medium text-slate-100">{c.name}</div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {c.hostname} · {c.os_info} ({c.arch})
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-xs text-slate-300">
                      <div>{c.relay_name || 'Unassigned'}</div>
                      {c.relay_ip && <div className="text-[11px] text-slate-500 font-mono">{c.relay_ip}</div>}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-sky-300 tabular-nums">{c.tunnel_ip}</td>
                    <td className="py-2.5 px-4">
                      <StatusDot
                        tone={
                          c.status === 'connected'
                            ? 'emerald'
                            : c.status === 'reconnecting'
                              ? 'amber'
                              : 'rose'
                        }
                        label={c.status}
                      />
                      <div className="text-[11px] text-slate-500 font-mono">{c.active_rule_count ?? 0} rules</div>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-200 tabular-nums">
                      {c.status === 'revoked' ? '—' : c.latency_ms > 0 ? `${c.latency_ms.toFixed(1)} ms` : '—'}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs tabular-nums">
                      <div className="text-slate-300">
                        {formatMbps(c.bandwidth_rx_mbps + c.bandwidth_tx_mbps)} · {formatBytes(c.total_bytes_rx + c.total_bytes_tx)}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        CPU {c.cpu_percent.toFixed(0)}% · Mem {c.memory_percent.toFixed(0)}% · up {formatUptime(c.uptime_sec)}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {formatRelativeTime(c.last_handshake)}
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <div className="inline-flex items-center gap-1">
                        <Button size="sm" variant="ghost" onClick={() => setInspectClient(c)} title="Inspect WireGuard peer">
                          <KeyRound className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => handleToggleRevoke(c)}
                          title={c.status === 'revoked' ? 'Restore access' : 'Revoke access'}
                        >
                          {c.status === 'revoked' ? (
                            <RotateCcw className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <ShieldOff className="w-3.5 h-3.5 text-amber-400" />
                          )}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => setDeleteTarget(c)}
                          className="text-rose-400 hover:text-rose-300"
                          aria-label={`Delete ${c.name}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <Dialog
        open={enrollModalOpen}
        onClose={() => setEnrollModalOpen(false)}
        title="Enroll Client Agent"
        description="Issue a single-use enrollment token for an outbound WireGuard private host."
      >
        {!issuedCode ? (
          <form onSubmit={handleGenerateClientToken} className="space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Client Label</label>
              <Input
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="prod-api-01"
                required
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Assigned Relay</label>
                <Select
                  value={targetRelayId || relays[0]?.id || ''}
                  onChange={(e) => setTargetRelayId(e.target.value)}
                >
                  {relays.length === 0 ? (
                    <option value="">No relay enrolled yet</option>
                  ) : (
                    relays.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.name} ({r.primary_ip})
                      </option>
                    ))
                  )}
                </Select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Token TTL</label>
                <Select value={ttlMinutes} onChange={(e) => setTtlMinutes(e.target.value)}>
                  <option value="15">15 minutes</option>
                  <option value="60">1 hour</option>
                  <option value="360">6 hours</option>
                  <option value="1440">24 hours</option>
                </Select>
              </div>
            </div>
            <div className="pt-2 flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setEnrollModalOpen(false)}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={busy || relays.length === 0}>
                {busy ? 'Generating...' : 'Generate Enrollment Token'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="space-y-3.5">
            <div className="text-xs text-slate-300">
              Execute on your private server (outbound UDP & HTTPS only):
            </div>
            <div className="p-3 rounded-md bg-[#0A0D12] border border-[#232B3A]">
              <code className="block text-xs font-mono text-sky-300 break-all select-all">
                {`curl -fsSL ${originUrl}/installers/agent.sh | sudo bash && sudo pns connect ${issuedCode.code} --controller ${originUrl}`}
              </code>
            </div>
            <div className="flex items-center justify-between pt-1">
              <Button
                size="sm"
                variant="secondary"
                onClick={() =>
                  copyCmd(
                    `curl -fsSL ${originUrl}/installers/agent.sh | sudo bash && sudo pns connect ${issuedCode.code} --controller ${originUrl}`
                  )
                }
              >
                <Copy className="w-3.5 h-3.5" />
                Copy Command
              </Button>
              <Button size="sm" variant="primary" onClick={() => setEnrollModalOpen(false)}>Done</Button>
            </div>
          </div>
        )}
      </Dialog>

      <Dialog
        open={Boolean(inspectClient)}
        onClose={() => setInspectClient(null)}
        title={`WireGuard Peer · ${inspectClient?.name || ''}`}
      >
        {inspectClient && (
          <div className="space-y-3 text-xs">
            <div>
              <div className="text-slate-400">Tunnel IPv4</div>
              <div className="mt-1 font-mono text-sky-300">{inspectClient.tunnel_ip}/32</div>
            </div>
            <div>
              <div className="text-slate-400">WireGuard Public Key</div>
              <div className="mt-1 p-2.5 rounded-md bg-[#0A0D12] border border-[#232B3A] font-mono text-slate-200 break-all">
                {inspectClient.wg_public_key}
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <div className="text-slate-400">PersistentKeepalive</div>
                <div className="mt-1 font-mono text-slate-200">{inspectClient.keepalive_sec}s</div>
              </div>
              <div>
                <div className="text-slate-400">Assigned Relay</div>
                <div className="mt-1 text-slate-200">{inspectClient.relay_name || 'Unassigned'}</div>
              </div>
            </div>
          </div>
        )}
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDelete}
        title="Delete Client"
        message={`Delete "${deleteTarget?.name}" (${deleteTarget?.tunnel_ip})? Attached forwarding rules will also be removed.`}
        confirmLabel="Delete Client"
        danger
        busy={busy}
      />
    </div>
  );
}
