import React, { useMemo, useState } from 'react';
import { Server, RefreshCw, Trash2, Plus, Search, Copy, Pencil } from 'lucide-react';
import type { PublicIp, RegistrationCode, Relay } from '../types/pns';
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

type RelaySortCol = 'name' | 'status' | 'cpu' | 'throughput' | 'heartbeat';

export function RelaysPage({
  relays,
  publicIps,
  loading,
  onReload,
  onToast,
  enrollModalOpen,
  setEnrollModalOpen,
  controllerUrl,
}: {
  relays: Relay[];
  publicIps: PublicIp[];
  loading: boolean;
  onReload: () => Promise<void>;
  onToast: (kind: 'success' | 'error' | 'info', text: string) => void;
  enrollModalOpen: boolean;
  setEnrollModalOpen: (open: boolean) => void;
  controllerUrl: string;
}) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [sortCol, setSortCol] = useState<RelaySortCol>('name');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  // Enroll relay state (generates real single-use PNS-R- code)
  const [label, setLabel] = useState('');
  const [ttlMinutes, setTtlMinutes] = useState('60');
  const [issuedCode, setIssuedCode] = useState<RegistrationCode | null>(null);

  // Edit relay metadata
  const [editTarget, setEditTarget] = useState<Relay | null>(null);
  const [editLocation, setEditLocation] = useState('');
  const [editPool, setEditPool] = useState('');

  const [busy, setBusy] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Relay | null>(null);
  const [syncingId, setSyncingId] = useState<string | null>(null);

  function toggleSort(col: RelaySortCol) {
    if (sortCol === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortCol(col);
      setSortDir('asc');
    }
  }

  const sortedRelays = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = relays.filter((r) => {
      if (statusFilter && r.status !== statusFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.primary_ip.toLowerCase().includes(q) ||
        r.location.toLowerCase().includes(q)
      );
    });
    const mult = sortDir === 'asc' ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (sortCol) {
        case 'name':
          return a.name.localeCompare(b.name) * mult;
        case 'status':
          return a.status.localeCompare(b.status) * mult;
        case 'cpu':
          return (a.cpu_percent - b.cpu_percent) * mult;
        case 'throughput':
          return (a.bandwidth_rx_mbps + a.bandwidth_tx_mbps - (b.bandwidth_rx_mbps + b.bandwidth_tx_mbps)) * mult;
        case 'heartbeat':
          return (new Date(a.last_heartbeat || 0).getTime() - new Date(b.last_heartbeat || 0).getTime()) * mult;
      }
    });
  }, [relays, search, statusFilter, sortCol, sortDir]);

  async function handleGenerateRelayToken(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.request<RegistrationCode>('/api/codes', {
        method: 'POST',
        body: JSON.stringify({
          node_type: 'relay',
          label,
          ttl_minutes: Number(ttlMinutes),
        }),
      });
      setIssuedCode(res);
      setLabel('');
      onToast('success', `Generated single-use relay token ${res.code}.`);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to issue relay token.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!editTarget) return;
    setBusy(true);
    try {
      await api.request(`/api/relays/${editTarget.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ location: editLocation, available_port_range: editPool }),
      });
      onToast('success', `Updated relay ${editTarget.name}.`);
      setEditTarget(null);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Update failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSync(relay: Relay) {
    setSyncingId(relay.id);
    try {
      const res = await api.request<{ config_version: number }>(`/api/relays/${relay.id}/sync`, {
        method: 'POST',
      });
      onToast('success', `Queued config sync v${res.config_version} for ${relay.name}.`);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to queue sync.');
    } finally {
      setSyncingId(null);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await api.request(`/api/relays/${deleteTarget.id}`, { method: 'DELETE' });
      onToast('info', `Removed relay ${deleteTarget.name}.`);
      setDeleteTarget(null);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to remove relay.');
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

  if (loading && relays.length === 0) {
    return <TableSkeleton rows={5} />;
  }

  const originUrl = controllerUrl || window.location.origin;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[240px]">
          <div className="relative flex-1 max-w-xs">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter name, IP, location..."
              className="pl-8 h-8"
            />
          </div>
          <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="w-32 h-8">
            <option value="">All Status</option>
            <option value="online">Online</option>
            <option value="degraded">Degraded</option>
            <option value="offline">Offline</option>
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
          Enroll Relay
        </Button>
      </div>

      {sortedRelays.length === 0 ? (
        <EmptyState
          icon={Server}
          title={relays.length === 0 ? 'No relay servers enrolled' : 'No matching relay servers'}
          description={
            relays.length === 0
              ? 'Relays appear here automatically once enrolled via `pns relay connect <PNS-R-...>` from a public Linux host.'
              : 'Adjust search or status filter criteria.'
          }
          actionLabel={relays.length === 0 ? 'Enroll Relay Server' : undefined}
          onAction={relays.length === 0 ? () => setEnrollModalOpen(true) : undefined}
        />
      ) : (
        <div className="bg-[#11161F] border border-[#1E2533] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#1E2533] bg-[#0D1118]">
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Relay" column="name" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Public IPs</th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Status" column="status" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Host Load" column="cpu" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Traffic" column="throughput" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Peers / Rules</th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Heartbeat" column="heartbeat" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A212E]">
                {sortedRelays.map((relay) => {
                  const ips = publicIps.filter((ip) => ip.relay_id === relay.id);
                  return (
                    <tr key={relay.id} className="hover:bg-[#151C28] transition-colors">
                      <td className="py-2.5 px-4">
                        <div className="font-medium text-slate-100">{relay.name}</div>
                        <div className="text-[11px] text-slate-500 font-mono">
                          {relay.location} · :{relay.wg_port} · up {formatUptime(relay.uptime_sec)}
                        </div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-200 tabular-nums">
                        <div>{relay.primary_ip}</div>
                        {ips.length > 1 && <div className="text-[11px] text-slate-500">+{ips.length - 1} secondary</div>}
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusDot
                          tone={relay.status === 'online' ? 'emerald' : relay.status === 'degraded' ? 'amber' : 'rose'}
                          label={relay.status}
                        />
                        <div className="text-[11px] text-slate-500 font-mono">cfg v{relay.config_version}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-300 tabular-nums">
                        <div>CPU {relay.cpu_percent.toFixed(1)}% · Mem {relay.memory_percent.toFixed(0)}%</div>
                        <div className="text-[11px] text-slate-500">Disk {relay.disk_percent.toFixed(0)}%</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs tabular-nums">
                        <div className="text-slate-200">{formatMbps(relay.bandwidth_rx_mbps + relay.bandwidth_tx_mbps)}</div>
                        <div className="text-[11px] text-slate-500">{formatBytes(relay.total_bytes_rx + relay.total_bytes_tx)}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-300 tabular-nums">
                        <div>{relay.client_count ?? 0} peers · {relay.active_rule_count ?? 0} rules</div>
                        <div className="text-[11px] text-slate-500">{relay.available_port_range}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                        {formatRelativeTime(relay.last_heartbeat)}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => handleSync(relay)}
                            disabled={syncingId === relay.id}
                            title="Queue config sync"
                          >
                            <RefreshCw className={`w-3.5 h-3.5 ${syncingId === relay.id ? 'animate-spin' : ''}`} />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              setEditTarget(relay);
                              setEditLocation(relay.location);
                              setEditPool(relay.available_port_range);
                            }}
                            title="Edit relay metadata"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setDeleteTarget(relay)}
                            className="text-rose-400 hover:text-rose-300"
                            aria-label={`Delete ${relay.name}`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Real Enrollment Dialog */}
      <Dialog
        open={enrollModalOpen}
        onClose={() => setEnrollModalOpen(false)}
        title="Enroll Relay Server"
        description="Relays register themselves using a single-use enrollment token."
      >
        {!issuedCode ? (
          <form onSubmit={handleGenerateRelayToken} className="space-y-3.5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Relay Name</label>
                <Input
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="relay-eu-fra-01"
                  required
                />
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
              <Button type="button" variant="ghost" onClick={() => setEnrollModalOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Generating...' : 'Generate Enrollment Token'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="space-y-3.5">
            <div className="text-xs text-slate-300">
              Run on your public Debian/Ubuntu relay server. Once executed, the node appears in this table automatically.
            </div>
            <div className="p-3 rounded-md bg-[#0A0D12] border border-[#232B3A] space-y-2">
              <div className="text-[11px] uppercase tracking-wider text-slate-500">1. Install Relay & Connect</div>
              <code className="block text-xs font-mono text-sky-300 break-all select-all">
                {`curl -fsSL ${originUrl}/installers/relay.sh | sudo bash && sudo pns relay connect ${issuedCode.code} --controller ${originUrl}`}
              </code>
            </div>
            <div className="flex items-center justify-between pt-1">
              <Button
                size="sm"
                variant="secondary"
                onClick={() =>
                  copyCmd(
                    `curl -fsSL ${originUrl}/installers/relay.sh | sudo bash && sudo pns relay connect ${issuedCode.code} --controller ${originUrl}`
                  )
                }
              >
                <Copy className="w-3.5 h-3.5" />
                Copy Command
              </Button>
              <Button size="sm" variant="primary" onClick={() => setEnrollModalOpen(false)}>
                Done
              </Button>
            </div>
          </div>
        )}
      </Dialog>

      <Dialog open={Boolean(editTarget)} onClose={() => setEditTarget(null)} title={`Edit Relay · ${editTarget?.name || ''}`}>
        <form onSubmit={handleSaveEdit} className="space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Location</label>
            <Input value={editLocation} onChange={(e) => setEditLocation(e.target.value)} required />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Available Port Pool</label>
            <Input value={editPool} onChange={(e) => setEditPool(e.target.value)} className="font-mono" required />
          </div>
          <div className="pt-2 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setEditTarget(null)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={busy}>Save</Button>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDelete}
        title="Remove Relay Server"
        message={`Deleting "${deleteTarget?.name}" removes its public IP bindings and cascades attached forwarding rules.`}
        confirmLabel="Remove Relay"
        danger
        busy={busy}
      />
    </div>
  );
}
