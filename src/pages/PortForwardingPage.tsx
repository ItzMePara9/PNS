import React, { useMemo, useState } from 'react';
import {
  ArrowLeftRight,
  Search,
  Plus,
  Layers,
  Wand2,
  Trash2,
  Pencil,
  Power,
} from 'lucide-react';
import type { ClientNode, ForwardingRule, Protocol, PublicIp, Relay } from '../types/pns';
import { api, formatBytes, formatPortSpan } from '../lib/api';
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

interface BulkItemDraft {
  id: string;
  name: string;
  client_id: string;
  protocol: Protocol;
  port_spec: string;
  mapping_mode: 'preserve' | 'single' | 'offset';
  target_port: string;
  source_cidr: string;
}

type RuleSortCol = 'name' | 'public_port' | 'protocol' | 'status' | 'traffic';

function statusTone(status: ForwardingRule['status']): 'emerald' | 'sky' | 'amber' | 'rose' | 'neutral' {
  switch (status) {
    case 'active':
      return 'emerald';
    case 'applying':
      return 'sky';
    case 'pending':
      return 'amber';
    case 'failed':
      return 'rose';
    default:
      return 'neutral';
  }
}

export function PortForwardingPage({
  rules,
  relays,
  publicIps,
  clients,
  loading,
  onReload,
  onToast,
  createModalOpen,
  setCreateModalOpen,
}: {
  rules: ForwardingRule[];
  relays: Relay[];
  publicIps: PublicIp[];
  clients: ClientNode[];
  loading: boolean;
  onReload: () => Promise<void>;
  onToast: (kind: 'success' | 'error' | 'info', text: string) => void;
  createModalOpen: boolean;
  setCreateModalOpen: (open: boolean) => void;
}) {
  const [search, setSearch] = useState('');
  const [relayFilter, setRelayFilter] = useState('');
  const [protocolFilter, setProtocolFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [sortCol, setSortCol] = useState<RuleSortCol>('public_port');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  const [ruleName, setRuleName] = useState('');
  const [relayId, setRelayId] = useState(relays[0]?.id || '');
  const [publicIpId, setPublicIpId] = useState('');
  const [clientId, setClientId] = useState(clients[0]?.id || '');
  const [protocol, setProtocol] = useState<Protocol>('tcp');
  const [portSpec, setPortSpec] = useState('');
  const [mappingMode, setMappingMode] = useState<'preserve' | 'single' | 'offset'>('preserve');
  const [targetPort, setTargetPort] = useState('');
  const [sourceCidr, setSourceCidr] = useState('0.0.0.0/0');
  const [busy, setBusy] = useState(false);

  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkRelayId, setBulkRelayId] = useState(relays[0]?.id || '');
  const [bulkPublicIpId, setBulkPublicIpId] = useState('');
  const [bulkItems, setBulkItems] = useState<BulkItemDraft[]>([
    {
      id: 'row_1',
      name: '',
      client_id: clients[0]?.id || '',
      protocol: 'tcp',
      port_spec: '',
      mapping_mode: 'preserve',
      target_port: '',
      source_cidr: '0.0.0.0/0',
    },
  ]);

  const [editRule, setEditRule] = useState<ForwardingRule | null>(null);
  const [editName, setEditName] = useState('');
  const [editProtocol, setEditProtocol] = useState<Protocol>('tcp');
  const [editPortSpec, setEditPortSpec] = useState('');
  const [editTargetPort, setEditTargetPort] = useState('');
  const [editSourceCidr, setEditSourceCidr] = useState('');

  const [deleteTarget, setDeleteTarget] = useState<ForwardingRule | null>(null);

  const effectiveRelayId = relayId || relays[0]?.id || '';
  const relayIps = useMemo(() => publicIps.filter((ip) => ip.relay_id === effectiveRelayId), [publicIps, effectiveRelayId]);
  const effectivePublicIpId = relayIps.find((ip) => ip.id === publicIpId)?.id || relayIps[0]?.id || '';
  const relayClients = useMemo(
    () => clients.filter((c) => c.relay_id === effectiveRelayId && c.status !== 'revoked'),
    [clients, effectiveRelayId]
  );
  const effectiveClientId = relayClients.find((c) => c.id === clientId)?.id || relayClients[0]?.id || clients[0]?.id || '';

  const effectiveBulkRelayId = bulkRelayId || relays[0]?.id || '';
  const bulkRelayIps = useMemo(
    () => publicIps.filter((ip) => ip.relay_id === effectiveBulkRelayId),
    [publicIps, effectiveBulkRelayId]
  );
  const effectiveBulkPublicIpId = bulkRelayIps.find((ip) => ip.id === bulkPublicIpId)?.id || bulkRelayIps[0]?.id || '';

  function toggleSort(col: RuleSortCol) {
    if (sortCol === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortCol(col);
      setSortDir('asc');
    }
  }

  const filteredRules = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = rules.filter((r) => {
      if (relayFilter && r.relay_id !== relayFilter) return false;
      if (protocolFilter && r.protocol !== protocolFilter) return false;
      if (statusFilter && r.status !== statusFilter) return false;
      if (!q) return true;
      const span = `${r.public_port_start}-${r.public_port_end}:${r.target_port_start}`;
      return (
        r.name.toLowerCase().includes(q) ||
        (r.public_ip || '').toLowerCase().includes(q) ||
        (r.client_name || '').toLowerCase().includes(q) ||
        (r.relay_name || '').toLowerCase().includes(q) ||
        span.includes(q)
      );
    });
    const mult = sortDir === 'asc' ? 1 : -1;
    return [...filtered].sort((a, b) => {
      switch (sortCol) {
        case 'name':
          return a.name.localeCompare(b.name) * mult;
        case 'public_port':
          return (a.public_port_start - b.public_port_start) * mult;
        case 'protocol':
          return a.protocol.localeCompare(b.protocol) * mult;
        case 'status':
          return a.status.localeCompare(b.status) * mult;
        case 'traffic':
          return (a.bytes_forwarded - b.bytes_forwarded) * mult;
      }
    });
  }, [rules, search, relayFilter, protocolFilter, statusFilter, sortCol, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filteredRules.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const pagedRules = filteredRules.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  async function handleAutoAllocate() {
    if (!effectivePublicIpId) {
      onToast('error', 'Select a relay and public IP first.');
      return;
    }
    try {
      const res = await api.request<{ port_spec: string }>('/api/rules/auto-allocate', {
        method: 'POST',
        body: JSON.stringify({
          public_ip_id: effectivePublicIpId,
          protocol,
          count: 1,
          block_size: 1,
          range_start: 20000,
          range_end: 40000,
        }),
      });
      setPortSpec(res.port_spec);
      onToast('info', `Allocated free port ${res.port_spec}.`);
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Auto-allocation failed.');
    }
  }

  async function handleCreateRule(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.request<{ rules: ForwardingRule[] }>('/api/rules', {
        method: 'POST',
        body: JSON.stringify({
          name: ruleName,
          relay_id: effectiveRelayId,
          public_ip_id: effectivePublicIpId,
          client_id: effectiveClientId,
          protocol,
          port_spec: portSpec,
          target_mapping: {
            mode: mappingMode,
            targetPort: mappingMode === 'preserve' ? undefined : Number(targetPort),
          },
          source_cidr: sourceCidr,
          enabled: true,
        }),
      });
      onToast('success', `Queued ${res.rules.length} forwarding rule(s) for relay nftables apply.`);
      setCreateModalOpen(false);
      setRuleName('');
      setPortSpec('');
      setTargetPort('');
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Rule validation failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleBulkCreate(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const items = bulkItems.map((item) => ({
        name: item.name,
        relay_id: effectiveBulkRelayId,
        public_ip_id: effectiveBulkPublicIpId,
        client_id: item.client_id || clients[0]?.id,
        protocol: item.protocol,
        port_spec: item.port_spec,
        target_mapping: {
          mode: item.mapping_mode,
          targetPort: item.mapping_mode === 'preserve' ? undefined : Number(item.target_port),
        },
        source_cidr: item.source_cidr,
        enabled: true,
      }));
      const res = await api.request<{ rules: ForwardingRule[] }>('/api/rules/bulk', {
        method: 'POST',
        body: JSON.stringify({ items }),
      });
      onToast('success', `Bulk batch queued (${res.rules.length} rules).`);
      setBulkOpen(false);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? `Rolled back: ${err.message}` : 'Bulk creation failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleEnabled(rule: ForwardingRule) {
    const currentlyEnabled = rule.enabled === 1 || rule.enabled === true;
    try {
      await api.request(`/api/rules/${rule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !currentlyEnabled }),
      });
      onToast('info', `${currentlyEnabled ? 'Disabled' : 'Enabled'} rule "${rule.name}".`);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to toggle rule.');
    }
  }

  async function handleBulkAction(action: 'enable' | 'disable' | 'delete') {
    if (selectedIds.length === 0) return;
    try {
      await api.request('/api/rules/bulk-action', {
        method: 'POST',
        body: JSON.stringify({ ids: selectedIds, action }),
      });
      onToast('info', `Executed bulk ${action} on ${selectedIds.length} rule(s).`);
      setSelectedIds([]);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Bulk action failed.');
    }
  }

  function openEditModal(rule: ForwardingRule) {
    setEditRule(rule);
    setEditName(rule.name);
    setEditProtocol(rule.protocol);
    setEditPortSpec(formatPortSpan(rule.public_port_start, rule.public_port_end));
    setEditTargetPort(String(rule.target_port_start));
    setEditSourceCidr(rule.source_cidr);
  }

  async function handleSaveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!editRule) return;
    setBusy(true);
    try {
      await api.request(`/api/rules/${editRule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          name: editName,
          protocol: editProtocol,
          port_spec: editPortSpec,
          target_port: Number(editTargetPort),
          source_cidr: editSourceCidr,
        }),
      });
      onToast('success', `Updated rule "${editName}" and queued relay reconciliation.`);
      setEditRule(null);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to update rule.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteRule() {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await api.request(`/api/rules/${deleteTarget.id}`, { method: 'DELETE' });
      onToast('info', `Deleted rule "${deleteTarget.name}".`);
      setDeleteTarget(null);
      setSelectedIds((prev) => prev.filter((id) => id !== deleteTarget.id));
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to delete rule.');
    } finally {
      setBusy(false);
    }
  }

  if (loading && rules.length === 0) {
    return <TableSkeleton rows={6} />;
  }

  const readyToCreate = relays.length > 0 && publicIps.length > 0 && clients.some((c) => c.status !== 'revoked');

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[260px]">
          <div className="relative flex-1 max-w-xs">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <Input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search rule, IP, port, client..."
              className="pl-8 h-8"
            />
          </div>
          <Select
            value={relayFilter}
            onChange={(e) => {
              setRelayFilter(e.target.value);
              setPage(1);
            }}
            className="w-36 h-8"
          >
            <option value="">All Relays</option>
            {relays.map((r) => (
              <option key={r.id} value={r.id}>{r.name}</option>
            ))}
          </Select>
          <Select
            value={protocolFilter}
            onChange={(e) => {
              setProtocolFilter(e.target.value);
              setPage(1);
            }}
            className="w-32 h-8"
          >
            <option value="">All Protocols</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="both">TCP + UDP</option>
          </Select>
          <Select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
            className="w-32 h-8"
          >
            <option value="">All Status</option>
            <option value="active">Active</option>
            <option value="pending">Pending</option>
            <option value="applying">Applying</option>
            <option value="failed">Failed</option>
            <option value="disabled">Disabled</option>
          </Select>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Button variant="secondary" size="sm" onClick={() => setBulkOpen(true)} disabled={!readyToCreate}>
            <Layers className="w-3.5 h-3.5" />
            Bulk Create
          </Button>
          <Button variant="primary" size="sm" onClick={() => setCreateModalOpen(true)} disabled={!readyToCreate}>
            <Plus className="w-3.5 h-3.5" />
            New Rule
          </Button>
        </div>
      </div>

      {selectedIds.length > 0 && (
        <div className="px-4 py-2 rounded-md bg-[#11161F] border border-sky-500/40 flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs font-mono text-slate-200 tabular-nums">{selectedIds.length} rule(s) selected</span>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="secondary" onClick={() => handleBulkAction('enable')}>Enable</Button>
            <Button size="sm" variant="secondary" onClick={() => handleBulkAction('disable')}>Disable</Button>
            <Button size="sm" variant="danger" onClick={() => handleBulkAction('delete')}>Delete</Button>
          </div>
        </div>
      )}

      {filteredRules.length === 0 ? (
        <EmptyState
          icon={ArrowLeftRight}
          title={rules.length === 0 ? 'No forwarding rules configured' : 'No rules match current filters'}
          description={
            !readyToCreate
              ? 'Enroll at least one relay server and one WireGuard client node before creating forwarding rules.'
              : rules.length === 0
                ? 'Rules transition from pending to active only after the relay applies nftables and confirms.'
                : 'Adjust your search query or protocol/status filters.'
          }
          actionLabel={readyToCreate && rules.length === 0 ? 'New Rule' : undefined}
          onAction={readyToCreate && rules.length === 0 ? () => setCreateModalOpen(true) : undefined}
        />
      ) : (
        <div className="bg-[#11161F] border border-[#1E2533] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#1E2533] bg-[#0D1118]">
                  <th className="py-2.5 px-3.5 w-9">
                    <input
                      type="checkbox"
                      aria-label="Select all rules on page"
                      checked={pagedRules.length > 0 && pagedRules.every((r) => selectedIds.includes(r.id))}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelectedIds((prev) => Array.from(new Set([...prev, ...pagedRules.map((r) => r.id)])));
                        } else {
                          const pageIds = new Set(pagedRules.map((r) => r.id));
                          setSelectedIds((prev) => prev.filter((id) => !pageIds.has(id)));
                        }
                      }}
                      className="rounded border-[#232B3A] bg-[#0A0D12]"
                    />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Rule" column="name" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Public Endpoint" column="public_port" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Target</th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Proto" column="protocol" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Allowlist</th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="State" column="status" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Traffic" column="traffic" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A212E]">
                {pagedRules.map((rule) => {
                  const pubSpan = formatPortSpan(rule.public_port_start, rule.public_port_end);
                  const tgtSpan = formatPortSpan(rule.target_port_start, rule.target_port_end);
                  const enabledBool = rule.enabled === 1 || rule.enabled === true;
                  return (
                    <tr key={rule.id} className="hover:bg-[#151C28] transition-colors">
                      <td className="py-2.5 px-3.5">
                        <input
                          type="checkbox"
                          aria-label={`Select rule ${rule.name}`}
                          checked={selectedIds.includes(rule.id)}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setSelectedIds((prev) => [...prev, rule.id]);
                            } else {
                              setSelectedIds((prev) => prev.filter((id) => id !== rule.id));
                            }
                          }}
                          className="rounded border-[#232B3A] bg-[#0A0D12]"
                        />
                      </td>
                      <td className="py-2.5 px-4">
                        <div className="font-medium text-slate-100">{rule.name}</div>
                        <div className="text-[11px] text-slate-500">{rule.relay_name}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-200 tabular-nums whitespace-nowrap">
                        {rule.public_ip}:{pubSpan}
                      </td>
                      <td className="py-2.5 px-4">
                        <div className="font-mono text-xs text-sky-300 tabular-nums whitespace-nowrap">
                          {rule.client_tunnel_ip}:{tgtSpan}
                        </div>
                        <div className="text-[11px] text-slate-500">{rule.client_name}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs uppercase text-slate-300">
                        {rule.protocol === 'both' ? 'TCP/UDP' : rule.protocol}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-400 tabular-nums">{rule.source_cidr}</td>
                      <td className="py-2.5 px-4">
                        <StatusDot
                          tone={statusTone(rule.status)}
                          label={rule.status}
                          title={rule.last_error || undefined}
                        />
                        {rule.status === 'failed' && rule.last_error && (
                          <div className="text-[11px] text-rose-400 truncate max-w-[160px]" title={rule.last_error}>
                            {rule.last_error}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-300 tabular-nums whitespace-nowrap">
                        <div>{formatBytes(rule.bytes_forwarded)}</div>
                        <div className="text-[11px] text-slate-500">{rule.active_connections} conns</div>
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => handleToggleEnabled(rule)}
                            title={enabledBool ? 'Disable rule' : 'Enable rule'}
                          >
                            <Power className={`w-3.5 h-3.5 ${enabledBool ? 'text-emerald-400' : 'text-slate-500'}`} />
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => openEditModal(rule)} title="Edit rule">
                            <Pencil className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setDeleteTarget(rule)}
                            className="text-rose-400 hover:text-rose-300"
                            aria-label={`Delete ${rule.name}`}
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

          {totalPages > 1 && (
            <div className="px-4 py-2.5 border-t border-[#1E2533] flex items-center justify-between text-xs text-slate-400">
              <span className="font-mono tabular-nums">
                Page {currentPage} / {totalPages} · {filteredRules.length} rules
              </span>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="secondary" disabled={currentPage <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
                  Previous
                </Button>
                <Button size="sm" variant="secondary" disabled={currentPage >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>
                  Next
                </Button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Create Single / Mixed Spec Dialog */}
      <Dialog
        open={createModalOpen}
        onClose={() => setCreateModalOpen(false)}
        title="Create Forwarding Rule(s)"
        description="Supports single ports, comma lists (80, 443), or ranges (25000-25100)."
        maxWidth="max-w-2xl"
      >
        <form onSubmit={handleCreateRule} className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Rule Name / Prefix</label>
              <Input value={ruleName} onChange={(e) => setRuleName(e.target.value)} placeholder="Service Ingress" required />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Protocol</label>
              <Select value={protocol} onChange={(e) => setProtocol(e.target.value as Protocol)}>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="both">TCP + UDP</option>
              </Select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Relay</label>
              <Select
                value={effectiveRelayId}
                onChange={(e) => {
                  setRelayId(e.target.value);
                  setPublicIpId('');
                }}
              >
                {relays.map((r) => (
                  <option key={r.id} value={r.id}>{r.name}</option>
                ))}
              </Select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Public IP</label>
              <Select value={effectivePublicIpId} onChange={(e) => setPublicIpId(e.target.value)}>
                {relayIps.map((ip) => (
                  <option key={ip.id} value={ip.id}>{ip.ip_address}</option>
                ))}
              </Select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Destination Client</label>
              <Select value={effectiveClientId} onChange={(e) => setClientId(e.target.value)}>
                {clients
                  .filter((c) => c.status !== 'revoked')
                  .map((c) => (
                    <option key={c.id} value={c.id}>{c.name} ({c.tunnel_ip})</option>
                  ))}
              </Select>
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="text-xs font-medium text-slate-300">Public Ports / Ranges</label>
              <button
                type="button"
                onClick={handleAutoAllocate}
                className="text-xs text-sky-400 hover:text-sky-300 inline-flex items-center gap-1 cursor-pointer"
              >
                <Wand2 className="w-3 h-3" /> Auto-allocate free port
              </button>
            </div>
            <Input
              value={portSpec}
              onChange={(e) => setPortSpec(e.target.value)}
              placeholder="e.g. 80, 443, 25565-25575"
              className="font-mono"
              required
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-300 mb-1">Target Port Mapping</label>
              <Select
                value={mappingMode}
                onChange={(e) => setMappingMode(e.target.value as 'preserve' | 'single' | 'offset')}
              >
                <option value="preserve">Preserve Public Ports (1:1)</option>
                <option value="single">Translate to Single Target Port</option>
                <option value="offset">Translate Range Starting at Port</option>
              </Select>
            </div>
            {mappingMode !== 'preserve' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Target Port</label>
                <Input
                  type="number"
                  min={1}
                  max={65535}
                  value={targetPort}
                  onChange={(e) => setTargetPort(e.target.value)}
                  className="font-mono"
                  required
                />
              </div>
            )}
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Source IP Allowlist (CIDR)</label>
            <Input value={sourceCidr} onChange={(e) => setSourceCidr(e.target.value)} className="font-mono" required />
          </div>

          <div className="pt-2 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setCreateModalOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? 'Validating...' : 'Queue Rule(s)'}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Bulk Transactional Batch Dialog */}
      <Dialog
        open={bulkOpen}
        onClose={() => setBulkOpen(false)}
        title="Bulk Transactional Rule Creation"
        description="Validates all rows for overlaps and system ports atomically (full rollback on conflict)."
        maxWidth="max-w-4xl"
      >
        <form onSubmit={handleBulkCreate} className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Relay</label>
              <Select
                value={effectiveBulkRelayId}
                onChange={(e) => {
                  setBulkRelayId(e.target.value);
                  setBulkPublicIpId('');
                }}
              >
                {relays.map((r) => (
                  <option key={r.id} value={r.id}>{r.name}</option>
                ))}
              </Select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Public Ingress IP</label>
              <Select value={effectiveBulkPublicIpId} onChange={(e) => setBulkPublicIpId(e.target.value)}>
                {bulkRelayIps.map((ip) => (
                  <option key={ip.id} value={ip.id}>{ip.ip_address}</option>
                ))}
              </Select>
            </div>
          </div>

          <div className="space-y-2.5">
            {bulkItems.map((item, idx) => (
              <div
                key={item.id}
                className="p-3 rounded-md bg-[#0A0D12] border border-[#1E2533] grid grid-cols-1 sm:grid-cols-12 gap-2 items-end"
              >
                <div className="sm:col-span-3">
                  <label className="block text-[11px] text-slate-400 mb-1">Rule Name</label>
                  <Input
                    value={item.name}
                    onChange={(e) => {
                      const next = [...bulkItems];
                      next[idx].name = e.target.value;
                      setBulkItems(next);
                    }}
                    placeholder="Service"
                    className="h-8"
                    required
                  />
                </div>
                <div className="sm:col-span-3">
                  <label className="block text-[11px] text-slate-400 mb-1">Client</label>
                  <Select
                    value={item.client_id || clients[0]?.id || ''}
                    onChange={(e) => {
                      const next = [...bulkItems];
                      next[idx].client_id = e.target.value;
                      setBulkItems(next);
                    }}
                    className="h-8"
                  >
                    {clients
                      .filter((c) => c.status !== 'revoked')
                      .map((c) => (
                        <option key={c.id} value={c.id}>{c.name}</option>
                      ))}
                  </Select>
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-[11px] text-slate-400 mb-1">Proto</label>
                  <Select
                    value={item.protocol}
                    onChange={(e) => {
                      const next = [...bulkItems];
                      next[idx].protocol = e.target.value as Protocol;
                      setBulkItems(next);
                    }}
                    className="h-8"
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="both">Both</option>
                  </Select>
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-[11px] text-slate-400 mb-1">Public Ports</label>
                  <Input
                    value={item.port_spec}
                    onChange={(e) => {
                      const next = [...bulkItems];
                      next[idx].port_spec = e.target.value;
                      setBulkItems(next);
                    }}
                    placeholder="8080"
                    className="h-8 font-mono"
                    required
                  />
                </div>
                <div className="sm:col-span-1">
                  <label className="block text-[11px] text-slate-400 mb-1">Target</label>
                  <Input
                    value={item.target_port}
                    onChange={(e) => {
                      const next = [...bulkItems];
                      next[idx].target_port = e.target.value;
                      next[idx].mapping_mode = e.target.value ? 'single' : 'preserve';
                      setBulkItems(next);
                    }}
                    placeholder="same"
                    className="h-8 font-mono"
                  />
                </div>
                <div className="sm:col-span-1 flex justify-end">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={bulkItems.length <= 1}
                    onClick={() => setBulkItems(bulkItems.filter((_, i) => i !== idx))}
                    className="text-rose-400"
                    aria-label="Remove row"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>
            ))}
          </div>

          <div className="flex items-center justify-between pt-2">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() =>
                setBulkItems([
                  ...bulkItems,
                  {
                    id: `row_${Date.now()}`,
                    name: '',
                    client_id: clients[0]?.id || '',
                    protocol: 'tcp',
                    port_spec: '',
                    mapping_mode: 'preserve',
                    target_port: '',
                    source_cidr: '0.0.0.0/0',
                  },
                ])
              }
            >
              <Plus className="w-3.5 h-3.5" /> Add Row
            </Button>

            <div className="flex items-center gap-2">
              <Button type="button" variant="ghost" onClick={() => setBulkOpen(false)}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Committing...' : 'Commit Batch'}
              </Button>
            </div>
          </div>
        </form>
      </Dialog>

      <Dialog open={Boolean(editRule)} onClose={() => setEditRule(null)} title={`Edit Rule · ${editRule?.name || ''}`}>
        <form onSubmit={handleSaveEdit} className="space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Rule Name</label>
            <Input value={editName} onChange={(e) => setEditName(e.target.value)} required />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Protocol</label>
              <Select value={editProtocol} onChange={(e) => setEditProtocol(e.target.value as Protocol)}>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="both">Both</option>
              </Select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Public Port(s)</label>
              <Input value={editPortSpec} onChange={(e) => setEditPortSpec(e.target.value)} className="font-mono" required />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Target Port</label>
              <Input
                type="number"
                min={1}
                max={65535}
                value={editTargetPort}
                onChange={(e) => setEditTargetPort(e.target.value)}
                className="font-mono"
                required
              />
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Source CIDR</label>
            <Input value={editSourceCidr} onChange={(e) => setEditSourceCidr(e.target.value)} className="font-mono" required />
          </div>
          <div className="pt-2 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setEditRule(null)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Saving...' : 'Save Changes'}</Button>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDeleteRule}
        title="Delete Forwarding Rule"
        message={`Delete "${deleteTarget?.name}" (${deleteTarget?.public_ip}:${deleteTarget ? formatPortSpan(deleteTarget.public_port_start, deleteTarget.public_port_end) : ''})?`}
        confirmLabel="Delete Rule"
        danger
        busy={busy}
      />
    </div>
  );
}
