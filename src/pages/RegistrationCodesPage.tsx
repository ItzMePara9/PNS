import React, { useMemo, useState } from 'react';
import { Key, Copy, Ban, Plus, Search } from 'lucide-react';
import type { RegistrationCode, Relay } from '../types/pns';
import { api, formatRelativeTime } from '../lib/api';
import { Button, Dialog, EmptyState, Input, Select, StatusDot, TableSkeleton } from '../components/ui/Primitives';

export function RegistrationCodesPage({
  codes,
  relays,
  loading,
  onReload,
  onToast,
  controllerUrl,
}: {
  codes: RegistrationCode[];
  relays: Relay[];
  loading: boolean;
  onReload: () => Promise<void>;
  onToast: (kind: 'success' | 'error' | 'info', text: string) => void;
  controllerUrl: string;
}) {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [nodeType, setNodeType] = useState<'client' | 'relay'>('relay');
  const [relayId, setRelayId] = useState(relays[0]?.id || '');
  const [label, setLabel] = useState('');
  const [ttlMinutes, setTtlMinutes] = useState('60');
  const [busy, setBusy] = useState(false);

  const [freshCode, setFreshCode] = useState<RegistrationCode | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return codes.filter((c) => {
      if (typeFilter && c.node_type !== typeFilter) return false;
      if (!q) return true;
      return (
        c.code.toLowerCase().includes(q) ||
        c.label.toLowerCase().includes(q) ||
        (c.used_by_machine || '').toLowerCase().includes(q)
      );
    });
  }, [codes, search, typeFilter]);

  async function handleGenerate(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const created = await api.request<RegistrationCode>('/api/codes', {
        method: 'POST',
        body: JSON.stringify({
          node_type: nodeType,
          relay_id: nodeType === 'client' ? relayId || relays[0]?.id || null : null,
          label,
          ttl_minutes: Number(ttlMinutes),
        }),
      });
      setFreshCode(created);
      setModalOpen(false);
      setLabel('');
      onToast('success', `Generated ${nodeType} enrollment code ${created.code}.`);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to generate registration code.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(code: RegistrationCode) {
    try {
      await api.request(`/api/codes/${code.id}/revoke`, { method: 'POST' });
      onToast('info', `Revoked ${code.code}.`);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to revoke code.');
    }
  }

  function copyCommand(text: string) {
    navigator.clipboard.writeText(text).then(
      () => onToast('info', 'Copied command to clipboard.'),
      () => onToast('error', 'Clipboard write denied.')
    );
  }

  if (loading && codes.length === 0) {
    return <TableSkeleton rows={5} />;
  }

  const originUrl = controllerUrl || window.location.origin;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[220px]">
          <div className="relative flex-1 max-w-xs">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search code, label, machine..."
              className="pl-8 h-8"
            />
          </div>
          <Select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="w-32 h-8">
            <option value="">All Roles</option>
            <option value="relay">Relay</option>
            <option value="client">Client</option>
          </Select>
        </div>

        <Button variant="primary" size="sm" onClick={() => setModalOpen(true)}>
          <Plus className="w-3.5 h-3.5" />
          Generate Code
        </Button>
      </div>

      {freshCode && (
        <section className="p-4 rounded-lg bg-[#11161F] border border-sky-500/40 space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-[13px] font-semibold text-slate-100">
              Enrollment Command ({freshCode.node_type.toUpperCase()})
            </h2>
            <button
              type="button"
              onClick={() => setFreshCode(null)}
              className="text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              Dismiss
            </button>
          </div>
          <p className="text-xs text-slate-400">
            Single-use token expires {new Date(freshCode.expires_at).toLocaleString()}.
          </p>
          <div className="p-2.5 rounded-md bg-[#0A0D12] border border-[#232B3A] flex items-center justify-between gap-3">
            <code className="text-xs font-mono text-sky-300 overflow-x-auto select-all">
              {freshCode.node_type === 'relay'
                ? `curl -fsSL ${originUrl}/installers/relay.sh | sudo bash && sudo pns relay connect ${freshCode.code} --controller ${originUrl}`
                : `curl -fsSL ${originUrl}/installers/agent.sh | sudo bash && sudo pns connect ${freshCode.code} --controller ${originUrl}`}
            </code>
            <Button
              size="sm"
              variant="secondary"
              onClick={() =>
                copyCommand(
                  freshCode.node_type === 'relay'
                    ? `curl -fsSL ${originUrl}/installers/relay.sh | sudo bash && sudo pns relay connect ${freshCode.code} --controller ${originUrl}`
                    : `curl -fsSL ${originUrl}/installers/agent.sh | sudo bash && sudo pns connect ${freshCode.code} --controller ${originUrl}`
                )
              }
            >
              <Copy className="w-3.5 h-3.5" />
              Copy
            </Button>
          </div>
        </section>
      )}

      {filtered.length === 0 ? (
        <EmptyState
          icon={Key}
          title={codes.length === 0 ? 'No registration codes issued' : 'No matching codes'}
          description="Generate a single-use token to install and register a relay server or client agent."
          actionLabel={codes.length === 0 ? 'Generate Code' : undefined}
          onAction={codes.length === 0 ? () => setModalOpen(true) : undefined}
        />
      ) : (
        <div className="bg-[#11161F] border border-[#1E2533] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#1E2533] bg-[#0D1118] text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="py-2.5 px-4 font-semibold">Code</th>
                  <th className="py-2.5 px-4 font-semibold">Role</th>
                  <th className="py-2.5 px-4 font-semibold">Label / Relay</th>
                  <th className="py-2.5 px-4 font-semibold">State</th>
                  <th className="py-2.5 px-4 font-semibold">Redeemed By</th>
                  <th className="py-2.5 px-4 font-semibold">Expires</th>
                  <th className="py-2.5 px-4 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A212E]">
                {filtered.map((c) => {
                  const expired = new Date(c.expires_at).getTime() < Date.now();
                  const state = c.used_at ? 'Redeemed' : c.revoked_at ? 'Revoked' : expired ? 'Expired' : 'Pending';
                  const tone = state === 'Pending' ? 'sky' : state === 'Redeemed' ? 'emerald' : 'neutral';
                  const cliCmd =
                    c.node_type === 'relay'
                      ? `sudo pns relay connect ${c.code} --controller ${originUrl}`
                      : `sudo pns connect ${c.code} --controller ${originUrl}`;

                  return (
                    <tr key={c.id} className="hover:bg-[#151C28]">
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-100">{c.code}</td>
                      <td className="py-2.5 px-4 font-mono text-xs uppercase text-slate-300">{c.node_type}</td>
                      <td className="py-2.5 px-4 text-xs text-slate-300">
                        <div>{c.label || '—'}</div>
                        {c.relay_name && <div className="text-[11px] text-slate-500">{c.relay_name}</div>}
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusDot tone={tone} label={state} />
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-400">{c.used_by_machine || '—'}</td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                        {formatRelativeTime(c.expires_at)}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <div className="inline-flex items-center gap-1">
                          {state === 'Pending' && (
                            <>
                              <Button size="sm" variant="ghost" onClick={() => copyCommand(cliCmd)} title="Copy CLI">
                                <Copy className="w-3.5 h-3.5" />
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() => handleRevoke(c)}
                                className="text-rose-400 hover:text-rose-300"
                                title="Revoke unused code"
                              >
                                <Ban className="w-3.5 h-3.5" />
                              </Button>
                            </>
                          )}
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

      <Dialog
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Generate Registration Code"
        description="Single-use token exchanged for a machine bearer token and WireGuard identity."
      >
        <form onSubmit={handleGenerate} className="space-y-3.5">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Node Type</label>
              <Select value={nodeType} onChange={(e) => setNodeType(e.target.value as 'client' | 'relay')}>
                <option value="relay">Relay Server (PNS-R)</option>
                <option value="client">Client Agent (PNS-C)</option>
              </Select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Expiration</label>
              <Select value={ttlMinutes} onChange={(e) => setTtlMinutes(e.target.value)}>
                <option value="15">15 Minutes</option>
                <option value="60">1 Hour</option>
                <option value="360">6 Hours</option>
                <option value="1440">24 Hours</option>
              </Select>
            </div>
          </div>

          {nodeType === 'client' && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Target Relay</label>
              <Select value={relayId || relays[0]?.id || ''} onChange={(e) => setRelayId(e.target.value)}>
                {relays.length === 0 ? (
                  <option value="">Auto-assign first online relay</option>
                ) : (
                  relays.map((r) => (
                    <option key={r.id} value={r.id}>{r.name} ({r.primary_ip})</option>
                  ))
                )}
              </Select>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Machine Label</label>
            <Input
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder={nodeType === 'relay' ? 'relay-eu-fra-01' : 'app-node-01'}
              required
            />
          </div>

          <div className="pt-2 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? 'Generating...' : 'Generate Code'}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
