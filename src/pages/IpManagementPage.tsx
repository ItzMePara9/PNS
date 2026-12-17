import React, { useState } from 'react';
import { Globe, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import type { ForwardingRule, Protocol, PublicIp, Relay, ReservedRange } from '../types/pns';
import { api, formatPortSpan } from '../lib/api';
import { Button, Dialog, EmptyState, Input, Select, TableSkeleton } from '../components/ui/Primitives';

export function IpManagementPage({
  publicIps,
  reservedRanges,
  rules,
  relays,
  loading,
  onReload,
  onToast,
}: {
  publicIps: PublicIp[];
  reservedRanges: ReservedRange[];
  rules: ForwardingRule[];
  relays: Relay[];
  loading: boolean;
  onReload: () => Promise<void>;
  onToast: (kind: 'success' | 'error' | 'info', text: string) => void;
}) {
  const [addIpOpen, setAddIpOpen] = useState(false);
  const [relayId, setRelayId] = useState(relays[0]?.id || '');
  const [ipAddress, setIpAddress] = useState('');
  const [iface, setIface] = useState('eth0:1');
  const [notes, setNotes] = useState('');

  const [reserveIp, setReserveIp] = useState<PublicIp | null>(null);
  const [startPort, setStartPort] = useState('');
  const [endPort, setEndPort] = useState('');
  const [protocol, setProtocol] = useState<Protocol>('both');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleAddIp(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.request('/api/public-ips', {
        method: 'POST',
        body: JSON.stringify({
          relay_id: relayId || relays[0]?.id,
          ip_address: ipAddress,
          interface_name: iface,
          notes,
        }),
      });
      onToast('success', `Bound public IP ${ipAddress}.`);
      setAddIpOpen(false);
      setIpAddress('');
      setNotes('');
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to bind public IP.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteIp(ip: PublicIp) {
    try {
      await api.request(`/api/public-ips/${ip.id}`, { method: 'DELETE' });
      onToast('info', `Removed public IP ${ip.ip_address}.`);
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to remove IP.');
    }
  }

  async function handleReserveRange(e: React.FormEvent) {
    e.preventDefault();
    if (!reserveIp) return;
    setBusy(true);
    try {
      await api.request('/api/reserved-ranges', {
        method: 'POST',
        body: JSON.stringify({
          public_ip_id: reserveIp.id,
          start_port: Number(startPort),
          end_port: Number(endPort || startPort),
          protocol,
          reason,
        }),
      });
      onToast('success', `Reserved ports ${startPort}-${endPort || startPort} on ${reserveIp.ip_address}.`);
      setReserveIp(null);
      setStartPort('');
      setEndPort('');
      setReason('');
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Reservation conflict detected.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteReserved(id: string) {
    try {
      await api.request(`/api/reserved-ranges/${id}`, { method: 'DELETE' });
      onToast('info', 'Removed port reservation.');
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to remove reservation.');
    }
  }

  if (loading && publicIps.length === 0) {
    return <TableSkeleton rows={4} />;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <span className="text-xs text-slate-400">
          Public IPv4 ingress bindings and host port reservation ranges per enrolled relay.
        </span>
        <Button variant="primary" size="sm" onClick={() => setAddIpOpen(true)} disabled={relays.length === 0}>
          <Plus className="w-3.5 h-3.5" />
          Bind Public IP
        </Button>
      </div>

      {publicIps.length === 0 ? (
        <EmptyState
          icon={Globe}
          title="No public IP addresses registered"
          description="Enroll a relay server first; its primary IPv4 binds automatically, and secondary IPs can be added here."
          actionLabel={relays.length > 0 ? 'Bind Public IP' : undefined}
          onAction={relays.length > 0 ? () => setAddIpOpen(true) : undefined}
        />
      ) : (
        <div className="space-y-4">
          {publicIps.map((ip) => {
            const ipRules = rules.filter((r) => r.public_ip_id === ip.id);
            const ipReserved = reservedRanges.filter((r) => r.public_ip_id === ip.id);
            const allocatedCount = ipRules.reduce((acc, r) => acc + (r.public_port_end - r.public_port_start + 1), 0);
            const reservedCount = ipReserved.reduce((acc, r) => acc + (r.end_port - r.start_port + 1), 0);
            const availableCount = Math.max(0, 65535 - allocatedCount - reservedCount);
            const isPrimary = ip.is_primary === 1 || ip.is_primary === true;

            return (
              <section key={ip.id} className="bg-[#11161F] border border-[#1E2533] rounded-lg p-4 space-y-3.5">
                <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-[#1E2533]">
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-sm font-semibold font-mono text-slate-100 tabular-nums">{ip.ip_address}</h2>
                      <span className="text-xs text-slate-400 font-mono">
                        {ip.relay_name} · {ip.interface_name}
                        {isPrimary ? ' · primary' : ''}
                      </span>
                    </div>
                    {ip.notes && <p className="mt-0.5 text-xs text-slate-500">{ip.notes}</p>}
                  </div>

                  <div className="flex items-center gap-2">
                    <Button size="sm" variant="secondary" onClick={() => setReserveIp(ip)}>
                      <ShieldAlert className="w-3.5 h-3.5" />
                      Reserve Range
                    </Button>
                    {!isPrimary && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => handleDeleteIp(ip)}
                        className="text-rose-400 hover:text-rose-300"
                        aria-label={`Remove ${ip.ip_address}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </Button>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-4 text-xs font-mono tabular-nums">
                  <div>
                    <div className="text-[11px] uppercase tracking-wider text-slate-500 font-sans">Allocated</div>
                    <div className="mt-0.5 text-sm font-semibold text-sky-400">{allocatedCount}</div>
                  </div>
                  <div>
                    <div className="text-[11px] uppercase tracking-wider text-slate-500 font-sans">Reserved</div>
                    <div className="mt-0.5 text-sm font-semibold text-amber-400">{reservedCount}</div>
                  </div>
                  <div>
                    <div className="text-[11px] uppercase tracking-wider text-slate-500 font-sans">Available</div>
                    <div className="mt-0.5 text-sm font-semibold text-emerald-400">{availableCount}</div>
                  </div>
                </div>

                <div className="h-1.5 rounded-sm bg-[#0A0D12] overflow-hidden flex border border-[#1E2533]">
                  {allocatedCount > 0 && (
                    <div
                      className="bg-sky-500 h-full"
                      style={{ width: `${Math.max(0.5, (allocatedCount / 65535) * 100)}%` }}
                    />
                  )}
                  {reservedCount > 0 && (
                    <div
                      className="bg-amber-500 h-full"
                      style={{ width: `${Math.max(0.5, (reservedCount / 65535) * 100)}%` }}
                    />
                  )}
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-[#1E2533]">
                  <div>
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                      Allocated Rules ({ipRules.length})
                    </h3>
                    {ipRules.length === 0 ? (
                      <div className="text-xs text-slate-500">None bound to this IP.</div>
                    ) : (
                      <div className="divide-y divide-[#1A212E]">
                        {ipRules.map((r) => (
                          <div key={r.id} className="py-1.5 flex items-center justify-between text-xs">
                            <span className="text-slate-300 truncate pr-3">{r.name}</span>
                            <span className="font-mono text-sky-300 tabular-nums shrink-0">
                              :{formatPortSpan(r.public_port_start, r.public_port_end)} · {r.protocol.toUpperCase()}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div>
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                      Reserved Ranges ({ipReserved.length})
                    </h3>
                    {ipReserved.length === 0 ? (
                      <div className="text-xs text-slate-500">No reserved port ranges.</div>
                    ) : (
                      <div className="divide-y divide-[#1A212E]">
                        {ipReserved.map((rr) => (
                          <div key={rr.id} className="py-1.5 flex items-center justify-between text-xs gap-2">
                            <div className="min-w-0">
                              <span className="font-mono text-amber-300 tabular-nums">
                                :{formatPortSpan(rr.start_port, rr.end_port)}
                              </span>
                              <span className="text-slate-600 mx-1.5">/</span>
                              <span className="text-slate-300 truncate">{rr.reason}</span>
                            </div>
                            <button
                              type="button"
                              onClick={() => handleDeleteReserved(rr.id)}
                              className="text-slate-500 hover:text-rose-400 cursor-pointer shrink-0"
                              aria-label="Remove reserved range"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </section>
            );
          })}
        </div>
      )}

      <Dialog open={addIpOpen} onClose={() => setAddIpOpen(false)} title="Bind Public IPv4 Address">
        <form onSubmit={handleAddIp} className="space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Relay Server</label>
            <Select value={relayId || relays[0]?.id || ''} onChange={(e) => setRelayId(e.target.value)}>
              {relays.map((r) => (
                <option key={r.id} value={r.id}>{r.name} ({r.primary_ip})</option>
              ))}
            </Select>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Public IPv4</label>
              <Input
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                placeholder="203.0.113.10"
                className="font-mono"
                required
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Host Interface</label>
              <Input value={iface} onChange={(e) => setIface(e.target.value)} className="font-mono" required />
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Notes</label>
            <Input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Secondary ingress IP" />
          </div>
          <div className="pt-2 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setAddIpOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Binding...' : 'Bind IP'}</Button>
          </div>
        </form>
      </Dialog>

      <Dialog
        open={Boolean(reserveIp)}
        onClose={() => setReserveIp(null)}
        title={`Reserve Ports · ${reserveIp?.ip_address || ''}`}
      >
        <form onSubmit={handleReserveRange} className="space-y-3.5">
          <div className="grid grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Start Port</label>
              <Input
                type="number"
                min={1}
                max={65535}
                value={startPort}
                onChange={(e) => setStartPort(e.target.value)}
                className="font-mono"
                required
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">End Port</label>
              <Input
                type="number"
                min={1}
                max={65535}
                value={endPort}
                onChange={(e) => setEndPort(e.target.value)}
                placeholder={startPort || 'Optional'}
                className="font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Protocol</label>
              <Select value={protocol} onChange={(e) => setProtocol(e.target.value as Protocol)}>
                <option value="both">Both</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </Select>
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Reason</label>
            <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Host daemon port" required />
          </div>
          <div className="pt-2 flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setReserveIp(null)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Reserving...' : 'Reserve'}</Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
