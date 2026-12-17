import React from 'react';
import { Activity } from 'lucide-react';
import type { ClientNode, Relay, TelemetryPoint } from '../types/pns';
import { formatBytes, formatMbps, formatRelativeTime } from '../lib/api';
import { EmptyState, StatusDot } from '../components/ui/Primitives';

export function NetworkMonitorPage({
  relays,
  clients,
  telemetry,
  wsConnected,
}: {
  relays: Relay[];
  clients: ClientNode[];
  telemetry: TelemetryPoint[];
  wsConnected: boolean;
}) {
  const maxVal = Math.max(10, ...telemetry.map((t) => Math.max(t.rxMbps, t.txMbps)));
  const chartW = 920;
  const chartH = 210;

  const polyline = (vals: number[]) => {
    if (vals.length === 0) return '';
    if (vals.length === 1) {
      const y = chartH - (vals[0] / maxVal) * (chartH - 20) - 10;
      return `0,${y} ${chartW},${y}`;
    }
    return vals
      .map((v, i) => {
        const x = (i / (vals.length - 1)) * chartW;
        const y = chartH - (v / maxVal) * (chartH - 20) - 10;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  };

  if (relays.length === 0 && clients.length === 0) {
    return (
      <EmptyState
        icon={Activity}
        title="No tunnel telemetry available"
        description="Real-time throughput graphs, WireGuard peer handshakes, and RTT latency populate once relay and client nodes are enrolled."
      />
    );
  }

  return (
    <div className="space-y-4">
      <section className="bg-[#11161F] border border-[#1E2533] rounded-lg p-4">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-3 border-b border-[#1E2533]">
          <div>
            <h2 className="text-[13px] font-semibold text-slate-100">Real-Time Tunnel Traffic</h2>
            <p className="text-[11px] text-slate-500 font-mono mt-0.5">
              WebSocket {wsConnected ? 'connected · /proc/net/dev & wg counters' : 'reconnecting...'}
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs font-mono tabular-nums">
            <span className="text-sky-400">Rx {formatMbps(telemetry[telemetry.length - 1]?.rxMbps ?? 0)}</span>
            <span className="text-emerald-400">Tx {formatMbps(telemetry[telemetry.length - 1]?.txMbps ?? 0)}</span>
          </div>
        </div>

        <div className="mt-3">
          {telemetry.length === 0 ? (
            <div className="h-44 flex items-center justify-center border border-dashed border-[#232B3A] rounded-md bg-[#0A0D12] text-xs text-slate-500">
              Awaiting first relay heartbeat sample...
            </div>
          ) : (
            <svg
              viewBox={`0 0 ${chartW} ${chartH}`}
              className="w-full h-52"
              role="img"
              aria-label="Live network throughput chart"
            >
              {[0.25, 0.5, 0.75, 1].map((r) => {
                const y = chartH - r * (chartH - 20) - 10;
                return (
                  <g key={r}>
                    <line x1={0} y1={y} x2={chartW} y2={y} stroke="#1C2330" strokeDasharray="2 4" />
                    <text x={4} y={y - 5} fill="#64748B" fontSize="10" fontFamily="JetBrains Mono">
                      {(maxVal * r).toFixed(1)} Mbps
                    </text>
                  </g>
                );
              })}
              <polyline
                fill="none"
                stroke="#38BDF8"
                strokeWidth="1.75"
                strokeLinejoin="round"
                points={polyline(telemetry.map((t) => t.rxMbps))}
              />
              <polyline
                fill="none"
                stroke="#34D399"
                strokeWidth="1.75"
                strokeLinejoin="round"
                points={polyline(telemetry.map((t) => t.txMbps))}
              />
            </svg>
          )}
        </div>
      </section>

      {/* Topology Matrix */}
      <section className="bg-[#11161F] border border-[#1E2533] rounded-lg p-4">
        <div className="pb-3 border-b border-[#1E2533]">
          <h2 className="text-[13px] font-semibold text-slate-100">WireGuard Mesh Topology</h2>
        </div>

        <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-3.5">
          {relays.map((relay) => {
            const attached = clients.filter((c) => c.relay_id === relay.id);
            return (
              <div key={relay.id} className="p-3.5 rounded-md bg-[#0A0D12] border border-[#1E2533] space-y-2.5">
                <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-[#1E2533]">
                  <div>
                    <div className="text-[13px] font-semibold text-slate-100">{relay.name}</div>
                    <div className="text-[11px] text-slate-500 font-mono">
                      {relay.primary_ip}:{relay.wg_port} · {relay.tunnel_subnet}
                    </div>
                  </div>
                  <StatusDot
                    tone={relay.status === 'online' ? 'emerald' : relay.status === 'degraded' ? 'amber' : 'rose'}
                    label={relay.status}
                  />
                </div>

                {attached.length === 0 ? (
                  <div className="text-xs text-slate-500 py-1">No clients assigned.</div>
                ) : (
                  <div className="divide-y divide-[#161D29]">
                    {attached.map((client) => (
                      <div key={client.id} className="flex items-center justify-between text-xs py-1.5">
                        <div className="min-w-0">
                          <div className="text-slate-200 font-medium truncate">{client.name}</div>
                          <div className="text-[11px] text-slate-500 font-mono">{client.tunnel_ip}</div>
                        </div>
                        <div className="text-right font-mono tabular-nums shrink-0">
                          <div className={client.status === 'connected' ? 'text-emerald-400' : 'text-rose-400'}>
                            {client.status === 'connected'
                              ? client.latency_ms > 0
                                ? `${client.latency_ms.toFixed(1)} ms`
                                : 'connected'
                              : client.status}
                          </div>
                          <div className="text-[11px] text-slate-500">
                            {formatMbps(client.bandwidth_rx_mbps + client.bandwidth_tx_mbps)}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* Client Health Table */}
      <section className="bg-[#11161F] border border-[#1E2533] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-[#1E2533]">
          <h2 className="text-[13px] font-semibold text-slate-100">Client Peer Telemetry</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b border-[#1E2533] bg-[#0D1118] text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-2.5 px-4 font-semibold">Client</th>
                <th className="py-2.5 px-4 font-semibold">Relay</th>
                <th className="py-2.5 px-4 font-semibold">Tunnel IP</th>
                <th className="py-2.5 px-4 font-semibold">Status</th>
                <th className="py-2.5 px-4 font-semibold">RTT</th>
                <th className="py-2.5 px-4 font-semibold">Rate (Rx / Tx)</th>
                <th className="py-2.5 px-4 font-semibold">Total Bytes</th>
                <th className="py-2.5 px-4 font-semibold text-right">Last Handshake</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1A212E]">
              {clients.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-xs text-slate-500">No clients enrolled.</td>
                </tr>
              ) : (
                clients.map((c) => (
                  <tr key={c.id} className="hover:bg-[#151C28]">
                    <td className="py-2 px-4 font-medium text-slate-100">{c.name}</td>
                    <td className="py-2 px-4 text-xs text-slate-300">{c.relay_name || '—'}</td>
                    <td className="py-2 px-4 font-mono text-xs text-sky-300 tabular-nums">{c.tunnel_ip}</td>
                    <td className="py-2 px-4">
                      <StatusDot
                        tone={c.status === 'connected' ? 'emerald' : c.status === 'reconnecting' ? 'amber' : 'rose'}
                        label={c.status}
                      />
                    </td>
                    <td className="py-2 px-4 font-mono text-xs text-slate-200 tabular-nums">
                      {c.latency_ms > 0 ? `${c.latency_ms.toFixed(1)} ms` : '—'}
                    </td>
                    <td className="py-2 px-4 font-mono text-xs text-slate-300 tabular-nums">
                      {formatMbps(c.bandwidth_rx_mbps)} / {formatMbps(c.bandwidth_tx_mbps)}
                    </td>
                    <td className="py-2 px-4 font-mono text-xs text-slate-400 tabular-nums">
                      {formatBytes(c.total_bytes_rx + c.total_bytes_tx)}
                    </td>
                    <td className="py-2 px-4 text-right font-mono text-xs text-slate-400 tabular-nums">
                      {formatRelativeTime(c.last_handshake)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
