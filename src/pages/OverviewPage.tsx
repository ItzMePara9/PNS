import React from 'react';
import { ArrowRight } from 'lucide-react';
import type { NavPage, OverviewData, TelemetryPoint } from '../types/pns';
import { formatBytes, formatMbps, formatRelativeTime, formatUptime } from '../lib/api';
import { Button, StatusDot, TableSkeleton } from '../components/ui/Primitives';

export function OverviewPage({
  data,
  telemetry,
  loading,
  error,
  onNavigate,
  onRetry,
}: {
  data: OverviewData | null;
  telemetry: TelemetryPoint[];
  loading: boolean;
  error: string | null;
  onNavigate: (page: NavPage) => void;
  onRetry: () => void;
}) {
  if (loading && !data) {
    return (
      <div className="space-y-4">
        <TableSkeleton rows={4} />
        <TableSkeleton rows={5} />
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="p-4 rounded-lg bg-[#11161F] border border-rose-800/70 text-xs text-rose-200 flex items-center justify-between gap-4">
        <span>Failed to load controller overview: {error}</span>
        <Button size="sm" onClick={onRetry}>
          Retry
        </Button>
      </div>
    );
  }

  if (!data) return null;

  const { stats, relays, recent_audit } = data;
  const maxThroughput = Math.max(
    10,
    ...telemetry.map((t) => Math.max(t.rxMbps, t.txMbps))
  );

  const buildPolyline = (values: number[], width: number, height: number) => {
    if (values.length === 0) return '';
    if (values.length === 1) {
      const y = height - (values[0] / maxThroughput) * (height - 16) - 8;
      return `0,${y} ${width},${y}`;
    }
    return values
      .map((val, idx) => {
        const x = (idx / (values.length - 1)) * width;
        const y = height - (val / maxThroughput) * (height - 16) - 8;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  };

  const rxPoints = telemetry.map((t) => t.rxMbps);
  const txPoints = telemetry.map((t) => t.txMbps);
  const chartW = 760;
  const chartH = 165;

  return (
    <div className="space-y-4">
      {/* Compact infrastructure summary strip */}
      <section className="grid grid-cols-2 lg:grid-cols-5 border border-[#1E2533] rounded-lg bg-[#11161F] divide-y lg:divide-y-0 lg:divide-x divide-[#1E2533]">
        <div className="px-4 py-3.5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Relays Online</div>
          <div className="mt-1.5 text-xl font-semibold text-slate-100 font-mono tabular-nums">
            {stats.online_relays} <span className="text-xs font-normal text-slate-500">/ {stats.total_relays}</span>
          </div>
        </div>

        <div className="px-4 py-3.5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Connected Clients</div>
          <div className="mt-1.5 text-xl font-semibold text-slate-100 font-mono tabular-nums">
            {stats.connected_clients} <span className="text-xs font-normal text-slate-500">/ {stats.total_clients}</span>
          </div>
        </div>

        <div className="px-4 py-3.5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Active Rules</div>
          <div className="mt-1.5 flex items-baseline gap-2 font-mono tabular-nums">
            <span className="text-xl font-semibold text-slate-100">
              {stats.active_rules} <span className="text-xs font-normal text-slate-500">/ {stats.total_rules}</span>
            </span>
            {stats.failed_rules > 0 && (
              <span className="text-xs text-rose-400">{stats.failed_rules} failed</span>
            )}
          </div>
        </div>

        <div className="px-4 py-3.5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Throughput</div>
          <div className="mt-1.5 text-xl font-semibold text-slate-100 font-mono tabular-nums">
            {formatMbps(stats.throughput_rx_mbps + stats.throughput_tx_mbps)}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 font-mono tabular-nums">
            Rx {formatMbps(stats.throughput_rx_mbps)} · Tx {formatMbps(stats.throughput_tx_mbps)}
          </div>
        </div>

        <div className="px-4 py-3.5 col-span-2 lg:col-span-1">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Transferred</div>
          <div className="mt-1.5 text-xl font-semibold text-slate-100 font-mono tabular-nums">
            {formatBytes(stats.total_bandwidth_bytes)}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 font-mono tabular-nums">
            {stats.active_connections} active conns
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Live Telemetry Graph (strictly real relay heartbeat data) */}
        <section className="xl:col-span-2 bg-[#11161F] border border-[#1E2533] rounded-lg p-4 flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#1E2533]">
            <h2 className="text-[13px] font-semibold text-slate-100">Aggregate Relay Throughput</h2>
            <div className="flex items-center gap-3 text-xs font-mono tabular-nums">
              <span className="text-sky-400">Rx {formatMbps(stats.throughput_rx_mbps)}</span>
              <span className="text-slate-600">/</span>
              <span className="text-emerald-400">Tx {formatMbps(stats.throughput_tx_mbps)}</span>
            </div>
          </div>

          <div className="mt-3 w-full">
            {telemetry.length === 0 ? (
              <div className="h-40 flex flex-col items-center justify-center text-center border border-dashed border-[#232B3A] rounded-md bg-[#0A0D12]">
                <div className="text-xs font-medium text-slate-300">No telemetry samples recorded</div>
                <div className="mt-1 text-[11px] text-slate-500">
                  Throughput graphs populate once an enrolled relay reports `/proc/net/dev` metrics.
                </div>
              </div>
            ) : (
              <svg
                viewBox={`0 0 ${chartW} ${chartH}`}
                className="w-full h-44"
                role="img"
                aria-label="Real-time aggregate relay throughput chart"
              >
                {[0.25, 0.5, 0.75, 1].map((ratio) => {
                  const y = chartH - ratio * (chartH - 16) - 8;
                  return (
                    <g key={ratio}>
                      <line x1={0} y1={y} x2={chartW} y2={y} stroke="#1C2330" strokeDasharray="2 4" />
                      <text x={4} y={y - 4} fill="#64748B" fontSize="10" fontFamily="JetBrains Mono">
                        {(maxThroughput * ratio).toFixed(1)} Mbps
                      </text>
                    </g>
                  );
                })}
                <polyline
                  fill="none"
                  stroke="#38BDF8"
                  strokeWidth="1.75"
                  strokeLinejoin="round"
                  points={buildPolyline(rxPoints, chartW, chartH)}
                />
                <polyline
                  fill="none"
                  stroke="#34D399"
                  strokeWidth="1.75"
                  strokeLinejoin="round"
                  points={buildPolyline(txPoints, chartW, chartH)}
                />
              </svg>
            )}
          </div>

          <div className="mt-2 pt-2.5 border-t border-[#1E2533] flex items-center justify-between text-[11px] text-slate-500">
            <span className="font-mono tabular-nums">{telemetry.length} samples buffered</span>
            <button
              type="button"
              onClick={() => onNavigate('monitor')}
              className="text-sky-400 hover:text-sky-300 inline-flex items-center gap-1 font-medium cursor-pointer"
            >
              Network Monitor <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        </section>

        {/* Relay Node Status */}
        <section className="bg-[#11161F] border border-[#1E2533] rounded-lg p-4 flex flex-col">
          <div className="flex items-center justify-between pb-3 border-b border-[#1E2533]">
            <h2 className="text-[13px] font-semibold text-slate-100">Relay Nodes</h2>
            <button
              type="button"
              onClick={() => onNavigate('relays')}
              className="text-xs text-sky-400 hover:text-sky-300 font-medium cursor-pointer"
            >
              Manage
            </button>
          </div>

          <div className="divide-y divide-[#1A212E] flex-1">
            {relays.length === 0 ? (
              <div className="py-10 text-center space-y-2">
                <div className="text-xs text-slate-400">No relay servers enrolled.</div>
                <Button size="sm" variant="secondary" onClick={() => onNavigate('relays')}>
                  Enroll First Relay
                </Button>
              </div>
            ) : (
              relays.map((relay) => (
                <div key={relay.id} className="py-2.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium text-slate-100 truncate">{relay.name}</div>
                    <div className="text-[11px] text-slate-500 font-mono truncate">
                      {relay.primary_ip} · up {formatUptime(relay.uptime_sec)}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <StatusDot
                      tone={relay.status === 'online' ? 'emerald' : relay.status === 'degraded' ? 'amber' : 'rose'}
                      label={relay.status}
                    />
                    <div className="text-[11px] text-slate-500 font-mono tabular-nums">
                      CPU {relay.cpu_percent.toFixed(0)}% · Mem {relay.memory_percent.toFixed(0)}%
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Recent Audit Stream */}
      <section className="bg-[#11161F] border border-[#1E2533] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-[#1E2533] flex items-center justify-between">
          <h2 className="text-[13px] font-semibold text-slate-100">Audit Events</h2>
          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="text-xs text-sky-400 hover:text-sky-300 font-medium cursor-pointer"
          >
            Full Log
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b border-[#1E2533] text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-2.5 px-4 font-semibold">Action</th>
                <th className="py-2.5 px-4 font-semibold">Target</th>
                <th className="py-2.5 px-4 font-semibold">Actor</th>
                <th className="py-2.5 px-4 font-semibold">Details</th>
                <th className="py-2.5 px-4 font-semibold text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1A212E]">
              {recent_audit.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-xs text-slate-500">
                    No audit events recorded yet.
                  </td>
                </tr>
              ) : (
                recent_audit.map((log) => (
                  <tr key={log.id} className="hover:bg-[#151C28]">
                    <td className="py-2 px-4 font-mono text-xs text-slate-200 whitespace-nowrap">{log.action}</td>
                    <td className="py-2 px-4 text-xs text-slate-300 whitespace-nowrap">{log.target}</td>
                    <td className="py-2 px-4 text-xs text-slate-400 whitespace-nowrap">{log.actor}</td>
                    <td className="py-2 px-4 text-xs text-slate-400 max-w-md truncate">{log.details}</td>
                    <td className="py-2 px-4 text-right text-xs text-slate-500 font-mono tabular-nums whitespace-nowrap">
                      {formatRelativeTime(log.created_at)}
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
