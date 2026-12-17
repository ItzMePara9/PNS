import React, { useMemo, useState } from 'react';
import { FileText, Search } from 'lucide-react';
import type { AuditLog } from '../types/pns';
import { EmptyState, Input, Select, SortableHeader, StatusDot, TableSkeleton } from '../components/ui/Primitives';

type AuditSortCol = 'created_at' | 'severity' | 'action' | 'actor';

export function AuditLogsPage({
  logs,
  loading,
}: {
  logs: AuditLog[];
  loading: boolean;
}) {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('');
  const [sortCol, setSortCol] = useState<AuditSortCol>('created_at');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  function toggleSort(col: AuditSortCol) {
    if (sortCol === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortCol(col);
      setSortDir(col === 'created_at' ? 'desc' : 'asc');
    }
  }

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = logs.filter((l) => {
      if (category && l.category !== category) return false;
      if (severity && l.severity !== severity) return false;
      if (!q) return true;
      return (
        l.action.toLowerCase().includes(q) ||
        l.target.toLowerCase().includes(q) ||
        l.actor.toLowerCase().includes(q) ||
        l.details.toLowerCase().includes(q)
      );
    });
    const mult = sortDir === 'asc' ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (sortCol) {
        case 'created_at':
          return (new Date(a.created_at).getTime() - new Date(b.created_at).getTime()) * mult;
        case 'severity':
          return a.severity.localeCompare(b.severity) * mult;
        case 'action':
          return a.action.localeCompare(b.action) * mult;
        case 'actor':
          return a.actor.localeCompare(b.actor) * mult;
      }
    });
  }, [logs, search, category, severity, sortCol, sortDir]);

  if (loading && logs.length === 0) {
    return <TableSkeleton rows={6} />;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[220px] max-w-sm">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search action, target, actor..."
            className="pl-8 h-8"
          />
        </div>
        <Select value={category} onChange={(e) => setCategory(e.target.value)} className="w-40 h-8">
          <option value="">All Categories</option>
          <option value="auth">Authentication</option>
          <option value="forwarding">Forwarding</option>
          <option value="registration">Registration</option>
          <option value="infrastructure">Infrastructure</option>
          <option value="system">System</option>
        </Select>
        <Select value={severity} onChange={(e) => setSeverity(e.target.value)} className="w-32 h-8">
          <option value="">All Severities</option>
          <option value="info">Info</option>
          <option value="warning">Warning</option>
          <option value="error">Error</option>
        </Select>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={FileText}
          title="No matching audit events"
          description="Controller authentication, enrollment, forwarding mutations, and system actions are recorded here."
        />
      ) : (
        <div className="bg-[#11161F] border border-[#1E2533] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[#1E2533] bg-[#0D1118]">
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Timestamp" column="created_at" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Severity" column="severity" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Action" column="action" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Target</th>
                  <th className="py-2.5 px-4">
                    <SortableHeader label="Actor / IP" column="actor" activeColumn={sortCol} direction={sortDir} onSort={toggleSort} />
                  </th>
                  <th className="py-2.5 px-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A212E]">
                {filtered.map((l) => (
                  <tr key={l.id} className="hover:bg-[#151C28]">
                    <td className="py-2 px-4 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {new Date(l.created_at).toLocaleString()}
                    </td>
                    <td className="py-2 px-4">
                      <StatusDot
                        tone={l.severity === 'error' ? 'rose' : l.severity === 'warning' ? 'amber' : 'neutral'}
                        label={l.severity}
                      />
                    </td>
                    <td className="py-2 px-4 font-mono text-xs text-slate-200 whitespace-nowrap">{l.action}</td>
                    <td className="py-2 px-4 text-xs text-slate-300 whitespace-nowrap">{l.target}</td>
                    <td className="py-2 px-4 text-xs text-slate-400 font-mono whitespace-nowrap">
                      {l.actor} · {l.ip_address}
                    </td>
                    <td className="py-2 px-4 text-xs text-slate-400 max-w-lg">{l.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
