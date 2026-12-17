import React, { useState } from 'react';
import {
  LayoutDashboard,
  Server,
  MonitorSmartphone,
  ArrowLeftRight,
  Globe,
  Activity,
  Key,
  FileText,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  LogOut,
  Menu,
  X,
  Plus,
} from 'lucide-react';
import type { NavPage } from '../types/pns';
import { Button } from './ui/Primitives';

interface NavItem {
  id: NavPage;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'relays', label: 'Relay Servers', icon: Server },
  { id: 'clients', label: 'Clients', icon: MonitorSmartphone },
  { id: 'forwarding', label: 'Port Forwarding', icon: ArrowLeftRight },
  { id: 'ips', label: 'IP Management', icon: Globe },
  { id: 'monitor', label: 'Network Monitor', icon: Activity },
  { id: 'codes', label: 'Registration Codes', icon: Key },
  { id: 'audit', label: 'Audit Logs', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const PAGE_TITLES: Record<NavPage, string> = {
  overview: 'Overview',
  relays: 'Relay Servers',
  clients: 'Clients',
  forwarding: 'Port Forwarding',
  ips: 'IP Management',
  monitor: 'Network Monitor',
  codes: 'Registration Codes',
  audit: 'Audit Logs',
  settings: 'Settings',
};

export function Layout({
  activePage,
  onNavigate,
  username,
  nodeName,
  wsConnected,
  onPrimaryAction,
  primaryActionLabel,
  onLogout,
  children,
}: {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  username: string;
  nodeName?: string;
  wsConnected: boolean;
  onPrimaryAction: () => void;
  primaryActionLabel: string;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const sidebarContent = (isMobile: boolean) => (
    <div className="flex flex-col h-full bg-[#0D1118] border-r border-[#1E2533]">
      <div className="h-13 px-3.5 flex items-center justify-between border-b border-[#1E2533]">
        <div className="flex items-center gap-2 min-w-0">
          <svg
            width="24"
            height="24"
            viewBox="0 0 28 28"
            fill="none"
            className="shrink-0"
            aria-hidden="true"
          >
            <rect width="28" height="28" rx="5" fill="#161D29" />
            <rect x="0.5" y="0.5" width="27" height="27" rx="4.5" stroke="#263042" />
            <path
              d="M8 18.5L14 7.5L20 18.5M10.5 14.5H17.5"
              stroke="#38BDF8"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          {(!collapsed || isMobile) && (
            <div className="min-w-0">
              <div className="text-[13px] font-bold tracking-tight text-slate-100 whitespace-nowrap">PNS</div>
              <div className="text-[11px] text-slate-500 font-mono truncate">
                {nodeName || 'controller'}
              </div>
            </div>
          )}
        </div>
        {isMobile ? (
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation menu"
            className="p-1 rounded-md text-slate-400 hover:text-slate-100 hover:bg-[#161D29] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="p-1 rounded-md text-slate-400 hover:text-slate-100 hover:bg-[#161D29] transition-colors cursor-pointer"
          >
            {collapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
          </button>
        )}
      </div>

      <nav className="flex-1 p-2 space-y-0.5 overflow-y-auto" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onNavigate(item.id);
                if (isMobile) setMobileOpen(false);
              }}
              title={collapsed && !isMobile ? item.label : undefined}
              className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-md text-[13px] font-medium transition-colors duration-150 cursor-pointer whitespace-nowrap ${
                active
                  ? 'bg-[#161D29] text-slate-100 border border-[#263042]'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-[#131823] border border-transparent'
              }`}
            >
              <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-sky-400' : ''}`} />
              {(!collapsed || isMobile) && <span className="truncate">{item.label}</span>}
            </button>
          );
        })}
      </nav>

      <div className="p-2 border-t border-[#1E2533]">
        {(!collapsed || isMobile) && (
          <div className="px-2.5 py-1.5 flex items-center justify-between text-[11px] text-slate-500">
            <span className="truncate font-mono text-slate-300">{username}</span>
            <span>Admin</span>
          </div>
        )}
        <button
          type="button"
          onClick={onLogout}
          className="w-full flex items-center gap-2.5 px-2.5 py-2 rounded-md text-[13px] text-slate-400 hover:text-rose-300 hover:bg-[#1F1218] transition-colors cursor-pointer whitespace-nowrap"
        >
          <LogOut className="w-4 h-4 shrink-0" />
          {(!collapsed || isMobile) && <span>Sign Out</span>}
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#0A0D12] text-slate-100 flex">
      <aside className={`hidden lg:block shrink-0 transition-all duration-150 ${collapsed ? 'w-[58px]' : 'w-[224px]'}`}>
        <div className="sticky top-0 h-screen">{sidebarContent(false)}</div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/75" onClick={() => setMobileOpen(false)} />
          <div className="relative w-60 max-w-[80vw] h-full z-10">{sidebarContent(true)}</div>
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-13 px-4 sm:px-6 border-b border-[#1E2533] bg-[#0A0D12] sticky top-0 z-30 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-[#161D29] cursor-pointer"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-[13px] min-w-0">
              <span className="font-semibold text-slate-400 whitespace-nowrap">PNS</span>
              <span className="text-slate-600" aria-hidden="true">/</span>
              <h1 className="font-semibold text-slate-100 truncate">{PAGE_TITLES[activePage]}</h1>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <div
              className="hidden sm:flex items-center gap-1.5 text-xs text-slate-400 whitespace-nowrap"
              title="Controller WebSocket telemetry stream"
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${wsConnected ? 'bg-emerald-500' : 'bg-amber-500'}`}
                aria-hidden="true"
              />
              <span>{wsConnected ? 'Stream Connected' : 'Reconnecting'}</span>
            </div>
            <Button variant="primary" size="sm" onClick={onPrimaryAction}>
              <Plus className="w-3.5 h-3.5" />
              {primaryActionLabel}
            </Button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-5 max-w-[1480px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
