import React, { useEffect } from 'react';
import { X, AlertTriangle, CheckCircle2, Info, ArrowUpDown, ArrowUp, ArrowDown } from 'lucide-react';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: 'sm' | 'md';
}

export function Button({
  variant = 'secondary',
  size = 'md',
  className = '',
  children,
  ...props
}: ButtonProps) {
  const base =
    'inline-flex items-center justify-center gap-1.5 font-medium rounded-md transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500/60 disabled:opacity-45 disabled:pointer-events-none whitespace-nowrap shrink-0 cursor-pointer';
  const sizes = {
    sm: 'h-8 px-2.5 text-xs',
    md: 'h-9 px-3.5 text-[13px]',
  };
  const variants = {
    primary: 'bg-sky-600 text-white hover:bg-sky-500 border border-sky-500/60',
    secondary: 'bg-[#161D29] text-slate-200 hover:bg-[#1E2636] border border-[#263042]',
    danger: 'bg-[#2A1219] text-rose-200 hover:bg-[#3A1721] border border-rose-800/70',
    ghost: 'bg-transparent text-slate-400 hover:text-slate-100 hover:bg-[#161D29] border border-transparent',
  };
  return (
    <button className={`${base} ${sizes[size]} ${variants[variant]} ${className}`} {...props}>
      {children}
    </button>
  );
}

export function Input({ className = '', ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={`w-full h-9 px-3 rounded-md bg-[#0A0D12] border border-[#232B3A] text-[13px] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500 focus:ring-1 focus:ring-sky-500/35 transition-colors ${className}`}
      {...props}
    />
  );
}

export function Select({ className = '', children, ...props }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={`w-full h-9 px-2.5 rounded-md bg-[#0A0D12] border border-[#232B3A] text-[13px] text-slate-100 focus:outline-none focus:border-sky-500 focus:ring-1 focus:ring-sky-500/35 transition-colors ${className}`}
      {...props}
    >
      {children}
    </select>
  );
}

export function StatusDot({
  tone,
  label,
  title,
}: {
  tone: 'emerald' | 'amber' | 'rose' | 'sky' | 'neutral';
  label: string;
  title?: string;
}) {
  const dots = {
    emerald: 'bg-emerald-500',
    amber: 'bg-amber-500',
    rose: 'bg-rose-500',
    sky: 'bg-sky-500',
    neutral: 'bg-slate-500',
  };
  const texts = {
    emerald: 'text-emerald-400',
    amber: 'text-amber-400',
    rose: 'text-rose-400',
    sky: 'text-sky-400',
    neutral: 'text-slate-400',
  };
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${texts[tone]}`} title={title}>
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dots[tone]}`} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

export function SortableHeader<T extends string>({
  label,
  column,
  activeColumn,
  direction,
  onSort,
  align = 'left',
}: {
  label: string;
  column: T;
  activeColumn: T;
  direction: 'asc' | 'desc';
  onSort: (col: T) => void;
  align?: 'left' | 'right';
}) {
  const active = activeColumn === column;
  return (
    <button
      type="button"
      onClick={() => onSort(column)}
      className={`inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider cursor-pointer transition-colors whitespace-nowrap ${
        active ? 'text-slate-200' : 'text-slate-400 hover:text-slate-200'
      } ${align === 'right' ? 'ml-auto' : ''}`}
    >
      <span>{label}</span>
      {active ? (
        direction === 'asc' ? (
          <ArrowUp className="w-3 h-3 text-sky-400" />
        ) : (
          <ArrowDown className="w-3 h-3 text-sky-400" />
        )
      ) : (
        <ArrowUpDown className="w-3 h-3 opacity-40" />
      )}
    </button>
  );
}

export function Dialog({
  open,
  onClose,
  title,
  description,
  maxWidth = 'max-w-xl',
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  maxWidth?: string;
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75"
      role="dialog"
      aria-modal="true"
      aria-labelledby="dialog-title"
    >
      <div className="fixed inset-0" onClick={onClose} aria-hidden="true" />
      <div
        className={`relative w-full ${maxWidth} bg-[#11161F] border border-[#232B3A] rounded-lg overflow-hidden max-h-[90vh] flex flex-col`}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-3.5 border-b border-[#1E2533]">
          <div>
            <h2 id="dialog-title" className="text-sm font-semibold text-slate-100">
              {title}
            </h2>
            {description && <p className="mt-0.5 text-xs text-slate-400">{description}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="p-1 rounded-md text-slate-400 hover:text-slate-100 hover:bg-[#1A2230] transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  message,
  confirmLabel = 'Confirm',
  danger = false,
  busy = false,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  busy?: boolean;
}) {
  return (
    <Dialog open={open} onClose={onClose} title={title} maxWidth="max-w-md">
      <p className="text-[13px] text-slate-300 leading-relaxed">{message}</p>
      <div className="mt-5 flex items-center justify-end gap-2.5">
        <Button variant="ghost" onClick={onClose} disabled={busy}>
          Cancel
        </Button>
        <Button variant={danger ? 'danger' : 'primary'} onClick={onConfirm} disabled={busy}>
          {busy ? 'Processing...' : confirmLabel}
        </Button>
      </div>
    </Dialog>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  actionLabel,
  onAction,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="py-12 px-6 text-center border border-[#1E2533] rounded-lg bg-[#11161F]">
      <div className="mx-auto w-9 h-9 rounded-md bg-[#161D29] border border-[#263042] flex items-center justify-center text-slate-400">
        <Icon className="w-4 h-4" />
      </div>
      <h3 className="mt-3 text-[13px] font-semibold text-slate-100">{title}</h3>
      <p className="mt-1 text-xs text-slate-400 max-w-md mx-auto leading-relaxed">{description}</p>
      {actionLabel && onAction && (
        <div className="mt-4">
          <Button variant="primary" size="sm" onClick={onAction}>
            {actionLabel}
          </Button>
        </div>
      )}
    </div>
  );
}

export function TableSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="border border-[#1E2533] rounded-lg bg-[#11161F] overflow-hidden">
      <div className="divide-y divide-[#1A212E]">
        {Array.from({ length: rows }).map((_, i) => (
          <div key={i} className="h-10 px-4 flex items-center gap-4">
            <div className="h-2.5 w-32 bg-[#1A2230] rounded animate-pulse" />
            <div className="h-2.5 w-24 bg-[#161D29] rounded animate-pulse" />
            <div className="h-2.5 w-20 bg-[#161D29] rounded animate-pulse ml-auto" />
          </div>
        ))}
      </div>
    </div>
  );
}

export interface ToastMessage {
  id: string;
  kind: 'success' | 'error' | 'info';
  text: string;
}

export function ToastRegion({
  toasts,
  onDismiss,
}: {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}) {
  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none">
      {toasts.map((t) => {
        const Icon = t.kind === 'error' ? AlertTriangle : t.kind === 'success' ? CheckCircle2 : Info;
        const tone =
          t.kind === 'error'
            ? 'border-rose-800/80 bg-[#1A1014] text-rose-100'
            : t.kind === 'success'
              ? 'border-emerald-800/80 bg-[#0D1914] text-emerald-100'
              : 'border-[#263042] bg-[#11161F] text-slate-100';
        return (
          <div
            key={t.id}
            className={`pointer-events-auto flex items-start gap-2.5 px-3.5 py-2.5 rounded-md border text-xs ${tone}`}
          >
            <Icon className="w-3.5 h-3.5 mt-0.5 shrink-0" />
            <span className="flex-1 leading-snug">{t.text}</span>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              aria-label="Dismiss notification"
              className="text-slate-400 hover:text-white cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
