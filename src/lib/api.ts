import type { AuthStatus } from '../types/pns';

class ApiClient {
  private csrfToken: string | null = null;
  private bearerToken: string | null = null;

  public setSessionTokens(csrf: string | null, bearer?: string | null) {
    this.csrfToken = csrf;
    if (bearer !== undefined) {
      this.bearerToken = bearer;
    }
  }

  public clearSessionTokens() {
    this.csrfToken = null;
    this.bearerToken = null;
  }

  public async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    if (init.body && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (this.csrfToken && init.method && !['GET', 'HEAD'].includes(init.method.toUpperCase())) {
      headers.set('X-CSRF-Token', this.csrfToken);
    }
    if (this.bearerToken) {
      headers.set('Authorization', `Bearer ${this.bearerToken}`);
    }

    const res = await fetch(path, {
      ...init,
      headers,
      credentials: 'include',
    });

    const text = await res.text();
    let payload: Record<string, unknown> = {};
    if (text) {
      try {
        payload = JSON.parse(text) as Record<string, unknown>;
      } catch {
        payload = { error: text };
      }
    }

    if (!res.ok) {
      const err = new Error(String(payload.error || `Request failed (${res.status})`)) as Error & {
        status?: number;
        totpRequired?: boolean;
      };
      err.status = res.status;
      err.totpRequired = Boolean(payload.totp_required);
      throw err;
    }

    return payload as T;
  }

  public async getAuthStatus(): Promise<AuthStatus> {
    const status = await this.request<AuthStatus>('/api/auth/status');
    this.csrfToken = status.csrf_token;
    return status;
  }
}

export const api = new ApiClient();

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / 1024 ** idx;
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function formatMbps(mbps: number): string {
  if (!Number.isFinite(mbps) || mbps <= 0) return '0.0 Mbps';
  if (mbps >= 1000) return `${(mbps / 1000).toFixed(2)} Gbps`;
  return `${mbps.toFixed(1)} Mbps`;
}

export function formatPortSpan(start: number, end: number): string {
  return start === end ? `${start}` : `${start}-${end}`;
}

export function formatUptime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '—';
  const days = Math.floor(seconds / 86400);
  const hrs = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hrs}h`;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  return `${mins}m`;
}

export function formatRelativeTime(iso: string | null): string {
  if (!iso) return 'Never';
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 10) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return `${min}m ago`;
  const hrs = Math.floor(min / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}
