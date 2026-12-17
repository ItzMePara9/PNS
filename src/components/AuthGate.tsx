import React, { useState } from 'react';
import { Shield, KeyRound, Lock } from 'lucide-react';
import { api } from '../lib/api';
import type { AuthStatus } from '../types/pns';
import { Button, Input } from './ui/Primitives';

export function AuthGate({
  status,
  onAuthenticated,
}: {
  status: AuthStatus;
  onAuthenticated: () => void;
}) {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [controllerUrl, setControllerUrl] = useState(() =>
    typeof window !== 'undefined' ? window.location.origin : ''
  );
  const [nodeName, setNodeName] = useState('pns-controller-01');

  // Optional 2FA setup during first-time initialization
  const [enableTwoFactor, setEnableTwoFactor] = useState(false);
  const [setupSecret, setSetupSecret] = useState<string | null>(null);
  const [setupQr, setSetupQr] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpRequired, setTotpRequired] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const isSetup = status.needs_setup;

  async function handleToggleSetup2FA(checked: boolean) {
    setEnableTwoFactor(checked);
    setError(null);
    if (!checked) {
      setSetupSecret(null);
      setSetupQr(null);
      setTotpCode('');
      return;
    }
    try {
      const res = await api.request<{ secret: string; qr_data_url?: string }>(
        '/api/auth/setup/totp-preview',
        {
          method: 'POST',
          body: JSON.stringify({ username: username || 'admin' }),
        }
      );
      setSetupSecret(res.secret);
      setSetupQr(res.qr_data_url ?? null);
    } catch (err) {
      setEnableTwoFactor(false);
      setError(err instanceof Error ? err.message : 'Unable to generate TOTP enrollment key.');
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (isSetup) {
      if (password.length < 10) {
        setError('Administrator password must be at least 10 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
      if (enableTwoFactor && (!setupSecret || totpCode.trim().length !== 6)) {
        setError('Enter the 6-digit authenticator code to complete two-factor setup.');
        return;
      }
    }

    setBusy(true);
    try {
      if (isSetup) {
        const res = await api.request<{ csrf_token: string; token?: string }>('/api/auth/setup', {
          method: 'POST',
          body: JSON.stringify({
            username,
            email,
            password,
            controller_url: controllerUrl,
            node_name: nodeName,
            totp_secret: enableTwoFactor ? setupSecret : undefined,
            totp_code: enableTwoFactor ? totpCode : undefined,
          }),
        });
        api.setSessionTokens(res.csrf_token, res.token ?? null);
      } else {
        const res = await api.request<{ csrf_token: string; token?: string }>('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ username, password, totp_code: totpCode || undefined }),
        });
        api.setSessionTokens(res.csrf_token, res.token ?? null);
      }
      onAuthenticated();
    } catch (err) {
      const e2 = err as Error & { totpRequired?: boolean };
      if (e2.totpRequired) {
        setTotpRequired(true);
      }
      setError(e2.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#0A0D12] text-slate-100 flex items-center justify-center p-4">
      <div className={`w-full ${isSetup ? 'max-w-lg' : 'max-w-md'} bg-[#11161F] border border-[#1E2533] rounded-lg p-6`}>
        <div className="flex items-center justify-between pb-4 border-b border-[#1E2533]">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-md bg-[#161D29] border border-[#263042] flex items-center justify-center text-sky-400">
              <Shield className="w-4 h-4" />
            </div>
            <div>
              <h1 className="text-sm font-semibold text-slate-100">Para Network Service</h1>
              <p className="text-[11px] text-slate-400">Connect Anything. From Anywhere.</p>
            </div>
          </div>
          <span className="font-mono text-[11px] text-slate-500">v1.0.0</span>
        </div>

        <div className="mt-4">
          <h2 className="text-[15px] font-semibold text-slate-100">
            {isSetup ? 'Initial Controller Setup' : 'Administrator Sign In'}
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            {isSetup
              ? 'Configure the primary administrator account and controller identity. This setup wizard locks permanently once completed.'
              : 'Enter your administrator credentials to manage relays, tunnels, and forwarding rules.'}
          </p>
        </div>

        {error && (
          <div className="mt-3.5 px-3 py-2 rounded-md bg-[#2A1219] border border-rose-800/70 text-xs text-rose-200">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-4 space-y-3.5">
          <div className={isSetup ? 'grid grid-cols-1 sm:grid-cols-2 gap-3' : ''}>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="pns-username">
                Administrator Username
              </label>
              <Input
                id="pns-username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                autoComplete="username"
                required
              />
            </div>

            {isSetup && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="pns-email">
                  Email Address
                </label>
                <Input
                  id="pns-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="ops@example.com"
                  autoComplete="email"
                  required
                />
              </div>
            )}
          </div>

          <div className={isSetup ? 'grid grid-cols-1 sm:grid-cols-2 gap-3' : ''}>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="pns-password">
                Password
              </label>
              <Input
                id="pns-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={isSetup ? 'Min 10 characters' : 'Password'}
                autoComplete={isSetup ? 'new-password' : 'current-password'}
                required
              />
            </div>

            {isSetup && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="pns-confirm">
                  Confirm Password
                </label>
                <Input
                  id="pns-confirm"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Repeat password"
                  autoComplete="new-password"
                  required
                />
              </div>
            )}
          </div>

          {isSetup && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="pns-domain">
                    Controller Hostname / URL
                  </label>
                  <Input
                    id="pns-domain"
                    value={controllerUrl}
                    onChange={(e) => setControllerUrl(e.target.value)}
                    placeholder="https://pns.example.com"
                    className="font-mono"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="pns-nodename">
                    Controller Node Name
                  </label>
                  <Input
                    id="pns-nodename"
                    value={nodeName}
                    onChange={(e) => setNodeName(e.target.value)}
                    placeholder="pns-controller-01"
                    className="font-mono"
                    required
                  />
                </div>
              </div>

              <div className="pt-1 border-t border-[#1E2533]">
                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer pt-2">
                  <input
                    type="checkbox"
                    checked={enableTwoFactor}
                    onChange={(e) => void handleToggleSetup2FA(e.target.checked)}
                    className="rounded border-[#232B3A] bg-[#0A0D12]"
                  />
                  <span>Enable Two-Factor Authentication (TOTP) now (optional)</span>
                </label>

                {enableTwoFactor && setupSecret && (
                  <div className="mt-3 p-3 rounded-md bg-[#0A0D12] border border-[#1E2533] flex flex-col sm:flex-row gap-3 items-center">
                    {setupQr && (
                      <img
                        src={setupQr}
                        alt="TOTP setup QR"
                        className="w-24 h-24 rounded border border-[#232B3A] bg-white p-1 shrink-0"
                      />
                    )}
                    <div className="flex-1 space-y-2 min-w-0 w-full">
                      <div className="text-[11px] text-slate-400">
                        Secret: <span className="font-mono text-sky-300 break-all">{setupSecret}</span>
                      </div>
                      <Input
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value)}
                        placeholder="Enter 6-digit code"
                        maxLength={6}
                        className="font-mono h-8"
                        required
                      />
                    </div>
                  </div>
                )}
              </div>
            </>
          )}

          {!isSetup && totpRequired && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="pns-totp">
                Two-Factor Code (TOTP)
              </label>
              <Input
                id="pns-totp"
                type="text"
                inputMode="numeric"
                maxLength={6}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="6-digit code"
                className="font-mono tracking-widest"
                autoFocus
                required
              />
            </div>
          )}

          <div className="pt-2">
            <Button type="submit" variant="primary" className="w-full" disabled={busy}>
              {isSetup ? <KeyRound className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
              {busy
                ? 'Authenticating...'
                : isSetup
                  ? 'Complete Setup & Lock Endpoint'
                  : 'Sign In'}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
