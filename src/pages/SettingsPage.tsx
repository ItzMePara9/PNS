import React, { useEffect, useRef, useState } from 'react';
import { Download, Upload, KeyRound } from 'lucide-react';
import type { SystemSettings } from '../types/pns';
import { api } from '../lib/api';
import { Button, Input, Select, StatusDot } from '../components/ui/Primitives';

export function SettingsPage({
  onReload,
  onToast,
}: {
  onReload: () => Promise<void>;
  onToast: (kind: 'success' | 'error' | 'info', text: string) => void;
}) {
  const [settings, setSettings] = useState<SystemSettings | null>(null);
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [envManaged, setEnvManaged] = useState(false);
  const [adminUser, setAdminUser] = useState('admin');
  const [adminEmail, setAdminEmail] = useState('');

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const [qrUrl, setQrUrl] = useState<string | null>(null);
  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [totpDisableCode, setTotpDisableCode] = useState('');

  const [busy, setBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  async function loadSettings() {
    try {
      const res = await api.request<{
        settings: SystemSettings;
        security: { totp_enabled: boolean; env_managed_password: boolean; admin_username: string; admin_email: string };
      }>('/api/settings');
      setSettings(res.settings);
      setTotpEnabled(res.security.totp_enabled);
      setEnvManaged(res.security.env_managed_password);
      setAdminUser(res.security.admin_username);
      setAdminEmail(res.security.admin_email);
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to load settings.');
    }
  }

  useEffect(() => {
    void loadSettings();
  }, []);

  async function handleSaveGeneral(e: React.FormEvent) {
    e.preventDefault();
    if (!settings) return;
    setBusy(true);
    try {
      const res = await api.request<{ settings: SystemSettings }>('/api/settings', {
        method: 'PUT',
        body: JSON.stringify(settings),
      });
      setSettings(res.settings);
      onToast('success', 'Controller settings saved.');
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to save settings.');
    } finally {
      setBusy(false);
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.request('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      });
      setCurrentPassword('');
      setNewPassword('');
      onToast('success', 'Administrator password rotated.');
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Password rotation failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleStartTotp() {
    try {
      const res = await api.request<{ secret: string; qr_data_url?: string }>('/api/auth/totp/setup', {
        method: 'POST',
      });
      setTotpSecret(res.secret);
      setQrUrl(res.qr_data_url || null);
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to initialize TOTP.');
    }
  }

  async function handleEnableTotp(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.request('/api/auth/totp/enable', {
        method: 'POST',
        body: JSON.stringify({ code: totpVerifyCode }),
      });
      setTotpEnabled(true);
      setQrUrl(null);
      setTotpSecret(null);
      setTotpVerifyCode('');
      onToast('success', 'Two-factor authentication enabled.');
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Invalid verification code.');
    }
  }

  async function handleDisableTotp(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.request('/api/auth/totp/disable', {
        method: 'POST',
        body: JSON.stringify({ code: totpDisableCode }),
      });
      setTotpEnabled(false);
      setTotpDisableCode('');
      onToast('info', 'Two-factor authentication disabled.');
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to disable TOTP.');
    }
  }

  async function handleDownloadBackup() {
    try {
      const snapshot = await api.request<Record<string, unknown>>('/api/backup');
      const blob = new Blob([JSON.stringify(snapshot, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `pns-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      onToast('success', 'Configuration backup exported.');
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Failed to export backup.');
    }
  }

  async function handleRestoreFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      await api.request('/api/restore', {
        method: 'POST',
        body: JSON.stringify(parsed),
      });
      onToast('success', 'Infrastructure configuration restored.');
      await loadSettings();
      await onReload();
    } catch (err) {
      onToast('error', err instanceof Error ? err.message : 'Backup restore failed.');
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  }

  if (!settings) {
    return <div className="text-xs font-mono text-slate-400">Loading controller settings...</div>;
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
      <section className="bg-[#11161F] border border-[#1E2533] rounded-lg p-5 space-y-4">
        <div className="pb-3 border-b border-[#1E2533]">
          <h2 className="text-[14px] font-semibold text-slate-100">Controller Configuration</h2>
        </div>

        <form onSubmit={handleSaveGeneral} className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Controller Public URL</label>
              <Input
                value={settings.controller_url}
                onChange={(e) => setSettings({ ...settings, controller_url: e.target.value })}
                className="font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Controller Node Name</label>
              <Input
                value={settings.node_name}
                onChange={(e) => setSettings({ ...settings, node_name: e.target.value })}
                className="font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Keepalive (sec)</label>
              <Input
                type="number"
                min={5}
                max={300}
                value={settings.default_keepalive_sec}
                onChange={(e) => setSettings({ ...settings, default_keepalive_sec: Number(e.target.value) })}
                className="font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Sync Interval (sec)</label>
              <Input
                type="number"
                min={5}
                max={300}
                value={settings.auto_sync_interval_sec}
                onChange={(e) => setSettings({ ...settings, auto_sync_interval_sec: Number(e.target.value) })}
                className="font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Heartbeat Timeout (sec)</label>
              <Input
                type="number"
                min={15}
                max={600}
                value={settings.heartbeat_timeout_sec}
                onChange={(e) => setSettings({ ...settings, heartbeat_timeout_sec: Number(e.target.value) })}
                className="font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Session TTL (sec)</label>
              <Input
                type="number"
                min={900}
                max={604800}
                value={settings.session_ttl_sec}
                onChange={(e) => setSettings({ ...settings, session_ttl_sec: Number(e.target.value) })}
                className="font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Update Channel</label>
              <Select
                value={settings.update_channel}
                onChange={(e) => setSettings({ ...settings, update_channel: e.target.value as 'stable' | 'rc' })}
              >
                <option value="stable">Stable</option>
                <option value="rc">Release Candidate</option>
              </Select>
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-300 pt-1 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.allow_system_ports}
              onChange={(e) => setSettings({ ...settings, allow_system_ports: e.target.checked })}
              className="rounded border-[#232B3A] bg-[#0A0D12]"
            />
            <span>Allow forwarding on reserved system service ports (22, 53, 51820, 5432)</span>
          </label>

          <div className="pt-2 flex items-center justify-between">
            <span className="text-xs text-slate-500 font-mono">Version {settings.current_version}</span>
            <Button type="submit" variant="primary" size="sm" disabled={busy}>Save Settings</Button>
          </div>
        </form>
      </section>

      <section className="bg-[#11161F] border border-[#1E2533] rounded-lg p-5 space-y-5">
        <div className="pb-3 border-b border-[#1E2533] flex items-center justify-between">
          <div>
            <h2 className="text-[14px] font-semibold text-slate-100">Administrator Security</h2>
            <p className="text-xs text-slate-400 mt-0.5 font-mono">
              {adminUser}{adminEmail ? ` (${adminEmail})` : ''}
            </p>
          </div>
          <StatusDot tone={totpEnabled ? 'emerald' : 'amber'} label={totpEnabled ? '2FA Enabled' : '2FA Disabled'} />
        </div>

        <div className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Two-Factor Authentication</h3>
          {!totpEnabled && !totpSecret && (
            <div className="flex items-center justify-between gap-4">
              <p className="text-xs text-slate-400">Require RFC 6238 authenticator codes on sign-in.</p>
              <Button size="sm" variant="secondary" onClick={handleStartTotp}>
                <KeyRound className="w-3.5 h-3.5" /> Configure 2FA
              </Button>
            </div>
          )}

          {totpSecret && (
            <form onSubmit={handleEnableTotp} className="p-3.5 rounded-md bg-[#0A0D12] border border-[#232B3A] space-y-3">
              <div className="flex flex-col sm:flex-row items-center gap-3">
                {qrUrl && (
                  <img
                    src={qrUrl}
                    alt="TOTP QR code"
                    className="w-28 h-28 rounded border border-[#232B3A] bg-white p-1"
                  />
                )}
                <div className="text-xs space-y-1.5 min-w-0">
                  <p className="text-slate-300">Secret Key (Base32):</p>
                  <div className="font-mono text-sky-300 break-all">{totpSecret}</div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Input
                  value={totpVerifyCode}
                  onChange={(e) => setTotpVerifyCode(e.target.value)}
                  placeholder="6-digit code"
                  maxLength={6}
                  className="font-mono max-w-[160px] h-8"
                  required
                />
                <Button type="submit" variant="primary" size="sm">Verify & Enable</Button>
              </div>
            </form>
          )}

          {totpEnabled && (
            <form onSubmit={handleDisableTotp} className="flex items-center gap-2">
              <Input
                value={totpDisableCode}
                onChange={(e) => setTotpDisableCode(e.target.value)}
                placeholder="Current 6-digit code"
                maxLength={6}
                className="font-mono max-w-[180px] h-8"
                required
              />
              <Button type="submit" variant="danger" size="sm">Disable 2FA</Button>
            </form>
          )}
        </div>

        <div className="pt-4 border-t border-[#1E2533] space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Password Rotation</h3>
          {envManaged ? (
            <p className="text-xs text-slate-400">
              Password managed via <span className="font-mono">PNS_ADMIN_PASSWORD</span> environment secret.
            </p>
          ) : (
            <form onSubmit={handleChangePassword} className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <Input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                placeholder="Current password"
                required
              />
              <Input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="New password (min 10 chars)"
                required
              />
              <div className="sm:col-span-2 flex justify-end">
                <Button type="submit" variant="secondary" size="sm" disabled={busy}>Update Password</Button>
              </div>
            </form>
          )}
        </div>
      </section>

      <section className="xl:col-span-2 bg-[#11161F] border border-[#1E2533] rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-[14px] font-semibold text-slate-100">Configuration Snapshot</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Export or restore relays, IP bindings, reserved ranges, clients, and forwarding rules (private keys excluded).
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <Button variant="secondary" size="sm" onClick={handleDownloadBackup}>
            <Download className="w-3.5 h-3.5" /> Export JSON
          </Button>
          <input
            ref={fileInputRef}
            type="file"
            accept="application/json,.json"
            onChange={handleRestoreFile}
            className="hidden"
          />
          <Button variant="secondary" size="sm" onClick={() => fileInputRef.current?.click()}>
            <Upload className="w-3.5 h-3.5" /> Restore Snapshot
          </Button>
        </div>
      </section>
    </div>
  );
}
