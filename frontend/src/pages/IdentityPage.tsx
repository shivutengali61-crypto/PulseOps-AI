import React, { useEffect, useState } from 'react';
import { KeyRound, Laptop, Lock, ShieldCheck, Trash2 } from 'lucide-react';
import { Badge, SectionHeader, formatTimeAgo } from '../components/ui';
import { api } from '../lib/api';
import type { ApiKeyItem, LinkedOAuthIdentity, OAuthProviderItem, User, UserSessionItem } from '../types/api';

interface Props {
  user: User | null;
  onUserUpdated: (user: User) => void;
  onRequireAuth: () => void;
}

export function IdentityPage({ user, onUserUpdated, onRequireAuth }: Props) {
  const [sessions, setSessions] = useState<UserSessionItem[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [providers, setProviders] = useState<OAuthProviderItem[]>([]);
  const [linkedIdentities, setLinkedIdentities] = useState<LinkedOAuthIdentity[]>([]);
  const [notice, setNotice] = useState<{ tone: 'emerald' | 'red'; text: string } | null>(null);

  const [totpSetup, setTotpSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);

  const [keyName, setKeyName] = useState('');
  const [keyRole, setKeyRole] = useState<'viewer' | 'analyst' | 'admin'>('analyst');
  const [newPlainKey, setNewPlainKey] = useState<string | null>(null);

  async function loadIdentity() {
    api.oauthProviders().then(setProviders).catch(() => {});
    if (!user) {
      setLinkedIdentities([]);
      return;
    }
    try {
      const [s, k, li] = await Promise.all([
        api.sessions(),
        api.apiKeys().catch(() => []),
        api.oauthIdentities().catch(() => []),
      ]);
      setSessions(s);
      setApiKeys(k);
      setLinkedIdentities(li);
    } catch {
      // handled gracefully
    }
  }

  useEffect(() => {
    loadIdentity();
  }, [user]);

  async function handleStartMfa() {
    setNotice(null);
    try {
      const res = await api.mfaSetup();
      setTotpSetup({ secret: res.secret, otpauth_uri: res.otpauth_uri });
      setBackupCodes(null);
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'MFA setup failed' });
    }
  }

  async function handleEnableMfa(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    try {
      const res = await api.mfaEnable(mfaCode);
      setBackupCodes(res.backup_codes);
      setTotpSetup(null);
      setMfaCode('');
      const refreshed = await api.me();
      onUserUpdated(refreshed);
      setNotice({ tone: 'emerald', text: 'RFC 6238 TOTP MFA enabled! Save your one-time recovery codes below.' });
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Invalid TOTP code' });
    }
  }

  async function handleDisableMfa(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    try {
      await api.mfaDisable(mfaCode);
      setMfaCode('');
      const refreshed = await api.me();
      onUserUpdated(refreshed);
      setNotice({ tone: 'emerald', text: 'MFA disabled.' });
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Failed to disable MFA' });
    }
  }

  async function handleCreateKey(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    try {
      const res = await api.createApiKey(keyName, keyRole);
      setNewPlainKey(res.plaintext_key);
      setKeyName('');
      loadIdentity();
      setNotice({ tone: 'emerald', text: 'API key minted. Copy the plaintext secret now — it is stored as SHA-256 and never shown again.' });
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Key creation failed' });
    }
  }

  return (
    <div>
      <SectionHeader
        title="Identity, MFA & Access Security"
        subtitle="RFC 6238 TOTP multi-factor authentication, active device sessions, OAuth2/SSO readiness, and API key management."
      />

      {notice ? (
        <div className={`mb-4 px-3.5 py-2.5 rounded-md border text-xs ${notice.tone === 'emerald' ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-red-50 border-red-200 text-red-800'}`}>
          {notice.text}
        </div>
      ) : null}

      {!user ? (
        <div className="ops-card p-8 text-center mb-5">
          <Lock className="w-6 h-6 text-slate-400 mx-auto mb-2" />
          <div className="text-sm font-medium text-slate-900 mb-1">Authentication Required</div>
          <p className="text-xs text-slate-500 mb-4">Sign in to configure TOTP MFA, inspect active device sessions, and mint/revoke API keys.</p>
          <button onClick={onRequireAuth} className="px-4 py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer">
            Sign in
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-5">
          {/* MFA Card */}
          <div className="ops-card p-4">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-sky-700" />
                <h2 className="text-sm font-semibold text-slate-900">TOTP Multi-Factor Authentication</h2>
              </div>
              <Badge label={user.mfa_enabled ? 'ENABLED' : 'NOT ENABLED'} tone={user.mfa_enabled ? 'emerald' : 'amber'} />
            </div>

            {!user.mfa_enabled && !totpSetup ? (
              <div className="text-xs text-slate-600 space-y-3">
                <p>Protect privileged RBAC actions with a 6-digit RFC 6238 authenticator app (Google Authenticator, 1Password, Authy). Secrets are Fernet-encrypted at rest.</p>
                <button id="btn-setup-mfa" onClick={handleStartMfa} className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer">
                  Configure Authenticator App
                </button>
              </div>
            ) : null}

            {totpSetup ? (
              <form onSubmit={handleEnableMfa} className="space-y-3">
                <div className="p-3 rounded bg-slate-50 border border-slate-200 text-xs">
                  <div className="text-[11px] uppercase text-slate-500 font-medium">Base32 Secret Key</div>
                  <div className="font-mono-num text-sm font-semibold text-slate-900 mt-1 select-all">{totpSetup.secret}</div>
                  <div className="text-[10px] font-mono-num text-slate-500 mt-1 break-all">{totpSetup.otpauth_uri}</div>
                </div>
                <div className="flex gap-2">
                  <input required value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="6-digit code" className="px-3 py-1.5 text-xs border border-slate-300 rounded-md font-mono-num" />
                  <button type="submit" className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-emerald-700 text-white hover:bg-emerald-800 cursor-pointer">Verify &amp; Enable</button>
                </div>
              </form>
            ) : null}

            {user.mfa_enabled ? (
              <form onSubmit={handleDisableMfa} className="space-y-3 text-xs text-slate-600">
                <p>MFA is actively required on login for <span className="font-mono-num text-slate-900">{user.email}</span>.</p>
                <div className="flex gap-2">
                  <input required value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="Code or recovery code" className="px-3 py-1.5 text-xs border border-slate-300 rounded-md font-mono-num" />
                  <button type="submit" className="px-3 py-1.5 text-xs font-medium rounded-md border border-red-300 text-red-700 hover:bg-red-50 cursor-pointer">Disable MFA</button>
                </div>
              </form>
            ) : null}

            {backupCodes ? (
              <div className="mt-3 p-3 rounded bg-amber-50 border border-amber-200">
                <div className="text-[11px] font-semibold text-amber-900 mb-1">One-Time Recovery Codes (save safely)</div>
                <div className="grid grid-cols-3 gap-1.5 font-mono-num text-xs text-amber-950">
                  {backupCodes.map((c) => (
                    <span key={c} className="bg-white/80 px-2 py-1 rounded border border-amber-200 text-center">{c}</span>
                  ))}
                </div>
              </div>
            ) : null}
          </div>

          {/* API Key Management */}
          <div className="ops-card p-4">
            <div className="flex items-center gap-2 mb-3">
              <KeyRound className="w-4 h-4 text-slate-500" />
              <h2 className="text-sm font-semibold text-slate-900">Scoped API Keys ({apiKeys.length})</h2>
            </div>
            <form onSubmit={handleCreateKey} className="flex flex-wrap gap-2 mb-3">
              <input required value={keyName} onChange={(e) => setKeyName(e.target.value)} placeholder="Key label (e.g. ci-probe)" className="flex-1 min-w-[140px] px-2.5 py-1.5 text-xs border border-slate-300 rounded-md" />
              <select value={keyRole} onChange={(e) => setKeyRole(e.target.value as 'viewer' | 'analyst' | 'admin')} className="px-2 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
                <option value="viewer">viewer</option>
                <option value="analyst">analyst</option>
                <option value="admin">admin</option>
              </select>
              <button type="submit" className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer">Mint Key</button>
            </form>
            {newPlainKey ? (
              <div className="mb-3 p-2.5 rounded bg-emerald-50 border border-emerald-200 text-[11px] font-mono-num text-emerald-900 break-all">
                Copy once: <strong>{newPlainKey}</strong>
              </div>
            ) : null}
            <div className="divide-y divide-slate-100 max-h-48 overflow-y-auto">
              {apiKeys.map((k) => (
                <div key={k.id} className="py-2 flex items-center justify-between text-xs gap-2">
                  <div>
                    <div className="font-medium text-slate-900">{k.name} <Badge label={k.role} tone="slate" /></div>
                    <div className="font-mono-num text-[11px] text-slate-500">{k.key_prefix}••••••</div>
                  </div>
                  {k.is_revoked ? (
                    <Badge label="revoked" tone="red" />
                  ) : (
                    <button onClick={() => api.revokeApiKey(k.id).then(loadIdentity)} className="inline-flex items-center gap-1 px-2 py-1 text-[11px] rounded border border-red-200 text-red-700 hover:bg-red-50 cursor-pointer">
                      <Trash2 className="w-3 h-3" /> Revoke
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Active Sessions */}
      {user ? (
        <div className="ops-card overflow-hidden mb-5">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center gap-2">
            <Laptop className="w-4 h-4 text-slate-500" />
            <h2 className="text-sm font-semibold text-slate-900">Active Sessions &amp; Devices ({sessions.length})</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                  <th className="px-4 py-2 font-medium">Device</th>
                  <th className="px-4 py-2 font-medium">IP Address</th>
                  <th className="px-4 py-2 font-medium">Status</th>
                  <th className="px-4 py-2 font-medium">Last Active</th>
                  <th className="px-4 py-2 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {sessions.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-50/70">
                    <td className="px-4 py-2.5 font-medium text-slate-900">
                      {s.device_label} {s.is_current ? <Badge label="current" tone="blue" /> : null}
                    </td>
                    <td className="px-4 py-2.5 font-mono-num text-slate-600">{s.ip_address}</td>
                    <td className="px-4 py-2.5"><Badge label={s.is_revoked ? 'revoked' : 'active'} tone={s.is_revoked ? 'red' : 'emerald'} /></td>
                    <td className="px-4 py-2.5 text-slate-500">{formatTimeAgo(s.last_seen_at)}</td>
                    <td className="px-4 py-2.5 text-right">
                      {!s.is_revoked ? (
                        <button onClick={() => api.revokeSession(s.id).then(loadIdentity)} className="px-2 py-1 text-[11px] rounded border border-red-200 text-red-700 hover:bg-red-50 cursor-pointer">
                          Revoke
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {/* OAuth2 / SSO Providers */}
      <div className="ops-card p-4">
        <h2 className="text-sm font-semibold text-slate-900 mb-3">OAuth2 / Enterprise SSO Providers</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {providers.map((p) => (
            <div key={p.provider} className="rounded-md border border-slate-200 p-3 flex items-center justify-between">
              <div>
                <div className="text-xs font-semibold text-slate-900">{p.label}</div>
                <div className="text-[11px] text-slate-500">{p.protocol}</div>
              </div>
              <div className="flex items-center gap-2">
                {(() => {
                  const linked = linkedIdentities.find((li) => li.provider === p.provider);
                  if (user && linked) {
                    return (
                      <>
                        <Badge label="Linked" tone="emerald" />
                        <button
                          onClick={async () => {
                            setNotice(null);
                            try {
                              await api.unlinkOAuthIdentity(p.provider);
                              setNotice({ tone: 'emerald', text: `Unlinked ${p.label} from your account.` });
                              loadIdentity();
                            } catch (err) {
                              setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Unlink failed' });
                            }
                          }}
                          className="px-2 py-1 text-[11px] rounded border border-red-200 text-red-700 hover:bg-red-50 cursor-pointer"
                        >
                          Unlink
                        </button>
                      </>
                    );
                  }
                  if (p.configured && (p.provider === 'google' || p.provider === 'github')) {
                    return (
                      <button
                        onClick={async () => {
                          setNotice(null);
                          try {
                            const data = await api.oauthStart(p.provider as 'google' | 'github', Boolean(user));
                            window.location.href = data.authorization_url;
                          } catch (err) {
                            setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'OAuth start failed' });
                          }
                        }}
                        className="px-2.5 py-1 text-[11px] font-medium rounded border border-sky-300 bg-sky-50 text-sky-800 hover:bg-sky-100 cursor-pointer"
                      >
                        {user ? 'Link' : 'Sign in'}
                      </button>
                    );
                  }
                  return <Badge label={p.configured ? 'Configured' : 'Set env vars'} tone={p.configured ? 'emerald' : 'slate'} />;
                })()}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
