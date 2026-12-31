import React, { useState } from 'react';
import { Lock, Play, Plus, Server, ShieldCheck, Trash2 } from 'lucide-react';
import { Badge, SectionHeader, endpointStatusTone, formatTimeAgo } from '../components/ui';
import { api } from '../lib/api';
import type { ApiEndpoint } from '../types/api';

interface Props {
  endpoints: ApiEndpoint[];
  isAuthenticated: boolean;
  onRequireAuth: () => void;
  onRefresh: () => void;
}

export function EndpointsPage({ endpoints, isAuthenticated, onRequireAuth, onRefresh }: Props) {
  const [showAdd, setShowAdd] = useState(false);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [message, setMessage] = useState<{ tone: 'emerald' | 'red'; text: string } | null>(null);

  const [name, setName] = useState('');
  const [serviceGroup, setServiceGroup] = useState('core');
  const [url, setUrl] = useState('https://httpbin.org/get');
  const [latencyThreshold, setLatencyThreshold] = useState(500);
  const [authHeader, setAuthHeader] = useState('');

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!isAuthenticated) {
      onRequireAuth();
      return;
    }
    setMessage(null);
    try {
      const headers = authHeader.trim() ? { Authorization: authHeader.trim() } : {};
      await api.createEndpoint({
        name,
        service_group: serviceGroup,
        url,
        latency_threshold_ms: Number(latencyThreshold),
        headers,
      });
      setName('');
      setAuthHeader('');
      setShowAdd(false);
      setMessage({ tone: 'emerald', text: 'Endpoint registered. Auth headers encrypted at rest with Fernet (AES+HMAC).' });
      onRefresh();
    } catch (err) {
      setMessage({ tone: 'red', text: err instanceof Error ? err.message : 'Failed to register endpoint' });
    }
  }

  async function handleProbe(id: string) {
    setProbingId(id);
    setMessage(null);
    try {
      const res = await api.probeEndpoint(id);
      setMessage({
        tone: res.result.is_success ? 'emerald' : 'red',
        text: res.result.is_success
          ? `Probe OK: HTTP ${res.result.status_code} in ${res.result.latency_ms} ms`
          : `Probe failed (${res.result.error_type}): ${res.result.error_message || 'error'}`,
      });
      onRefresh();
    } catch (err) {
      setMessage({ tone: 'red', text: err instanceof Error ? err.message : 'Probe error' });
    } finally {
      setProbingId(null);
    }
  }

  async function handleDelete(id: string) {
    if (!isAuthenticated) {
      onRequireAuth();
      return;
    }
    try {
      await api.deleteEndpoint(id);
      onRefresh();
    } catch (err) {
      setMessage({ tone: 'red', text: err instanceof Error ? err.message : 'Delete failed' });
    }
  }

  return (
    <div>
      <SectionHeader
        title="API Endpoint Registry"
        subtitle="SSRF-guarded, TLS-verified monitoring probes with circuit breaker protection and encrypted credentials."
        actions={
          <button
            id="btn-add-endpoint"
            onClick={() => (isAuthenticated ? setShowAdd((v) => !v) : onRequireAuth())}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> Register endpoint
          </button>
        }
      />

      {message ? (
        <div
          className={`mb-4 px-3.5 py-2.5 rounded-md border text-xs ${
            message.tone === 'emerald'
              ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
              : 'bg-red-50 text-red-800 border-red-200'
          }`}
        >
          {message.text}
        </div>
      ) : null}

      {showAdd ? (
        <form onSubmit={handleCreate} className="ops-card p-4 mb-5 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          <div>
            <label className="block text-[11px] font-medium text-slate-600 mb-1">Service Name</label>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Checkout API"
              className="w-full px-2.5 py-1.5 text-sm border border-slate-300 rounded-md focus:outline-none focus:border-sky-600"
            />
          </div>
          <div>
            <label className="block text-[11px] font-medium text-slate-600 mb-1">Group</label>
            <input
              value={serviceGroup}
              onChange={(e) => setServiceGroup(e.target.value)}
              placeholder="commerce"
              className="w-full px-2.5 py-1.5 text-sm border border-slate-300 rounded-md focus:outline-none focus:border-sky-600"
            />
          </div>
          <div className="lg:col-span-2">
            <label className="block text-[11px] font-medium text-slate-600 mb-1">HTTPS Target URL (SSRF-validated)</label>
            <input
              required
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://api.example.com/health"
              className="w-full px-2.5 py-1.5 text-sm border border-slate-300 rounded-md focus:outline-none focus:border-sky-600 font-mono-num"
            />
          </div>
          <div>
            <label className="block text-[11px] font-medium text-slate-600 mb-1">Latency Threshold (ms)</label>
            <input
              type="number"
              min={20}
              value={latencyThreshold}
              onChange={(e) => setLatencyThreshold(Number(e.target.value))}
              className="w-full px-2.5 py-1.5 text-sm border border-slate-300 rounded-md focus:outline-none focus:border-sky-600 font-mono-num"
            />
          </div>
          <div className="lg:col-span-2">
            <label className="block text-[11px] font-medium text-slate-600 mb-1 flex items-center gap-1">
              <Lock className="w-3 h-3" /> Optional Auth Header (encrypted at rest)
            </label>
            <input
              type="password"
              value={authHeader}
              onChange={(e) => setAuthHeader(e.target.value)}
              placeholder="Bearer ..."
              className="w-full px-2.5 py-1.5 text-sm border border-slate-300 rounded-md focus:outline-none focus:border-sky-600"
            />
          </div>
          <div className="flex items-end gap-2">
            <button type="submit" className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-sky-700 text-white hover:bg-sky-800 cursor-pointer">
              Save Endpoint
            </button>
            <button type="button" onClick={() => setShowAdd(false)} className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 text-slate-600 cursor-pointer">
              Cancel
            </button>
          </div>
        </form>
      ) : null}

      <div className="ops-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500">
                <th className="px-4 py-2.5 font-medium">Service</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Circuit</th>
                <th className="px-4 py-2.5 font-medium">Uptime / SLO</th>
                <th className="px-4 py-2.5 font-medium">Latency</th>
                <th className="px-4 py-2.5 font-medium">Last Check</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {endpoints.map((ep) => (
                <tr key={ep.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <Server className="w-4 h-4 text-slate-400 shrink-0" />
                      <div>
                        <div className="font-medium text-slate-900">{ep.name}</div>
                        <div className="text-[11px] text-slate-500 font-mono-num truncate max-w-[260px]">{ep.method} {ep.url}</div>
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <Badge label={ep.status.toUpperCase()} tone={endpointStatusTone(ep.status)} />
                  </td>
                  <td className="px-4 py-3">
                    <Badge
                      label={ep.circuit_state}
                      tone={ep.circuit_state === 'closed' ? 'emerald' : ep.circuit_state === 'open' ? 'red' : 'amber'}
                    />
                  </td>
                  <td className="px-4 py-3 font-mono-num text-xs">
                    <span className={ep.uptime_pct < ep.slo_target_pct ? 'text-red-700 font-semibold' : 'text-emerald-700 font-medium'}>
                      {ep.uptime_pct.toFixed(2)}%
                    </span>
                    <span className="text-slate-400"> / {ep.slo_target_pct}%</span>
                  </td>
                  <td className="px-4 py-3 font-mono-num text-xs text-slate-700">
                    {ep.last_latency_ms !== null ? `${ep.last_latency_ms} ms` : '—'}
                    <span className="text-slate-400 block text-[10px]">limit {ep.latency_threshold_ms}ms</span>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500">
                    {formatTimeAgo(ep.last_checked_at)}
                    {ep.last_status_code ? <span className="block font-mono-num text-[10px]">HTTP {ep.last_status_code}</span> : null}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        onClick={() => handleProbe(ep.id)}
                        disabled={probingId === ep.id}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer disabled:opacity-50"
                      >
                        <Play className="w-3 h-3" /> {probingId === ep.id ? 'Probing' : 'Probe'}
                      </button>
                      <button
                        onClick={() => handleDelete(ep.id)}
                        title="Delete endpoint"
                        className="p-1.5 rounded border border-transparent hover:border-red-200 hover:bg-red-50 text-slate-400 hover:text-red-600 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="px-4 py-2.5 bg-slate-50 border-t border-slate-200 text-[11px] text-slate-500 flex items-center gap-2">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
          All outbound probes enforce TLS certificate validation and reject private/loopback/metadata IPs (SSRF protection).
        </div>
      </div>
    </div>
  );
}
