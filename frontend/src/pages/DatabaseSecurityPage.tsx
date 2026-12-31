import { useState } from 'react';
import { CheckCircle2, Database, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Badge, SectionHeader, formatTimeAgo, severityTone } from '../components/ui';
import { api } from '../lib/api';
import type { AuditLogItem, DbPosture, DbSecurityEvent } from '../types/api';

interface Props {
  posture: DbPosture | null;
  events: DbSecurityEvent[];
  auditLogs: AuditLogItem[];
  onRefresh: () => void;
}

export function DatabaseSecurityPage({ posture, events, auditLogs, onRefresh }: Props) {
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);

  async function handleVerifyChain() {
    try {
      const res = await api.verifyAudit();
      setVerifyMsg(
        res.valid
          ? `VERIFIED INTACT: ${res.checked_entries} hash-chained audit entries validated (head: ${(res.head_hash || '').slice(0, 14)}…)`
          : `INTEGRITY FAILURE at seq ${res.broken_at_seq}: ${res.reason}`
      );
      onRefresh();
    } catch (err) {
      setVerifyMsg(err instanceof Error ? err.message : 'Verification error');
    }
  }

  return (
    <div>
      <SectionHeader
        title="Database Security & Audit Chain"
        subtitle="Encryption-at-rest, least-privilege RBAC, SQL anomaly detection, and tamper-evident SHA-256 audit verification."
        actions={
          <button
            id="btn-verify-audit"
            onClick={handleVerifyChain}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer"
          >
            <ShieldCheck className="w-3.5 h-3.5" /> Verify SHA-256 Audit Chain
          </button>
        }
      />

      {verifyMsg ? (
        <div className={`mb-4 px-3.5 py-2.5 rounded-md border text-xs font-mono-num ${verifyMsg.startsWith('VERIFIED') ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-red-50 border-red-200 text-red-800'}`}>
          {verifyMsg}
        </div>
      ) : null}

      {/* Posture Cards */}
      {posture ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3.5 mb-5">
          <div className="ops-card p-4">
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">Encryption at Rest</span>
              <Lock className="w-4 h-4 text-emerald-600" />
            </div>
            <div className="text-sm font-semibold text-slate-900">{posture.encryption_at_rest.algorithm}</div>
            <div className="text-xs text-slate-500 mt-1">{posture.encryption_at_rest.scope}</div>
          </div>

          <div className="ops-card p-4">
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">Query Safety</span>
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
            </div>
            <div className="text-sm font-semibold text-slate-900">{posture.query_safety.sql_injection_boundary}</div>
            <div className="text-xs text-slate-500 mt-1">Dialect: {posture.database_dialect} · TLS verified</div>
          </div>

          <div className="ops-card p-4">
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">RBAC Access Control</span>
              <Database className="w-4 h-4 text-sky-700" />
            </div>
            <div className="text-sm font-semibold text-slate-900">{posture.rbac.roles.join(' · ')}</div>
            <div className="text-xs text-slate-500 mt-1">Retention: {posture.retention_days} days</div>
          </div>

          <div className="ops-card p-4">
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">Audit Integrity</span>
              <CheckCircle2 className={`w-4 h-4 ${posture.audit_chain.valid ? 'text-emerald-600' : 'text-red-600'}`} />
            </div>
            <div className={`text-sm font-semibold ${posture.audit_chain.valid ? 'text-emerald-700' : 'text-red-700'}`}>
              {posture.audit_chain.valid ? 'Chain Intact' : 'Tamper Detected'}
            </div>
            <div className="text-xs text-slate-500 mt-1 font-mono-num">{posture.audit_chain.checked_entries} verified entries</div>
          </div>
        </div>
      ) : null}

      {/* DB Anomaly Events */}
      <div className="ops-card overflow-hidden mb-5">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-slate-500" />
          <h2 className="text-sm font-semibold text-slate-900">Database Activity Anomaly Monitor ({events.length})</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                <th className="px-4 py-2 font-medium">Actor</th>
                <th className="px-4 py-2 font-medium">Event</th>
                <th className="px-4 py-2 font-medium">Table / Rows</th>
                <th className="px-4 py-2 font-medium">Severity</th>
                <th className="px-4 py-2 font-medium">Score</th>
                <th className="px-4 py-2 font-medium">Findings</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-2.5 font-mono-num font-medium text-slate-900">{ev.actor}</td>
                  <td className="px-4 py-2.5 font-mono-num text-slate-700">{ev.event_type}</td>
                  <td className="px-4 py-2.5 font-mono-num text-slate-700">
                    {ev.table_name} <span className="text-slate-400">({ev.rows_affected.toLocaleString()} rows)</span>
                  </td>
                  <td className="px-4 py-2.5"><Badge label={ev.severity} tone={severityTone(ev.severity)} /></td>
                  <td className="px-4 py-2.5 font-mono-num font-semibold text-slate-900">{ev.anomaly_score}</td>
                  <td className="px-4 py-2.5 text-slate-600 max-w-sm">{(ev.details.reasons || []).join('; ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Hash-chained Audit Log */}
      <div className="ops-card overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">Tamper-Evident Audit Ledger</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                <th className="px-4 py-2 font-medium">Seq</th>
                <th className="px-4 py-2 font-medium">Actor</th>
                <th className="px-4 py-2 font-medium">Action</th>
                <th className="px-4 py-2 font-medium">Outcome</th>
                <th className="px-4 py-2 font-medium">Entry Hash</th>
                <th className="px-4 py-2 font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {auditLogs.map((log) => (
                <tr key={log.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-2 font-mono-num text-slate-500">#{log.seq}</td>
                  <td className="px-4 py-2 font-mono-num text-slate-900">{log.actor} <span className="text-slate-400">({log.actor_role})</span></td>
                  <td className="px-4 py-2 font-mono-num text-slate-700">{log.action}</td>
                  <td className="px-4 py-2"><Badge label={log.outcome} tone={log.outcome === 'success' ? 'emerald' : 'red'} /></td>
                  <td className="px-4 py-2 font-mono-num text-slate-500">{log.entry_hash.slice(0, 14)}…</td>
                  <td className="px-4 py-2 text-slate-500 whitespace-nowrap">{formatTimeAgo(log.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
