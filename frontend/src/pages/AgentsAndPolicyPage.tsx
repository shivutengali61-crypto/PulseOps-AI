import { useState } from 'react';
import { Check, RotateCcw, ShieldCheck, Sparkles, X } from 'lucide-react';
import { Badge, SectionHeader, formatTimeAgo, severityTone } from '../components/ui';
import { api } from '../lib/api';
import type { AgentRun, MitigationAction } from '../types/api';

interface Props {
  runs: AgentRun[];
  mitigations: MitigationAction[];
  isAuthenticated: boolean;
  onRequireAuth: () => void;
  onRefresh: () => void;
}

export function AgentsAndPolicyPage({ runs, mitigations, isAuthenticated, onRequireAuth, onRefresh }: Props) {
  const [notice, setNotice] = useState<{ tone: 'emerald' | 'red'; text: string } | null>(null);

  async function handleDecision(id: string, decision: 'approve' | 'reject' | 'rollback') {
    if (!isAuthenticated) {
      onRequireAuth();
      return;
    }
    setNotice(null);
    try {
      await api.decideMitigation(id, decision, `${decision} via Policy Engine Console`);
      setNotice({ tone: 'emerald', text: `Mitigation action updated (${decision}). Decision recorded in tamper-evident SHA-256 audit log.` });
      onRefresh();
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Decision failed' });
    }
  }

  return (
    <div>
      <SectionHeader
        title="AI Agent Investigations & Policy Gate"
        subtitle="Specialized multi-agent root-cause pipelines with human-in-the-loop approval for every high-impact mitigation."
      />

      {notice ? (
        <div className={`mb-4 px-3.5 py-2.5 rounded-md border text-xs ${notice.tone === 'emerald' ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-red-50 border-red-200 text-red-800'}`}>
          {notice.text}
        </div>
      ) : null}

      {/* Policy Engine Approval Queue */}
      <div className="ops-card overflow-hidden mb-6">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-sky-700" />
            <h2 className="text-sm font-semibold text-slate-900">Human-in-the-Loop Mitigation Queue ({mitigations.length})</h2>
          </div>
          <span className="text-[11px] text-slate-500">Agents cannot execute destructive actions autonomously</span>
        </div>
        <div className="divide-y divide-slate-100">
          {mitigations.length === 0 ? (
            <div className="p-6 text-center text-sm text-slate-500">No mitigation proposals in queue yet.</div>
          ) : (
            mitigations.map((m) => (
              <div key={m.id} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap mb-1">
                    <Badge label={m.risk_level.toUpperCase() + ' RISK'} tone={severityTone(m.risk_level === 'high' ? 'critical' : m.risk_level)} />
                    <span className="text-xs font-mono-num font-semibold text-slate-900">{m.action_type}</span>
                    <span className="text-xs text-slate-500">→</span>
                    <span className="text-xs font-mono-num bg-slate-100 px-1.5 py-0.5 rounded text-slate-800">{m.target}</span>
                    <Badge
                      label={m.status.replace(/_/g, ' ')}
                      tone={m.status === 'executed' ? 'emerald' : m.status === 'rejected' || m.status === 'rolled_back' ? 'slate' : 'blue'}
                    />
                  </div>
                  <p className="text-xs text-slate-600">{m.reason}</p>
                  <div className="text-[11px] text-slate-400 mt-1 font-mono-num">
                    Proposed by {m.requested_by} · {formatTimeAgo(m.created_at)}
                    {m.decided_by ? ` · Decided by ${m.decided_by}` : ''}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  {m.status === 'pending_approval' ? (
                    <>
                      <button
                        onClick={() => handleDecision(m.id, 'approve')}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded bg-emerald-700 text-white hover:bg-emerald-800 cursor-pointer"
                      >
                        <Check className="w-3.5 h-3.5" /> Approve &amp; Execute
                      </button>
                      <button
                        onClick={() => handleDecision(m.id, 'reject')}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" /> Reject
                      </button>
                    </>
                  ) : null}
                  {m.status === 'executed' ? (
                    <button
                      onClick={() => handleDecision(m.id, 'rollback')}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded border border-amber-300 bg-amber-50 text-amber-800 hover:bg-amber-100 cursor-pointer"
                    >
                      <RotateCcw className="w-3.5 h-3.5" /> Rollback
                    </button>
                  ) : null}
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Multi-Agent Run Traces */}
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <Sparkles className="w-4 h-4 text-slate-600" />
          <h2 className="text-sm font-semibold text-slate-900">Recent Multi-Agent Investigation Traces ({runs.length})</h2>
        </div>
        {runs.length === 0 ? (
          <div className="ops-card p-8 text-center text-sm text-slate-500">
            Open any incident in the Incidents tab and click <strong>Run 6-Agent AI Investigation</strong> to generate an evidence-backed multi-agent trace.
          </div>
        ) : (
          runs.map((run) => (
            <div key={run.id} className="ops-card p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200">
                <div className="flex items-center gap-2">
                  <Badge label={run.provider} tone={run.provider === 'gemini' ? 'blue' : 'slate'} />
                  <span className="text-xs font-mono-num text-slate-600">{Math.round(run.confidence_score * 100)}% confidence · {run.duration_ms} ms</span>
                </div>
                <span className="text-[11px] text-slate-500">{formatTimeAgo(run.created_at)}</span>
              </div>
              <p className="mt-3 text-sm font-medium text-slate-900">{run.executive_summary}</p>
              <p className="mt-1 text-xs text-slate-600">{run.root_cause}</p>

              <div className="mt-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {run.agent_steps.map((step, i) => (
                  <div key={i} className="rounded-md border border-slate-200 bg-slate-50/60 p-3">
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="text-xs font-semibold text-slate-900">{step.agent}</span>
                      <Badge
                        label={step.status}
                        tone={step.status === 'flagged' ? 'red' : step.status === 'warning' ? 'amber' : 'emerald'}
                      />
                    </div>
                    <div className="text-[11px] text-slate-500 mb-1">{step.role}</div>
                    <p className="text-xs text-slate-700 leading-relaxed">{step.finding}</p>
                  </div>
                ))}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
