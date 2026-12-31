import { useEffect, useState } from 'react';
import { CheckCircle2, Clock, Sparkles } from 'lucide-react';
import { Badge, SectionHeader, formatTimeAgo, severityTone } from '../components/ui';
import { api } from '../lib/api';
import type { AgentRun, Incident, IncidentTimelineItem } from '../types/api';

interface Props {
  incidents: Incident[];
  onRefresh: () => void;
  onInvestigated: () => void;
}

export function IncidentsPage({ incidents, onRefresh, onInvestigated }: Props) {
  const [selectedId, setSelectedId] = useState<string | null>(incidents[0]?.id || null);
  const [detail, setDetail] = useState<{ incident: Incident; timeline: IncidentTimelineItem[]; agent_runs: AgentRun[] } | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [runningAgent, setRunningAgent] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedId && incidents.length > 0) {
      setSelectedId(incidents[0].id);
    }
  }, [incidents, selectedId]);

  useEffect(() => {
    if (!selectedId) return;
    api.incidentDetail(selectedId).then(setDetail).catch(() => setDetail(null));
  }, [selectedId, incidents]);

  const filtered = statusFilter === 'all' ? incidents : incidents.filter((i) => i.status === statusFilter);

  async function handleInvestigate() {
    if (!selectedId) return;
    setRunningAgent(true);
    setNotice(null);
    try {
      const run = await api.investigateIncident(selectedId);
      setNotice(`6-agent investigation completed (${run.provider}, confidence ${Math.round(run.confidence_score * 100)}%). Mitigation proposals sent to Policy Gate.`);
      onRefresh();
      const updated = await api.incidentDetail(selectedId);
      setDetail(updated);
      onInvestigated();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Investigation failed');
    } finally {
      setRunningAgent(false);
    }
  }

  async function handleStatus(newStatus: string) {
    if (!selectedId) return;
    try {
      await api.updateIncidentStatus(selectedId, newStatus, `Updated from Incident Workbench`);
      onRefresh();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Status update failed');
    }
  }

  return (
    <div>
      <SectionHeader
        title="Incident Management"
        subtitle="Deduplicated incident lifecycle tracking with MTTD/MTTR KPIs and one-click 6-agent AI investigation."
      />

      {notice ? (
        <div className="mb-4 px-3.5 py-2.5 rounded-md border border-sky-200 bg-sky-50 text-sky-900 text-xs">
          {notice}
        </div>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left List */}
        <div className="lg:col-span-5 ops-card overflow-hidden">
          <div className="px-3.5 py-2.5 border-b border-slate-200 flex items-center justify-between gap-2 flex-wrap">
            <span className="text-xs font-semibold text-slate-800">Queue ({filtered.length})</span>
            <div className="flex gap-1">
              {['all', 'open', 'investigating', 'resolved'].map((st) => (
                <button
                  key={st}
                  onClick={() => setStatusFilter(st)}
                  className={`px-2 py-0.5 text-[11px] rounded border cursor-pointer ${
                    statusFilter === st ? 'bg-slate-900 text-white border-slate-900' : 'bg-white text-slate-600 border-slate-200'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>
          <div className="divide-y divide-slate-100 max-h-[540px] overflow-y-auto">
            {filtered.map((inc) => (
              <button
                key={inc.id}
                onClick={() => setSelectedId(inc.id)}
                className={`w-full text-left px-4 py-3 cursor-pointer transition-colors ${
                  selectedId === inc.id ? 'bg-sky-50/70 border-l-2 border-l-sky-700' : 'hover:bg-slate-50 border-l-2 border-l-transparent'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <div className="flex items-center gap-1.5">
                    <Badge label={inc.severity.toUpperCase()} tone={severityTone(inc.severity)} />
                    <Badge label={inc.category} tone="slate" />
                  </div>
                  <span className="text-[11px] font-mono-num text-slate-500">×{inc.occurrence_count}</span>
                </div>
                <div className="text-sm font-medium text-slate-900 line-clamp-2">{inc.title}</div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                  <span className="flex items-center gap-1"><Clock className="w-3 h-3" /> {formatTimeAgo(inc.detected_at)}</span>
                  <span className="font-medium uppercase">{inc.status}</span>
                </div>
              </button>
            ))}
          </div>
        </div>

        {/* Right Detail */}
        <div className="lg:col-span-7 ops-card p-5">
          {!detail ? (
            <div className="py-16 text-center text-sm text-slate-500">Select an incident to inspect timeline and trigger AI triage.</div>
          ) : (
            <div>
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-200">
                <div>
                  <div className="flex items-center gap-2 mb-1.5">
                    <Badge label={detail.incident.severity.toUpperCase()} tone={severityTone(detail.incident.severity)} />
                    <Badge label={detail.incident.category} tone="slate" />
                    <Badge label={detail.incident.status} tone={detail.incident.status === 'resolved' ? 'emerald' : 'blue'} />
                  </div>
                  <h2 className="text-lg font-semibold text-slate-900">{detail.incident.title}</h2>
                  <p className="mt-1 text-sm text-slate-600">{detail.incident.summary}</p>
                </div>
              </div>

              <div className="py-3.5 flex flex-wrap items-center gap-2 border-b border-slate-200">
                <button
                  id="btn-run-ai-investigation"
                  onClick={handleInvestigate}
                  disabled={runningAgent}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer disabled:opacity-60"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {runningAgent ? 'Running 6 Agents…' : 'Run 6-Agent AI Investigation'}
                </button>
                <button onClick={() => handleStatus('investigating')} className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 text-slate-700 hover:bg-slate-50 cursor-pointer">
                  Mark Investigating
                </button>
                <button onClick={() => handleStatus('resolved')} className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-md border border-emerald-300 bg-emerald-50 text-emerald-800 hover:bg-emerald-100 cursor-pointer">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Resolve
                </button>
                <div className="ml-auto text-xs font-mono-num text-slate-500">
                  MTTD {detail.incident.mttd_seconds}s {detail.incident.mttr_seconds ? `· MTTR ${detail.incident.mttr_seconds}s` : ''}
                </div>
              </div>

              {detail.incident.root_cause_hypothesis ? (
                <div className="mt-4 p-3.5 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Latest Root Cause Hypothesis</span>
                    {detail.incident.ai_confidence ? (
                      <span className="text-[11px] font-mono-num font-semibold text-sky-700">
                        {Math.round(detail.incident.ai_confidence * 100)}% confidence
                      </span>
                    ) : null}
                  </div>
                  <p className="text-sm text-slate-800 leading-relaxed">{detail.incident.root_cause_hypothesis}</p>
                </div>
              ) : null}

              <div className="mt-5">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-3">Incident Timeline</h3>
                <div className="space-y-3 border-l border-slate-200 pl-4 ml-1">
                  {detail.timeline.map((item) => (
                    <div key={item.id} className="relative">
                      <span className="w-2 h-2 rounded-full bg-slate-400 absolute -left-[21px] top-1.5" />
                      <div className="text-xs text-slate-800">{item.message}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5 font-mono-num">
                        {item.actor} · {formatTimeAgo(item.created_at)}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
