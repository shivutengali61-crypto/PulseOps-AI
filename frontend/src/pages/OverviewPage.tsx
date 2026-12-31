import { Activity, AlertTriangle, Bot, CheckCircle2, Clock, ShieldAlert } from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Badge, KpiTile, SectionHeader, formatTimeAgo, severityTone } from '../components/ui';
import type { DashboardOverview, Incident } from '../types/api';

interface Props {
  overview: DashboardOverview | null;
  incidents: Incident[];
  onNavigate: (tab: string) => void;
  onRefresh: () => void;
}

const BOT_COLORS = [
  { key: 'legitimate_human', label: 'Human', color: '#059669' },
  { key: 'legitimate_automation', label: 'Legit Auto', color: '#0284c7' },
  { key: 'suspicious_bot', label: 'Suspicious', color: '#d97706' },
  { key: 'malicious_bot', label: 'Malicious', color: '#dc2626' },
] as const;

export function OverviewPage({ overview, incidents, onNavigate, onRefresh }: Props) {
  if (!overview) {
    return (
      <div className="ops-card p-10 text-center text-sm text-slate-500">
        Loading telemetry snapshot…
      </div>
    );
  }

  const botData = BOT_COLORS.map((item) => ({
    name: item.label,
    count: overview.bot_breakdown[item.key] || 0,
    color: item.color,
  }));

  const activeIncidents = incidents.filter((i) => i.status === 'open' || i.status === 'investigating').slice(0, 5);
  const risk = overview.system_health.security_risk_score;

  return (
    <div>
      <SectionHeader
        title="Operations Overview"
        subtitle="Real-time API reliability, behavioral bot classification, threat posture, and predictive risk."
        actions={
          <button
            id="btn-refresh-overview"
            onClick={onRefresh}
            className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            Refresh telemetry
          </button>
        }
      />

      {/* Primary KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5 mb-5">
        <KpiTile
          label="Fleet Uptime"
          value={`${overview.system_health.avg_uptime_pct.toFixed(2)}%`}
          subtext={`${overview.system_health.status_counts.healthy} healthy / ${overview.system_health.total_endpoints} total`}
          accent={overview.system_health.avg_uptime_pct >= 99.5 ? 'emerald' : 'amber'}
        />
        <KpiTile
          label="Avg Latency"
          value={`${overview.system_health.avg_latency_ms} ms`}
          subtext={`${overview.system_health.status_counts.down} down · ${overview.system_health.status_counts.degraded} degraded`}
          accent={overview.system_health.avg_latency_ms > 400 ? 'amber' : 'default'}
        />
        <KpiTile
          label="Security Risk"
          value={`${risk}/100`}
          subtext={`${overview.open_threat_alerts} open threat alerts`}
          accent={risk >= 70 ? 'red' : risk >= 40 ? 'amber' : 'emerald'}
        />
        <KpiTile
          label="Active Incidents"
          value={overview.incidents.active_incidents}
          subtext={`${overview.incidents.critical_open} critical · MTTD ${overview.incidents.avg_mttd_seconds}s`}
          accent={overview.incidents.critical_open > 0 ? 'red' : 'default'}
        />
        <KpiTile
          label="Policy Approvals"
          value={overview.pending_approvals}
          subtext={overview.pending_approvals > 0 ? 'Awaiting human review' : 'Queue clear'}
          accent={overview.pending_approvals > 0 ? 'blue' : 'emerald'}
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 mb-5">
        <div className="ops-card p-4 lg:col-span-2">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-slate-500" />
              <h2 className="text-sm font-semibold text-slate-900">Response Latency &amp; Error Trend</h2>
            </div>
            <span className="text-[11px] text-slate-500 font-mono-num">Last {overview.latency_series.length} windows</span>
          </div>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={overview.latency_series} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="latGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#0369a1" stopOpacity={0.18} />
                    <stop offset="95%" stopColor="#0369a1" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} unit="ms" width={54} />
                <Tooltip
                  contentStyle={{ borderRadius: 8, border: '1px solid #cbd5e1', fontSize: 12 }}
                  formatter={(value: number, name: string) => [
                    name === 'avg_latency_ms' ? `${value} ms` : `${value}%`,
                    name === 'avg_latency_ms' ? 'Avg Latency' : 'Error Rate',
                  ]}
                />
                <Area type="monotone" dataKey="avg_latency_ms" stroke="#0369a1" strokeWidth={2} fill="url(#latGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="ops-card p-4">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Bot className="w-4 h-4 text-slate-500" />
              <h2 className="text-sm font-semibold text-slate-900">Traffic Classification</h2>
            </div>
            <button onClick={() => onNavigate('threats')} className="text-[11px] font-medium text-sky-700 hover:underline cursor-pointer">
              Inspect
            </button>
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={botData} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 0 }}>
                <XAxis type="number" hide />
                <YAxis type="category" dataKey="name" tick={{ fontSize: 11, fill: '#334155' }} width={92} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ borderRadius: 8, border: '1px solid #cbd5e1', fontSize: 12 }} />
                <Bar dataKey="count" radius={[0, 4, 4, 0]} barSize={20}>
                  {botData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <p className="mt-2 text-xs text-slate-500 leading-relaxed">
            Legitimate crawlers &amp; webhooks are explicitly preserved from automated blocking rules.
          </p>
        </div>
      </div>

      {/* Bottom Split: Active Incidents & Predictive SLA Warnings */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="ops-card overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-slate-500" />
              <h2 className="text-sm font-semibold text-slate-900">Active Incidents</h2>
            </div>
            <button onClick={() => onNavigate('incidents')} className="text-xs font-medium text-sky-700 hover:underline cursor-pointer">
              Open queue ({incidents.length})
            </button>
          </div>
          <div className="divide-y divide-slate-100">
            {activeIncidents.length === 0 ? (
              <div className="p-6 text-center text-sm text-slate-500 flex items-center justify-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                No active incidents. All systems operating normally.
              </div>
            ) : (
              activeIncidents.map((inc) => (
                <button
                  key={inc.id}
                  onClick={() => onNavigate('incidents')}
                  className="w-full text-left px-4 py-3 hover:bg-slate-50 transition-colors flex items-start justify-between gap-3 cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <Badge label={inc.severity.toUpperCase()} tone={severityTone(inc.severity)} />
                      <Badge label={inc.category} tone="slate" />
                    </div>
                    <div className="text-sm font-medium text-slate-900 truncate">{inc.title}</div>
                    <div className="text-xs text-slate-500 mt-0.5 flex items-center gap-2">
                      <Clock className="w-3 h-3" /> {formatTimeAgo(inc.detected_at)}
                      <span>· MTTD {inc.mttd_seconds}s</span>
                    </div>
                  </div>
                  <span className="text-[11px] font-medium text-slate-500 shrink-0">{inc.status}</span>
                </button>
              ))
            )}
          </div>
        </div>

        <div className="ops-card overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-slate-500" />
              <h2 className="text-sm font-semibold text-slate-900">Predictive Failure Forecasts</h2>
            </div>
            <span className="text-[11px] text-slate-500">Slope &amp; Z-score drift</span>
          </div>
          <div className="divide-y divide-slate-100">
            {overview.predictive_forecasts.map((f) => (
              <div key={f.endpoint_id} className="px-4 py-3 flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium text-slate-900">{f.endpoint_name}</span>
                    <Badge
                      label={f.trend.replace(/_/g, ' ')}
                      tone={f.risk_score >= 70 ? 'red' : f.risk_score >= 40 ? 'amber' : 'emerald'}
                    />
                  </div>
                  <div className="text-xs text-slate-500 mt-1">{f.recommendation}</div>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-sm font-semibold font-mono-num text-slate-900">{f.risk_score}</div>
                  <div className="text-[11px] text-slate-500 font-mono-num">
                    {f.slope_ms_per_sample >= 0 ? '+' : ''}
                    {f.slope_ms_per_sample} ms/chk
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
