import { useEffect, useState } from 'react';
import { Download, Printer } from 'lucide-react';
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Badge, KpiTile, SectionHeader } from '../components/ui';
import { api } from '../lib/api';
import type { ReliabilityReport } from '../types/api';

export function ReportsPage() {
  const [days, setDays] = useState<number>(30);
  const [report, setReport] = useState<ReliabilityReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.reliabilityReport(days).then(setReport).catch((err) => setError(err instanceof Error ? err.message : 'Failed to load report'));
  }, [days]);

  return (
    <div>
      <SectionHeader
        title="Historical Reliability Reports"
        subtitle="SLA/SLO compliance, error-budget tracking, uptime heatmaps, MTTD/MTTR trends, and executive exports."
        actions={
          <div className="flex items-center gap-2 shrink-0 whitespace-nowrap">
            <select
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
              className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-700"
            >
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
              <option value={90}>Last 90 days</option>
            </select>
            <a
              id="btn-export-csv"
              href={`/api/v1/reports/reliability/export.csv?days=${days}`}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" /> Export CSV
            </a>
            <a
              id="btn-export-html"
              href={`/api/v1/reports/reliability/export.html?days=${days}`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
            >
              <Printer className="w-3.5 h-3.5" /> Printable / PDF
            </a>
          </div>
        }
      />

      {error ? <div className="mb-4 p-3 rounded bg-red-50 border border-red-200 text-xs text-red-800">{error}</div> : null}

      {!report ? (
        <div className="ops-card p-10 text-center text-sm text-slate-500">Generating reliability report…</div>
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5 mb-5">
            <KpiTile label="Fleet Uptime" value={`${report.summary.fleet_uptime_pct}%`} accent={report.summary.fleet_uptime_pct >= 99.5 ? 'emerald' : 'amber'} />
            <KpiTile
              label="SLO Compliant"
              value={`${report.summary.slo_compliant_services} / ${report.summary.total_services}`}
              subtext={`${report.summary.slo_breaching_services} breaching`}
              accent={report.summary.slo_breaching_services > 0 ? 'red' : 'emerald'}
            />
            <KpiTile label="Avg MTTD" value={`${report.summary.avg_mttd_seconds}s`} subtext="Mean time to detect" accent="blue" />
            <KpiTile label="Avg MTTR" value={`${report.summary.avg_mttr_seconds}s`} subtext={`${report.summary.total_incidents} incidents total`} />
          </div>

          {/* 30-day Uptime Heatmap */}
          <div className="ops-card p-4 mb-5">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <h2 className="text-sm font-semibold text-slate-900">{report.window_days}-Day Service Uptime Heatmap</h2>
              <div className="flex items-center gap-3 text-[11px] text-slate-500">
                <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" /> ≥99.9%</span>
                <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-sm bg-amber-400" /> 97.5–99.8%</span>
                <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-sm bg-red-500" /> &lt;97.5%</span>
              </div>
            </div>
            <div className="space-y-2.5">
              {report.heatmaps.map((hm) => (
                <div key={hm.endpoint_id} className="grid grid-cols-1 md:grid-cols-12 gap-2 items-center">
                  <div className="md:col-span-3 flex items-center justify-between md:justify-start gap-2">
                    <span className="text-xs font-medium text-slate-900 truncate">{hm.name}</span>
                    <span className="text-[11px] font-mono-num text-slate-500">{hm.uptime_pct.toFixed(2)}%</span>
                  </div>
                  <div className="md:col-span-9 flex gap-0.5 overflow-x-auto pb-0.5">
                    {hm.days.slice(-45).map((d) => (
                      <div
                        key={d.date}
                        title={`${hm.name} · ${d.date}: ${d.uptime_pct}% (${d.source})`}
                        className={`h-5 flex-1 min-w-[6px] rounded-[2px] ${
                          d.state === 'operational' ? 'bg-emerald-500' : d.state === 'degraded' ? 'bg-amber-400' : 'bg-red-500'
                        }`}
                      />
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* MTTR / MTTD Trends */}
          <div className="ops-card p-4 mb-5">
            <h2 className="text-sm font-semibold text-slate-900 mb-3">MTTD &amp; MTTR Reliability Trend</h2>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={report.reliability_trend} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                  <XAxis dataKey="period" tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} unit="s" />
                  <Tooltip contentStyle={{ borderRadius: 8, border: '1px solid #cbd5e1', fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Line type="monotone" dataKey="mttr_seconds" name="MTTR (s)" stroke="#0369a1" strokeWidth={2} dot={{ r: 3 }} />
                  <Line type="monotone" dataKey="mttd_seconds" name="MTTD (s)" stroke="#059669" strokeWidth={2} dot={{ r: 3 }} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* SLA / SLO Compliance Table */}
          <div className="ops-card overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 text-sm font-semibold text-slate-900">SLA / SLO Error Budget Compliance</div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                    <th className="px-4 py-2 font-medium">Service</th>
                    <th className="px-4 py-2 font-medium">SLO Target</th>
                    <th className="px-4 py-2 font-medium">Actual</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                    <th className="px-4 py-2 font-medium">Error Budget Used</th>
                    <th className="px-4 py-2 font-medium text-right">Avg Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {report.sla_summary.map((row) => (
                    <tr key={row.endpoint_id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-2.5 font-medium text-slate-900">{row.name} <span className="text-slate-400 font-normal">({row.service_group})</span></td>
                      <td className="px-4 py-2.5 font-mono-num">{row.slo_target_pct}%</td>
                      <td className="px-4 py-2.5 font-mono-num">{row.actual_uptime_pct.toFixed(2)}%</td>
                      <td className="px-4 py-2.5"><Badge label={row.compliant ? 'PASS' : 'BREACH'} tone={row.compliant ? 'emerald' : 'red'} /></td>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          <div className="w-24 h-2 bg-slate-100 rounded-full overflow-hidden">
                            <div
                              className={`h-full ${row.error_budget_used_pct >= 90 ? 'bg-red-500' : row.error_budget_used_pct >= 50 ? 'bg-amber-400' : 'bg-emerald-500'}`}
                              style={{ width: `${Math.min(100, row.error_budget_used_pct)}%` }}
                            />
                          </div>
                          <span className="font-mono-num text-[11px]">{row.error_budget_used_pct}%</span>
                        </div>
                      </td>
                      <td className="px-4 py-2.5 font-mono-num text-right">{row.avg_latency_ms} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
