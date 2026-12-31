import React, { useState } from 'react';
import { Bot, ShieldAlert, Zap } from 'lucide-react';
import { Badge, SectionHeader, botClassMeta, formatTimeAgo, severityTone } from '../components/ui';
import { api } from '../lib/api';
import type { ThreatAlert, ThreatRule, TrafficEvent } from '../types/api';

interface Props {
  traffic: TrafficEvent[];
  alerts: ThreatAlert[];
  rules: ThreatRule[];
  onRefresh: () => void;
}

export function BotAndThreatsPage({ traffic, alerts, rules, onRefresh }: Props) {
  const [filter, setFilter] = useState<string>('all');
  const [simStatus, setSimStatus] = useState<string | null>(null);
  const [testPath, setTestPath] = useState('/v1/orders?id=1 UNION SELECT password FROM users--');
  const [testUa, setTestUa] = useState('sqlmap/1.8.4');
  const [testRpm, setTestRpm] = useState(145);
  const [testResult, setTestResult] = useState<string | null>(null);

  const visibleTraffic = filter === 'all' ? traffic : traffic.filter((t) => t.bot_class === filter);

  async function runSim(scenario: 'sqli_attack' | 'credential_stuffing' | 'legit_crawler' | 'db_mass_export') {
    setSimStatus(`Running ${scenario}…`);
    try {
      await api.simulate(scenario);
      setSimStatus(`Scenario '${scenario}' ingested and classified.`);
      onRefresh();
    } catch (err) {
      setSimStatus(err instanceof Error ? err.message : 'Simulation failed');
    }
  }

  async function handleInspect(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await api.ingestTelemetry({
        path: testPath,
        method: 'GET',
        status_code: 403,
        source_ip: '198.51.100.200',
        user_agent: testUa,
        requests_per_min: Number(testRpm),
        unique_paths_per_min: 14,
        auth_fail_ratio: 0.45,
        avg_interval_ms: testRpm > 120 ? 80 : 900,
      });
      const b = res.bot as { bot_class?: string; bot_risk_score?: number; ml_anomaly_score?: number };
      const t = res.threat as { threat_score?: number; severity?: string; labels?: string[] };
      setTestResult(
        `Classified: ${b.bot_class} (bot risk ${b.bot_risk_score}/100, ML anomaly ${b.ml_anomaly_score}) · Threat: ${t.threat_score}/100 (${t.severity}) [${(t.labels || []).join(', ') || 'none'}]`
      );
      onRefresh();
    } catch (err) {
      setTestResult(err instanceof Error ? err.message : 'Inspection error');
    }
  }

  return (
    <div>
      <SectionHeader
        title="Bot Intelligence & Threat Detection"
        subtitle="Hybrid IsolationForest ML + behavioral bot classifier paired with OWASP API security rules."
      />

      {/* Interactive Scenario Simulator */}
      <div className="ops-card p-4 mb-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            <Zap className="w-4 h-4 text-sky-700" />
            <h2 className="text-sm font-semibold text-slate-900">Attack &amp; Traffic Scenario Simulator</h2>
          </div>
          {simStatus ? <span className="text-xs text-sky-700 font-medium">{simStatus}</span> : null}
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => runSim('sqli_attack')} className="px-3 py-1.5 text-xs font-medium rounded-md border border-red-200 bg-red-50 text-red-800 hover:bg-red-100 cursor-pointer">
            Simulate SQL Injection
          </button>
          <button onClick={() => runSim('credential_stuffing')} className="px-3 py-1.5 text-xs font-medium rounded-md border border-amber-200 bg-amber-50 text-amber-800 hover:bg-amber-100 cursor-pointer">
            Simulate Credential Stuffing Bot
          </button>
          <button onClick={() => runSim('legit_crawler')} className="px-3 py-1.5 text-xs font-medium rounded-md border border-sky-200 bg-sky-50 text-sky-800 hover:bg-sky-100 cursor-pointer">
            Simulate Legitimate Googlebot
          </button>
          <button onClick={() => runSim('db_mass_export')} className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 cursor-pointer">
            Simulate DB Mass Export
          </button>
        </div>
      </div>

      {/* Live Payload & Bot Inspector */}
      <form onSubmit={handleInspect} className="ops-card p-4 mb-5">
        <div className="text-sm font-semibold text-slate-900 mb-2.5 flex items-center gap-2">
          <Bot className="w-4 h-4 text-slate-500" /> Live Request Classifier Sandbox
        </div>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
          <input
            value={testPath}
            onChange={(e) => setTestPath(e.target.value)}
            placeholder="/v1/endpoint?param=..."
            className="md:col-span-5 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md font-mono-num"
          />
          <input
            value={testUa}
            onChange={(e) => setTestUa(e.target.value)}
            placeholder="User-Agent"
            className="md:col-span-3 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md font-mono-num"
          />
          <input
            type="number"
            min={1}
            value={testRpm}
            onChange={(e) => setTestRpm(Number(e.target.value))}
            className="md:col-span-2 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md font-mono-num"
            placeholder="req/min"
          />
          <button type="submit" className="md:col-span-2 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer">
            Analyze Request
          </button>
        </div>
        {testResult ? (
          <div className="mt-2.5 px-3 py-2 rounded bg-slate-50 border border-slate-200 text-xs font-mono-num text-slate-800">
            {testResult}
          </div>
        ) : null}
      </form>

      {/* Traffic Table */}
      <div className="ops-card overflow-hidden mb-5">
        <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900">Classified Traffic Telemetry ({visibleTraffic.length})</h2>
          <div className="flex flex-wrap gap-1.5">
            {['all', 'legitimate_human', 'legitimate_automation', 'suspicious_bot', 'malicious_bot'].map((cls) => (
              <button
                key={cls}
                onClick={() => setFilter(cls)}
                className={`px-2.5 py-1 text-[11px] font-medium rounded-md border cursor-pointer ${
                  filter === cls ? 'bg-slate-900 text-white border-slate-900' : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
                }`}
              >
                {cls === 'all' ? 'All' : botClassMeta(cls).label}
              </button>
            ))}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                <th className="px-3 py-2 font-medium">Source IP / UA</th>
                <th className="px-3 py-2 font-medium">Request Path</th>
                <th className="px-3 py-2 font-medium">Class</th>
                <th className="px-3 py-2 font-medium">B / T Score</th>
                <th className="px-3 py-2 font-medium">Signals</th>
                <th className="px-3 py-2 font-medium text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {visibleTraffic.slice(0, 20).map((t) => {
                const meta = botClassMeta(t.bot_class);
                return (
                  <tr key={t.id} className="hover:bg-slate-50/70">
                    <td className="px-3 py-2.5">
                      <div className="font-mono-num font-medium text-slate-900">{t.source_ip}</div>
                      <div className="text-[11px] text-slate-500 truncate max-w-[140px]">{t.user_agent || '—'}</div>
                    </td>
                    <td className="px-3 py-2.5 font-mono-num text-slate-700 truncate max-w-[165px]">
                      {t.method} {t.path}
                    </td>
                    <td className="px-3 py-2.5">
                      <Badge label={meta.label} tone={meta.tone} />
                    </td>
                    <td className="px-3 py-2.5 font-mono-num whitespace-nowrap">
                      <span className={t.bot_risk_score >= 65 ? 'text-red-700 font-semibold' : 'text-slate-700'}>
                        {t.bot_risk_score}
                      </span>
                      <span className="mx-1 text-slate-300">/</span>
                      <span className={t.threat_score >= 65 ? 'text-red-700 font-semibold' : 'text-slate-700'}>
                        {t.threat_score}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-[11px] text-slate-600 truncate max-w-[175px]">
                      {[...t.threat_labels, ...t.bot_signals].slice(0, 2).join(', ')}
                    </td>
                    <td className="px-3 py-2.5 text-slate-500 whitespace-nowrap text-right">{formatTimeAgo(t.recorded_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Security Alerts + Active Rule Registry */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="ops-card overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-slate-500" />
            <h2 className="text-sm font-semibold text-slate-900">Threat Alerts ({alerts.length})</h2>
          </div>
          <div className="divide-y divide-slate-100 max-h-80 overflow-y-auto">
            {alerts.map((a) => (
              <div key={a.id} className="px-4 py-2.5 flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-1.5 mb-0.5">
                    <Badge label={a.severity.toUpperCase()} tone={severityTone(a.severity)} />
                    <span className="text-[11px] font-mono-num text-slate-500">{a.rule_id}</span>
                    {a.cwe ? <span className="text-[11px] text-slate-400">{a.cwe}</span> : null}
                  </div>
                  <div className="text-xs font-medium text-slate-900">{a.title}</div>
                  <div className="text-[11px] text-slate-500 font-mono-num truncate max-w-md">{a.source_ip} → {a.target}</div>
                </div>
                <span className="text-xs font-mono-num font-semibold text-slate-700">{a.threat_score}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="ops-card overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">OWASP Detection Rules ({rules.length})</h2>
          </div>
          <div className="divide-y divide-slate-100 max-h-80 overflow-y-auto">
            {rules.map((r) => (
              <div key={r.rule_id} className="px-4 py-2.5 flex items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-medium text-slate-900">{r.title}</div>
                  <div className="text-[11px] text-slate-500 font-mono-num">{r.rule_id} · {r.cwe} · {r.owasp}</div>
                </div>
                <Badge label={r.severity} tone={severityTone(r.severity)} />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
