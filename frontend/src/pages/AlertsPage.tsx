import React, { useEffect, useState } from 'react';
import { Bell, Plus, Send, Trash2 } from 'lucide-react';
import { Badge, KpiTile, SectionHeader, formatTimeAgo, severityTone } from '../components/ui';
import { api } from '../lib/api';
import type { AlertChannelItem, AlertDeliveryItem, AlertRuleItem, AlertStats } from '../types/api';

interface Props {
  isAuthenticated: boolean;
  onRequireAuth: () => void;
}

export function AlertsPage({ isAuthenticated, onRequireAuth }: Props) {
  const [channels, setChannels] = useState<AlertChannelItem[]>([]);
  const [rules, setRules] = useState<AlertRuleItem[]>([]);
  const [deliveries, setDeliveries] = useState<AlertDeliveryItem[]>([]);
  const [stats, setStats] = useState<AlertStats | null>(null);
  const [notice, setNotice] = useState<{ tone: 'emerald' | 'red'; text: string } | null>(null);

  const [showAddChannel, setShowAddChannel] = useState(false);
  const [chName, setChName] = useState('');
  const [chType, setChType] = useState<'slack' | 'discord' | 'webhook' | 'email_log'>('slack');
  const [chTarget, setChTarget] = useState('https://hooks.slack.com/services/DEMO/TEAM/CHANNEL');
  const [chSeverity, setChSeverity] = useState<'low' | 'medium' | 'high' | 'critical'>('high');

  const [showAddRule, setShowAddRule] = useState(false);
  const [ruleName, setRuleName] = useState('');
  const [ruleEvent, setRuleEvent] = useState('endpoint_down');
  const [ruleCooldown, setRuleCooldown] = useState(300);
  const [ruleEscalate, setRuleEscalate] = useState(15);

  async function loadAll() {
    try {
      const [c, r, d, s] = await Promise.all([
        api.alertChannels(),
        api.alertRules(),
        api.alertDeliveries(),
        api.alertStats(),
      ]);
      setChannels(c);
      setRules(r);
      setDeliveries(d);
      setStats(s);
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Failed to load alerting data' });
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function handleAddChannel(e: React.FormEvent) {
    e.preventDefault();
    if (!isAuthenticated) return onRequireAuth();
    setNotice(null);
    try {
      await api.createAlertChannel({ name: chName, channel_type: chType, target: chTarget, min_severity: chSeverity });
      setChName('');
      setShowAddChannel(false);
      setNotice({ tone: 'emerald', text: 'Notification channel created (target encrypted at rest with Fernet).' });
      loadAll();
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Channel creation failed' });
    }
  }

  async function handleTestChannel(id: string) {
    setNotice(null);
    try {
      const res = await api.testAlertChannel(id);
      setNotice({
        tone: res.status === 'failed' ? 'red' : 'emerald',
        text: `Test notification ${res.status.toUpperCase()} (${res.http_status ?? 'no HTTP'}): ${res.error_message || 'Delivered successfully'}`,
      });
      loadAll();
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Test failed' });
    }
  }

  async function handleAddRule(e: React.FormEvent) {
    e.preventDefault();
    if (!isAuthenticated) return onRequireAuth();
    setNotice(null);
    try {
      await api.createAlertRule({
        name: ruleName,
        event_type: ruleEvent,
        min_severity: 'high',
        cooldown_seconds: Number(ruleCooldown),
        escalate_after_minutes: Number(ruleEscalate),
        channel_ids: channels.map((c) => c.id),
      });
      setRuleName('');
      setShowAddRule(false);
      setNotice({ tone: 'emerald', text: 'Alert rule created with deduplication & escalation policy.' });
      loadAll();
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Rule creation failed' });
    }
  }

  async function handleToggleRule(rule: AlertRuleItem) {
    if (!isAuthenticated) return onRequireAuth();
    try {
      await api.updateAlertRule(rule.id, { is_enabled: !rule.is_enabled });
      loadAll();
    } catch (err) {
      setNotice({ tone: 'red', text: err instanceof Error ? err.message : 'Rule update failed' });
    }
  }

  return (
    <div>
      <SectionHeader
        title="Real-Time Alerting & Notifications"
        subtitle="Encrypted Slack, Discord, Webhook & Email channels with deduplication cooldowns and escalation tiers."
        actions={
          <>
            <button
              id="btn-add-alert-channel"
              onClick={() => (isAuthenticated ? setShowAddChannel((v) => !v) : onRequireAuth())}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> Add channel
            </button>
            <button
              id="btn-add-alert-rule"
              onClick={() => (isAuthenticated ? setShowAddRule((v) => !v) : onRequireAuth())}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              <Bell className="w-3.5 h-3.5" /> Add rule
            </button>
          </>
        }
      />

      {notice ? (
        <div className={`mb-4 px-3.5 py-2.5 rounded-md border text-xs ${notice.tone === 'emerald' ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-red-50 border-red-200 text-red-800'}`}>
          {notice.text}
        </div>
      ) : null}

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5 mb-5">
        <KpiTile label="Sent / Simulated" value={stats?.sent ?? 0} accent="emerald" />
        <KpiTile label="Suppressed (Dedup)" value={stats?.suppressed ?? 0} subtext="Prevented alert fatigue" accent="blue" />
        <KpiTile label="Escalated (L2+)" value={stats?.escalated ?? 0} accent="amber" />
        <KpiTile label="Failed" value={stats?.failed ?? 0} accent={(stats?.failed ?? 0) > 0 ? 'red' : 'default'} />
        <KpiTile label="Active Rules" value={rules.filter((r) => r.is_enabled).length} subtext={`${channels.length} channels`} />
      </div>

      {showAddChannel ? (
        <form onSubmit={handleAddChannel} className="ops-card p-4 mb-5 grid grid-cols-1 md:grid-cols-4 gap-3">
          <input required value={chName} onChange={(e) => setChName(e.target.value)} placeholder="Channel name" className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md" />
          <select value={chType} onChange={(e) => setChType(e.target.value as 'slack' | 'discord' | 'webhook' | 'email_log')} className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
            <option value="slack">Slack Webhook</option>
            <option value="discord">Discord Webhook</option>
            <option value="webhook">Generic HTTPS Webhook</option>
            <option value="email_log">Email Dispatch Log</option>
          </select>
          <input required value={chTarget} onChange={(e) => setChTarget(e.target.value)} placeholder="https://... or email" className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md font-mono-num" />
          <div className="flex gap-2">
            <select value={chSeverity} onChange={(e) => setChSeverity(e.target.value as 'low' | 'medium' | 'high' | 'critical')} className="px-2 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
              <option value="medium">Medium+</option>
              <option value="high">High+</option>
              <option value="critical">Critical</option>
            </select>
            <button type="submit" className="px-3 py-1.5 text-xs font-medium rounded-md bg-sky-700 text-white hover:bg-sky-800 cursor-pointer">Save</button>
          </div>
        </form>
      ) : null}

      {showAddRule ? (
        <form onSubmit={handleAddRule} className="ops-card p-4 mb-5 grid grid-cols-1 md:grid-cols-5 gap-3">
          <input required value={ruleName} onChange={(e) => setRuleName(e.target.value)} placeholder="Rule name" className="md:col-span-2 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md" />
          <select value={ruleEvent} onChange={(e) => setRuleEvent(e.target.value)} className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
            <option value="endpoint_down">endpoint_down</option>
            <option value="incident_created">incident_created</option>
            <option value="threat_alert">threat_alert</option>
            <option value="bot_attack">bot_attack</option>
            <option value="db_anomaly">db_anomaly</option>
          </select>
          <input type="number" min={15} value={ruleCooldown} onChange={(e) => setRuleCooldown(Number(e.target.value))} placeholder="Cooldown (s)" className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md font-mono-num" />
          <div className="flex gap-2">
            <input type="number" min={1} value={ruleEscalate} onChange={(e) => setRuleEscalate(Number(e.target.value))} placeholder="Esc (m)" className="w-20 px-2 py-1.5 text-xs border border-slate-300 rounded-md font-mono-num" />
            <button type="submit" className="px-3 py-1.5 text-xs font-medium rounded-md bg-sky-700 text-white hover:bg-sky-800 cursor-pointer">Create</button>
          </div>
        </form>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-5">
        <div className="ops-card overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 text-sm font-semibold text-slate-900">Notification Channels ({channels.length})</div>
          <div className="divide-y divide-slate-100">
            {channels.map((ch) => (
              <div key={ch.id} className="px-4 py-3 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-slate-900">{ch.name}</span>
                    <Badge label={ch.channel_type} tone="blue" />
                    <Badge label={`${ch.min_severity}+`} tone={severityTone(ch.min_severity)} />
                  </div>
                  <div className="text-[11px] font-mono-num text-slate-500 mt-0.5 truncate">{ch.target_preview}</div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    onClick={() => handleTestChannel(ch.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                  >
                    <Send className="w-3 h-3" /> Test
                  </button>
                  {isAuthenticated ? (
                    <button onClick={() => api.deleteAlertChannel(ch.id).then(loadAll)} className="p-1 text-slate-400 hover:text-red-600 cursor-pointer">
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  ) : null}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="ops-card overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 text-sm font-semibold text-slate-900">Escalation &amp; Dedup Rules ({rules.length})</div>
          <div className="divide-y divide-slate-100">
            {rules.map((r) => (
              <div key={r.id} className="px-4 py-3 flex items-center justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-slate-900">{r.name}</span>
                    <Badge label={r.event_type} tone="slate" />
                  </div>
                  <div className="text-[11px] text-slate-500 font-mono-num mt-0.5">
                    Cooldown {r.cooldown_seconds}s · Escalate after {r.escalate_after_minutes}m · Min {r.min_severity}
                  </div>
                </div>
                <button
                  onClick={() => handleToggleRule(r)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded border cursor-pointer ${r.is_enabled ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : 'bg-slate-100 text-slate-500 border-slate-200'}`}
                >
                  {r.is_enabled ? 'Enabled' : 'Paused'}
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Delivery Log */}
      <div className="ops-card overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 text-sm font-semibold text-slate-900">Alert Delivery History</div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                <th className="px-4 py-2 font-medium">Channel</th>
                <th className="px-4 py-2 font-medium">Title</th>
                <th className="px-4 py-2 font-medium">Status</th>
                <th className="px-4 py-2 font-medium">Esc</th>
                <th className="px-4 py-2 font-medium text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {deliveries.map((d) => (
                <tr key={d.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-2.5 font-medium text-slate-900 whitespace-nowrap">{d.channel_name}</td>
                  <td className="px-4 py-2.5">
                    <div className="text-slate-800">{d.title}</div>
                    {d.error_message ? <div className="text-[11px] text-slate-500">{d.error_message}</div> : null}
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge
                      label={d.status}
                      tone={d.status === 'sent' || d.status === 'simulated' ? 'emerald' : d.status === 'suppressed' ? 'blue' : 'red'}
                    />
                  </td>
                  <td className="px-4 py-2.5 font-mono-num">L{d.escalation_level}</td>
                  <td className="px-4 py-2.5 text-slate-500 text-right whitespace-nowrap">{formatTimeAgo(d.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
