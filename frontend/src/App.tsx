import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Database,
  LayoutDashboard,
  LogIn,
  LogOut,
  Server,
  Shield,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import { api, getStoredToken, setStoredToken } from './lib/api';
import { AgentsAndPolicyPage } from './pages/AgentsAndPolicyPage';
import { BotAndThreatsPage } from './pages/BotAndThreatsPage';
import { DatabaseSecurityPage } from './pages/DatabaseSecurityPage';
import { EndpointsPage } from './pages/EndpointsPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { OverviewPage } from './pages/OverviewPage';
import type {
  AgentRun,
  ApiEndpoint,
  AuditLogItem,
  DashboardOverview,
  DbPosture,
  DbSecurityEvent,
  Incident,
  MitigationAction,
  ThreatAlert,
  ThreatRule,
  TrafficEvent,
  User,
} from './types/api';

type Tab = 'overview' | 'endpoints' | 'threats' | 'incidents' | 'agents' | 'database';

const NAV: Array<{ id: Tab; label: string; icon: React.ElementType }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'endpoints', label: 'API Registry', icon: Server },
  { id: 'threats', label: 'Bots & Threats', icon: Bot },
  { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
  { id: 'agents', label: 'AI Agents & Policy', icon: Sparkles },
  { id: 'database', label: 'DB Security', icon: Database },
];

export default function App() {
  const [tab, setTab] = useState<Tab>('overview');
  const [user, setUser] = useState<User | null>(null);
  const [showAuthModal, setShowAuthModal] = useState(false);
  const [email, setEmail] = useState('admin@pulseops.dev');
  const [password, setPassword] = useState('PulseOps!Admin2026');
  const [authError, setAuthError] = useState<string | null>(null);

  const [health, setHealth] = useState<{ status: string; database: { dialect: string }; cache: { backend: string }; ai_provider: string } | null>(null);
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [endpoints, setEndpoints] = useState<ApiEndpoint[]>([]);
  const [traffic, setTraffic] = useState<TrafficEvent[]>([]);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [rules, setRules] = useState<ThreatRule[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [agentRuns, setAgentRuns] = useState<AgentRun[]>([]);
  const [mitigations, setMitigations] = useState<MitigationAction[]>([]);
  const [dbPosture, setDbPosture] = useState<DbPosture | null>(null);
  const [dbEvents, setDbEvents] = useState<DbSecurityEvent[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      const [h, ov, ep, tr, al, rl, inc, ar, mit, post, dbe, aud] = await Promise.all([
        api.health(),
        api.overview(),
        api.endpoints(),
        api.traffic(),
        api.threatAlerts(),
        api.threatRules(),
        api.incidents(),
        api.agentRuns(),
        api.mitigations(),
        api.dbPosture(),
        api.dbEvents(),
        api.auditLogs(),
      ]);
      setHealth(h);
      setOverview(ov);
      setEndpoints(ep);
      setTraffic(tr);
      setAlerts(al);
      setRules(rl);
      setIncidents(inc);
      setAgentRuns(ar);
      setMitigations(mit);
      setDbPosture(post);
      setDbEvents(dbe);
      setAuditLogs(aud);
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to reach PulseOps AI backend API');
    }
  }, []);

  useEffect(() => {
    refreshAll();
    if (getStoredToken()) {
      api.me().then(setUser).catch(() => setStoredToken(null));
    }
    const timer = setInterval(refreshAll, 20000);
    return () => clearInterval(timer);
  }, [refreshAll]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    try {
      const res = await api.login(email, password);
      setStoredToken(res.access_token);
      setUser(res.user);
      setShowAuthModal(false);
      refreshAll();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign-in failed');
    }
  }

  function handleLogout() {
    setStoredToken(null);
    setUser(null);
  }

  const pendingApprovals = mitigations.filter((m) => m.status === 'pending_approval').length;

  return (
    <div className="min-h-screen flex bg-[#F6F8FA] text-[#0F172A]">
      {/* Left Navigation Rail */}
      <aside className="hidden md:flex md:w-60 md:sticky md:top-0 md:h-screen shrink-0 bg-[#0F172A] text-slate-200 flex-col border-r border-slate-800">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-sky-600/20 border border-sky-500/30 flex items-center justify-center text-sky-400">
            <Shield className="w-4.5 h-4.5" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">PulseOps AI</div>
            <div className="text-[10px] uppercase tracking-widest text-slate-400">Day 04 · SecOps</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                id={`nav-${item.id}`}
                onClick={() => setTab(item.id)}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  active ? 'bg-slate-800 text-white' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4" />
                  {item.label}
                </span>
                {item.id === 'agents' && pendingApprovals > 0 ? (
                  <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono-num bg-sky-600 text-white">
                    {pendingApprovals}
                  </span>
                ) : null}
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-800 space-y-2 text-[11px]">
          <div className="px-2.5 py-2 rounded-md bg-slate-800/70 text-slate-300 space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">DB</span>
              <span className="font-mono-num text-emerald-400">{health?.database.dialect || '—'}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Cache</span>
              <span className="font-mono-num text-sky-400">{health?.cache.backend || '—'}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">AI Engine</span>
              <span className="font-mono-num text-slate-200">{health?.ai_provider === 'gemini' ? 'Gemini' : 'Deterministic'}</span>
            </div>
          </div>

          {user ? (
            <div className="px-2.5 py-2 rounded-md bg-slate-800/50 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-medium text-white truncate">{user.full_name}</div>
                <div className="text-[10px] uppercase text-sky-400">{user.role}</div>
              </div>
              <button onClick={handleLogout} title="Sign out" className="p-1 text-slate-400 hover:text-white cursor-pointer">
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </div>
          ) : (
            <button
              id="btn-open-login"
              onClick={() => setShowAuthModal(true)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-sky-700 hover:bg-sky-600 text-white text-xs font-medium cursor-pointer"
            >
              <LogIn className="w-3.5 h-3.5" /> Sign in (RBAC)
            </button>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Mobile/Context Header */}
        <header className="h-12 bg-white border-b border-slate-200 px-4 lg:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs text-slate-600">
            <Activity className="w-3.5 h-3.5 text-emerald-600" />
            <span className="font-medium text-slate-900">PulseOps AI Workbench</span>
            <span className="hidden sm:inline text-slate-300">|</span>
            <span className="hidden sm:inline text-slate-500">Monitor · Protect · Detect · Investigate · Respond</span>
          </div>
          <div className="flex items-center gap-2">
            <select
              className="md:hidden text-xs border border-slate-300 rounded px-2 py-1 bg-white"
              value={tab}
              onChange={(e) => setTab(e.target.value as Tab)}
            >
              {NAV.map((n) => (
                <option key={n.id} value={n.id}>{n.label}</option>
              ))}
            </select>
            {user ? (
              <span className="hidden sm:inline text-[11px] font-mono-num text-slate-600">{user.email} ({user.role})</span>
            ) : (
              <button onClick={() => setShowAuthModal(true)} className="md:hidden text-xs font-medium text-sky-700 cursor-pointer">
                Sign in
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto">
          {loadError ? (
            <div className="mb-4 p-3 rounded-md bg-red-50 border border-red-200 text-xs text-red-800" role="alert">
              Backend connection error: {loadError}
            </div>
          ) : null}

          {tab === 'overview' && (
            <OverviewPage overview={overview} incidents={incidents} onNavigate={(t) => setTab(t as Tab)} onRefresh={refreshAll} />
          )}
          {tab === 'endpoints' && (
            <EndpointsPage endpoints={endpoints} isAuthenticated={!!user} onRequireAuth={() => setShowAuthModal(true)} onRefresh={refreshAll} />
          )}
          {tab === 'threats' && (
            <BotAndThreatsPage traffic={traffic} alerts={alerts} rules={rules} onRefresh={refreshAll} />
          )}
          {tab === 'incidents' && (
            <IncidentsPage incidents={incidents} onRefresh={refreshAll} onInvestigated={() => setTab('agents')} />
          )}
          {tab === 'agents' && (
            <AgentsAndPolicyPage runs={agentRuns} mitigations={mitigations} isAuthenticated={!!user} onRequireAuth={() => setShowAuthModal(true)} onRefresh={refreshAll} />
          )}
          {tab === 'database' && (
            <DatabaseSecurityPage posture={dbPosture} events={dbEvents} auditLogs={auditLogs} onRefresh={refreshAll} />
          )}
        </main>
      </div>

      {/* Auth Modal */}
      {showAuthModal ? (
        <div className="fixed inset-0 z-50 bg-slate-950/45 flex items-center justify-center p-4">
          <div className="w-full max-w-sm bg-white rounded-xl border border-slate-200 shadow-xl p-5">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-base font-semibold text-slate-900">Sign in to PulseOps AI</h2>
              <button onClick={() => setShowAuthModal(false)} className="text-slate-400 hover:text-slate-600 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs text-slate-500 mb-4">
              Privileged actions (registering endpoints, approving mitigations, revoking keys) require JWT RBAC authentication.
            </p>
            <form onSubmit={handleLogin} className="space-y-3">
              <div>
                <label className="block text-[11px] font-medium text-slate-600 mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-600 mb-1">Password</label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md"
                />
              </div>
              {authError ? <div className="text-xs text-red-600">{authError}</div> : null}
              <button type="submit" className="w-full py-2 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 cursor-pointer">
                Authenticate
              </button>
            </form>
            <div className="mt-3 pt-3 border-t border-slate-100 text-[11px] text-slate-500 font-mono-num">
              Demo Admin: admin@pulseops.dev / PulseOps!Admin2026
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
