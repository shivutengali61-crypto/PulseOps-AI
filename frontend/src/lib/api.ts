import type {
  AgentRun,
  ApiEndpoint,
  AuditLogItem,
  DashboardOverview,
  DbPosture,
  DbSecurityEvent,
  Incident,
  IncidentTimelineItem,
  MitigationAction,
  ThreatAlert,
  ThreatRule,
  TrafficEvent,
  User,
} from '../types/api';

const BASE = '/api/v1';
const TOKEN_KEY = 'pulseops_token';

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore storage errors
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${BASE}${path}`, { ...options, headers });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body?.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
    } catch {
      // ignore parse failure
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<{ status: string; database: { dialect: string; healthy: boolean }; cache: { backend: string; healthy: boolean }; ai_provider: string }>('/health'),
  login: (email: string, password: string) =>
    request<{ access_token: string; user: User }>('/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) }),
  register: (email: string, full_name: string, password: string) =>
    request<{ access_token: string; user: User }>('/auth/register', { method: 'POST', body: JSON.stringify({ email, full_name, password }) }),
  me: () => request<User>('/auth/me'),

  overview: () => request<DashboardOverview>('/dashboard/overview'),
  endpoints: () => request<ApiEndpoint[]>('/endpoints'),
  createEndpoint: (payload: Record<string, unknown>) =>
    request<ApiEndpoint>('/endpoints', { method: 'POST', body: JSON.stringify(payload) }),
  deleteEndpoint: (id: string) => request<{ deleted: boolean }>(`/endpoints/${id}`, { method: 'DELETE' }),
  probeEndpoint: (id: string) =>
    request<{ endpoint: ApiEndpoint; result: { is_success: boolean; status_code: number | null; latency_ms: number; error_type: string | null; error_message: string | null } }>(`/endpoints/${id}/probe`, { method: 'POST' }),

  traffic: (botClass?: string) => request<TrafficEvent[]>(`/traffic?limit=60${botClass ? `&bot_class=${encodeURIComponent(botClass)}` : ''}`),
  ingestTelemetry: (payload: Record<string, unknown>) =>
    request<{ request_id: string; bot: Record<string, unknown>; threat: Record<string, unknown>; alerts_created: number; incident_id: string | null }>('/telemetry/ingest', { method: 'POST', body: JSON.stringify(payload) }),
  threatAlerts: () => request<ThreatAlert[]>('/threats/alerts?limit=50'),
  threatRules: () => request<ThreatRule[]>('/threats/rules'),
  simulate: (scenario: 'sqli_attack' | 'credential_stuffing' | 'legit_crawler' | 'db_mass_export') =>
    request<Record<string, unknown>>('/simulator/run', { method: 'POST', body: JSON.stringify({ scenario }) }),

  incidents: () => request<Incident[]>('/incidents'),
  incidentDetail: (id: string) => request<{ incident: Incident; timeline: IncidentTimelineItem[]; agent_runs: AgentRun[] }>(`/incidents/${id}`),
  updateIncidentStatus: (id: string, status: string, note = '') =>
    request<Incident>(`/incidents/${id}/status`, { method: 'PATCH', body: JSON.stringify({ status, note }) }),
  investigateIncident: (id: string) => request<AgentRun>(`/incidents/${id}/investigate`, { method: 'POST' }),

  agentRuns: () => request<AgentRun[]>('/agents/runs?limit=20'),
  mitigations: () => request<MitigationAction[]>('/mitigations'),
  decideMitigation: (id: string, decision: 'approve' | 'reject' | 'rollback', note = '') =>
    request<MitigationAction>(`/mitigations/${id}/decide`, { method: 'POST', body: JSON.stringify({ decision, note }) }),

  dbPosture: () => request<DbPosture>('/security/database/posture'),
  dbEvents: () => request<DbSecurityEvent[]>('/security/database/events'),
  auditLogs: () => request<AuditLogItem[]>('/security/audit?limit=40'),
  verifyAudit: () => request<DbPosture['audit_chain']>('/security/audit/verify'),

  apiKeys: () => request<Array<{ id: string; name: string; key_prefix: string; role: string; is_revoked: boolean; created_at: string }>>('/api-keys'),
  createApiKey: (name: string, role: 'viewer' | 'analyst' | 'admin') =>
    request<{ api_key: { id: string; name: string; key_prefix: string; role: string }; plaintext_key: string }>('/api-keys', { method: 'POST', body: JSON.stringify({ name, role }) }),
  revokeApiKey: (id: string) => request<{ revoked: boolean }>(`/api-keys/${id}`, { method: 'DELETE' }),
};
