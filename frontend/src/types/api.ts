export interface User {
  id: string;
  email: string;
  full_name: string;
  role: 'viewer' | 'analyst' | 'admin' | string;
  auth_provider?: string;
  is_active: boolean;
  mfa_enabled: boolean;
  created_at: string;
}

export interface LinkedOAuthIdentity {
  id: string;
  provider: string;
  email: string;
  created_at: string;
}

export interface ApiEndpoint {
  id: string;
  name: string;
  service_group: string;
  url: string;
  method: string;
  expected_status: number;
  interval_seconds: number;
  timeout_seconds: number;
  slo_target_pct: number;
  latency_threshold_ms: number;
  is_active: boolean;
  status: 'healthy' | 'degraded' | 'down' | 'paused' | string;
  circuit_state: 'closed' | 'open' | 'half_open' | string;
  consecutive_failures: number;
  last_status_code: number | null;
  last_latency_ms: number | null;
  uptime_pct: number;
  last_checked_at: string | null;
  created_at: string;
}

export interface PredictiveForecast {
  endpoint_id: string;
  endpoint_name: string;
  risk_score: number;
  trend: string;
  slope_ms_per_sample: number;
  latency_z_score: number;
  predicted_breach_in_samples: number | null;
  recommendation: string;
}

export interface DashboardOverview {
  system_health: {
    total_endpoints: number;
    avg_uptime_pct: number;
    avg_latency_ms: number;
    status_counts: Record<string, number>;
    security_risk_score: number;
  };
  incidents: {
    total_incidents: number;
    active_incidents: number;
    critical_open: number;
    avg_mttd_seconds: number;
    avg_mttr_seconds: number;
  };
  bot_breakdown: {
    legitimate_human: number;
    legitimate_automation: number;
    suspicious_bot: number;
    malicious_bot: number;
  };
  open_threat_alerts: number;
  db_anomalies_high: number;
  pending_approvals: number;
  latency_series: Array<{
    time: string;
    avg_latency_ms: number;
    error_rate_pct: number;
    requests: number;
  }>;
  predictive_forecasts: PredictiveForecast[];
  ai_provider: string;
}

export interface TrafficEvent {
  id: string;
  request_id: string;
  path: string;
  method: string;
  status_code: number;
  latency_ms: number;
  source_ip: string;
  user_agent: string;
  payload_preview: string;
  bot_class: 'legitimate_human' | 'legitimate_automation' | 'suspicious_bot' | 'malicious_bot' | string;
  bot_risk_score: number;
  bot_signals: string[];
  threat_score: number;
  threat_labels: string[];
  recorded_at: string;
}

export interface ThreatAlert {
  id: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | string;
  rule_id: string;
  cwe: string | null;
  owasp: string | null;
  title: string;
  evidence: Record<string, unknown>;
  source_ip: string | null;
  target: string;
  threat_score: number;
  status: string;
  created_at: string;
}

export interface ThreatRule {
  rule_id: string;
  category: string;
  title: string;
  severity: string;
  score: number;
  cwe: string;
  owasp: string;
}

export interface Incident {
  id: string;
  fingerprint: string;
  title: string;
  summary: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | string;
  status: 'open' | 'investigating' | 'mitigated' | 'resolved' | string;
  endpoint_id: string | null;
  assigned_to: string | null;
  occurrence_count: number;
  root_cause_hypothesis: string | null;
  ai_confidence: number | null;
  detected_at: string;
  resolved_at: string | null;
  mttd_seconds: number;
  mttr_seconds: number | null;
}

export interface IncidentTimelineItem {
  id: string;
  actor: string;
  event_type: string;
  message: string;
  created_at: string;
}

export interface AgentStep {
  agent: string;
  role: string;
  status: string;
  finding: string;
  signals_checked?: number;
  confidence?: number;
  proposals?: string[];
}

export interface AgentRun {
  id: string;
  incident_id: string;
  provider: string;
  status: string;
  triggered_by: string;
  executive_summary: string;
  root_cause: string;
  confidence_score: number;
  agent_steps: AgentStep[];
  evidence_refs: string[];
  recommended_actions: string[];
  duration_ms: number;
  created_at: string;
}

export interface MitigationAction {
  id: string;
  incident_id: string | null;
  agent_run_id: string | null;
  action_type: string;
  target: string;
  reason: string;
  risk_level: 'low' | 'medium' | 'high' | string;
  status: 'pending_approval' | 'approved' | 'rejected' | 'executed' | 'rolled_back' | string;
  requested_by: string;
  decided_by: string | null;
  decision_note: string | null;
  created_at: string;
  executed_at: string | null;
}

export interface DbSecurityEvent {
  id: string;
  actor: string;
  event_type: string;
  table_name: string;
  rows_affected: number;
  query_fingerprint: string;
  severity: string;
  anomaly_score: number;
  details: { reasons?: string[]; query_preview?: string };
  created_at: string;
}

export interface AuditLogItem {
  id: string;
  seq: number;
  actor: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface DbPosture {
  database_dialect: string;
  database_healthy: boolean;
  encryption_at_rest: { algorithm: string; scope: string; key_source: string; status: string };
  encryption_in_transit: { policy: string; verify_tls: boolean; status: string };
  query_safety: { parameterized_orm: boolean; sql_injection_boundary: string; status: string };
  rbac: { roles: string[]; least_privilege: boolean; status: string };
  audit_chain: { valid: boolean; checked_entries: number; head_hash?: string; broken_at_seq: number | null; reason: string };
  retention_days: number;
}

export interface LiveStreamEvent {
  type: string;
  timestamp: string;
  data: Record<string, unknown>;
}

export interface UserSessionItem {
  id: string;
  device_label: string;
  ip_address: string;
  user_agent: string;
  is_current: boolean;
  is_revoked: boolean;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
}

export interface ApiKeyItem {
  id: string;
  name: string;
  key_prefix: string;
  role: string;
  is_revoked: boolean;
  last_used_at: string | null;
  created_at: string;
}

export interface OAuthProviderItem {
  provider: string;
  label: string;
  protocol: string;
  configured: boolean;
}

export interface AlertChannelItem {
  id: string;
  name: string;
  channel_type: 'slack' | 'discord' | 'webhook' | 'email_log' | string;
  target_preview: string;
  min_severity: string;
  is_enabled: boolean;
  created_by: string;
  created_at: string;
}

export interface AlertRuleItem {
  id: string;
  name: string;
  event_type: string;
  min_severity: string;
  cooldown_seconds: number;
  escalate_after_minutes: number;
  channel_ids: string[];
  is_enabled: boolean;
  last_triggered_at: string | null;
}

export interface AlertDeliveryItem {
  id: string;
  channel_name: string;
  channel_type: string;
  dedup_key: string;
  severity: string;
  title: string;
  message: string;
  status: 'sent' | 'simulated' | 'suppressed' | 'failed' | string;
  http_status: number | null;
  error_message: string | null;
  escalation_level: number;
  created_at: string;
}

export interface AlertStats {
  total_deliveries: number;
  last_24h: number;
  sent: number;
  suppressed: number;
  failed: number;
  escalated: number;
}

export interface ReliabilityReport {
  generated_at: string;
  window_days: number;
  summary: {
    fleet_uptime_pct: number;
    total_services: number;
    slo_compliant_services: number;
    slo_breaching_services: number;
    total_incidents: number;
    total_threat_alerts: number;
    avg_mttd_seconds: number;
    avg_mttr_seconds: number;
  };
  sla_summary: Array<{
    endpoint_id: string;
    name: string;
    service_group: string;
    status: string;
    slo_target_pct: number;
    actual_uptime_pct: number;
    compliant: boolean;
    error_budget_used_pct: number;
    error_budget_remaining_pct: number;
    avg_latency_ms: number;
    incident_count: number;
  }>;
  heatmaps: Array<{
    endpoint_id: string;
    name: string;
    service_group: string;
    uptime_pct: number;
    days: Array<{ date: string; uptime_pct: number; state: 'operational' | 'degraded' | 'outage' | string; source: string }>;
  }>;
  reliability_trend: Array<{
    period: string;
    mttd_seconds: number;
    mttr_seconds: number;
    incidents: number;
  }>;
}
