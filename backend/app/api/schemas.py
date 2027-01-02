"""Strict Pydantic v2 request and response schemas for PulseOps AI."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


# --- Auth & API Keys ---
class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=72)

    @field_validator("password")
    @classmethod
    def _bcrypt_limit(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must be at most 72 bytes (bcrypt limit)")
        return value


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    mfa_code: str | None = Field(default=None, max_length=16)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    email: str
    full_name: str
    role: str
    auth_provider: str = "local"
    is_active: bool
    mfa_enabled: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    role: Literal["viewer", "analyst", "admin"] = "analyst"


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    key_prefix: str
    role: str
    is_revoked: bool
    last_used_at: datetime | None
    created_at: datetime


# --- Endpoints ---
class EndpointCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    service_group: str = Field(default="core", min_length=2, max_length=64)
    url: str = Field(..., min_length=8, max_length=512)
    method: Literal["GET", "POST", "HEAD"] = "GET"
    expected_status: int = Field(default=200, ge=100, le=599)
    interval_seconds: int = Field(default=60, ge=15, le=3600)
    timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)
    slo_target_pct: float = Field(default=99.9, ge=50.0, le=100.0)
    latency_threshold_ms: float = Field(default=500.0, ge=20.0, le=30000.0)
    headers: dict[str, str] = Field(default_factory=dict)


class EndpointUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    is_active: bool | None = None
    interval_seconds: int | None = Field(default=None, ge=15, le=3600)
    latency_threshold_ms: float | None = Field(default=None, ge=20.0, le=30000.0)
    slo_target_pct: float | None = Field(default=None, ge=50.0, le=100.0)


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    service_group: str
    url: str
    method: str
    expected_status: int
    interval_seconds: int
    timeout_seconds: float
    slo_target_pct: float
    latency_threshold_ms: float
    is_active: bool
    status: str
    circuit_state: str
    consecutive_failures: int
    last_status_code: int | None
    last_latency_ms: float | None
    uptime_pct: float
    last_checked_at: datetime | None
    created_at: datetime


# --- Telemetry / Threat / Bot Inspection ---
class TelemetryIngestRequest(BaseModel):
    endpoint_id: str | None = None
    path: str = Field(..., min_length=1, max_length=256)
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] = "GET"
    status_code: int = Field(default=200, ge=100, le=599)
    latency_ms: float = Field(default=50.0, ge=0.0, le=120000.0)
    source_ip: str = Field(..., min_length=3, max_length=64)
    user_agent: str = Field(default="", max_length=512)
    payload: str = Field(default="", max_length=4096)
    requests_per_min: int = Field(default=12, ge=1, le=100000)
    unique_paths_per_min: int = Field(default=3, ge=1, le=10000)
    auth_fail_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    avg_interval_ms: float = Field(default=1000.0, ge=1.0, le=600000.0)
    has_authorized_api_key: bool = False


class SimulateRequest(BaseModel):
    scenario: Literal["sqli_attack", "credential_stuffing", "legit_crawler", "db_mass_export"]


# --- Database Security ---
class DbEventIngestRequest(BaseModel):
    actor: str = Field(..., min_length=2, max_length=120)
    event_type: Literal["mass_export", "unauthorized_access", "privilege_change", "sqli_probe", "schema_change", "query"]
    table_name: str = Field(..., min_length=1, max_length=120)
    rows_affected: int = Field(default=0, ge=0, le=10_000_000)
    query_sample: str = Field(default="", max_length=2000)
    hour_utc: int = Field(default=12, ge=0, le=23)
    failed_attempts: int = Field(default=0, ge=0, le=10000)


# --- Incidents ---
class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=4, max_length=240)
    summary: str = Field(default="", max_length=2000)
    category: Literal["availability", "latency", "security", "bot", "database", "predictive"] = "availability"
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    endpoint_id: str | None = None


class IncidentStatusRequest(BaseModel):
    status: Literal["open", "investigating", "mitigated", "resolved"]
    note: str = Field(default="", max_length=1000)
    assigned_to: str | None = Field(default=None, max_length=120)


class MitigationProposeRequest(BaseModel):
    incident_id: str | None = None
    action_type: Literal[
        "alert_oncall",
        "rate_limit_ip",
        "tighten_waf",
        "enable_circuit_breaker",
        "quarantine_token",
        "block_ip",
    ]
    target: str = Field(..., min_length=1, max_length=256)
    reason: str = Field(..., min_length=5, max_length=1000)
    parameters: dict[str, Any] = Field(default_factory=dict)


class MitigationDecisionRequest(BaseModel):
    decision: Literal["approve", "reject", "rollback"]
    note: str = Field(default="", max_length=600)


# --- MFA & Identity ---
class MfaVerifyRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=16)


# --- Alerting & Notifications ---
class AlertChannelCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    channel_type: Literal["slack", "discord", "webhook", "email_log"] = "webhook"
    target: str = Field(..., min_length=3, max_length=512)
    min_severity: Literal["low", "medium", "high", "critical"] = "high"


class AlertRuleCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=160)
    event_type: Literal["incident_created", "endpoint_down", "threat_alert", "bot_attack", "db_anomaly"] = "incident_created"
    min_severity: Literal["low", "medium", "high", "critical"] = "high"
    cooldown_seconds: int = Field(default=300, ge=15, le=86400)
    escalate_after_minutes: int = Field(default=15, ge=1, le=240)
    channel_ids: list[str] = Field(default_factory=list)


class AlertRuleUpdateRequest(BaseModel):
    is_enabled: bool | None = None
    cooldown_seconds: int | None = Field(default=None, ge=15, le=86400)
    escalate_after_minutes: int | None = Field(default=None, ge=1, le=240)
    min_severity: Literal["low", "medium", "high", "critical"] | None = None

