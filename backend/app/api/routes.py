"""REST API router for PulseOps AI."""

from __future__ import annotations

import asyncio
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Header, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_current_principal, require_roles
from app.api.schemas import (
    AlertChannelCreateRequest,
    AlertRuleCreateRequest,
    AlertRuleUpdateRequest,
    ApiKeyCreateRequest,
    ApiKeyOut,
    DbEventIngestRequest,
    EndpointCreateRequest,
    EndpointOut,
    EndpointUpdateRequest,
    IncidentCreateRequest,
    IncidentStatusRequest,
    LoginRequest,
    MfaVerifyRequest,
    MitigationDecisionRequest,
    MitigationProposeRequest,
    RegisterRequest,
    SimulateRequest,
    TelemetryIngestRequest,
    TokenResponse,
    UserOut,
)
from app.core.cache import cache_service
from app.core.config import get_settings
from app.core.events import event_bus, format_sse
from app.core.security import (
    build_totp_uri,
    create_access_token,
    decrypt_secret,
    encrypt_secret,
    generate_api_key,
    generate_backup_codes,
    generate_totp_secret,
    hash_password,
    parse_device_label,
    verify_and_consume_backup_code,
    verify_password,
    verify_signature,
    verify_totp_code,
)
from app.db.database import check_db_health, get_db
from app.db.models import (
    AgentRun,
    AlertChannel,
    AlertDelivery,
    AlertRule,
    ApiEndpoint,
    ApiKey,
    AuditLog,
    DatabaseSecurityEvent,
    Incident,
    IncidentTimeline,
    MetricSample,
    MitigationAction,
    OAuthIdentity,
    ThreatAlert,
    TrafficEvent,
    User,
    UserSession,
)
from app.db.repository import append_audit_log, verify_audit_chain
from app.services.agentic_orchestrator import run_multi_agent_investigation
from app.services.alerting_engine import (
    compute_alert_stats,
    mask_alert_target,
    send_test_notification,
)
from app.services.bot_detector import bot_classifier
from app.services.crawler_verify import claimed_crawler, verify_crawler_async
from app.services.db_security_monitor import evaluate_db_activity, get_db_security_posture
from app.services.incident_manager import (
    compute_reliability_kpis,
    create_or_deduplicate_incident,
    transition_incident_status,
)
from app.services.monitoring_engine import (
    SSRFValidationError,
    execute_and_record_probe,
    get_endpoint_latency_stats,
    validate_target_url,
)
from app.services.oauth_service import (
    OAUTH_STATE_COOKIE,
    OAUTH_STATE_TTL_SECONDS,
    OAuthError,
    OAuthNotConfiguredError,
    consume_oauth_state,
    create_oauth_authorization,
    exchange_code_for_profile,
    get_oauth_providers_status,
)
from app.services.policy_engine import decide_mitigation, propose_mitigation
from app.services.predictive_engine import forecast_endpoint_risk
from app.services.reporting_service import (
    build_reliability_report,
    export_report_csv,
    export_report_html,
)
from app.services.simulator import _record_telemetry_event, simulate_attack_scenario
from app.services.threat_detector import THREAT_RULES, inspect_request_for_threats

router = APIRouter()


# ---------------------------------------------------------------------------
# Health & Diagnostics
# ---------------------------------------------------------------------------
@router.get("/health", tags=["System"])
def health_check() -> dict[str, Any]:
    settings = get_settings()
    db_status = check_db_health()
    cache_status = cache_service.ping()
    return {
        "status": "ok" if db_status["healthy"] else "degraded",
        "service": settings.app_name,
        "environment": settings.app_env,
        "database": db_status,
        "cache": cache_status,
        "ai_provider": "gemini" if settings.gemini_api_key else "deterministic_fallback",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Authentication & API Keys
# ---------------------------------------------------------------------------
def _issue_session_token(request: Request, db: Session, user: User, mfa_verified: bool = False) -> str:
    settings = get_settings()
    jti = secrets.token_hex(16)
    ip_addr = request.client.host if request.client else "unknown"
    ua = request.headers.get("User-Agent", "")
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_expire_minutes)
    sess = UserSession(
        user_id=user.id,
        jti=jti,
        ip_address=ip_addr,
        user_agent=ua[:512],
        device_label=parse_device_label(ua),
        expires_at=expires_at,
    )
    db.add(sess)
    db.commit()
    return create_access_token(user.id, user.role, user.email, jti=jti, mfa_verified=mfa_verified)


@router.post("/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED, tags=["Auth"])
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    existing = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Email is already registered")
    user = User(
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        role="viewer",
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    append_audit_log(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.register",
        resource_type="user",
        resource_id=user.id,
    )
    token = _issue_session_token(request, db, user, mfa_verified=False)
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/auth/login", response_model=TokenResponse, tags=["Auth"])
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if not user or not verify_password(payload.password, user.password_hash):
        append_audit_log(
            db,
            actor=payload.email.lower(),
            actor_role="anonymous",
            action="auth.login_failed",
            outcome="failure",
        )
        raise HTTPException(status_code=401, detail="Invalid email or password")

    mfa_ok = False
    if user.mfa_enabled:
        code = (payload.mfa_code or "").strip()
        if not code:
            raise HTTPException(
                status_code=403,
                detail="MFA_REQUIRED: Enter your 6-digit TOTP authenticator code or recovery code.",
            )
        secret = decrypt_secret(user.encrypted_totp_secret)
        if verify_totp_code(secret, code):
            mfa_ok = True
        else:
            ok_backup, remaining = verify_and_consume_backup_code(code, list(user.backup_code_hashes or []))
            if not ok_backup:
                append_audit_log(db, actor=user.email, actor_role=user.role, action="auth.mfa_failed", outcome="failure")
                raise HTTPException(status_code=401, detail="Invalid MFA or recovery code")
            user.backup_code_hashes = remaining
            db.commit()
            mfa_ok = True

    token = _issue_session_token(request, db, user, mfa_verified=mfa_ok)
    append_audit_log(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        details={"mfa_used": mfa_ok},
    )
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/auth/me", response_model=UserOut, tags=["Auth"])
def auth_me(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)) -> UserOut:
    if principal.auth_type != "jwt":
        raise HTTPException(status_code=400, detail="JWT authentication required for /auth/me")
    user = db.get(User, principal.id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return UserOut.model_validate(user)


@router.get("/api-keys", response_model=list[ApiKeyOut], tags=["Auth"])
def list_api_keys(
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> list[ApiKey]:
    return list(db.execute(select(ApiKey).order_by(desc(ApiKey.created_at))).scalars().all())


@router.post("/api-keys", status_code=status.HTTP_201_CREATED, tags=["Auth"])
def create_api_key(
    payload: ApiKeyCreateRequest,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.role == "admin" and principal.role != "admin":
        raise HTTPException(status_code=403, detail="Only admins can mint admin-scoped API keys")
    plaintext, prefix, digest = generate_api_key()
    row = ApiKey(
        name=payload.name,
        key_prefix=prefix,
        key_hash=digest,
        role=payload.role,
        owner_id=principal.id if principal.auth_type == "jwt" else None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    append_audit_log(
        db,
        actor=principal.email,
        actor_role=principal.role,
        action="api_key.create",
        resource_type="api_key",
        resource_id=row.id,
        details={"name": row.name, "role": row.role, "prefix": prefix},
    )
    return {"api_key": ApiKeyOut.model_validate(row), "plaintext_key": plaintext}


@router.delete("/api-keys/{key_id}", tags=["Auth"])
def revoke_api_key(
    key_id: str,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.get(ApiKey, key_id)
    if not row:
        raise HTTPException(status_code=404, detail="API key not found")
    row.is_revoked = True
    db.commit()
    append_audit_log(
        db,
        actor=principal.email,
        actor_role=principal.role,
        action="api_key.revoke",
        resource_type="api_key",
        resource_id=row.id,
    )
    return {"revoked": True, "id": key_id}


# ---------------------------------------------------------------------------
# Dashboard Overview & Predictive Intelligence
# ---------------------------------------------------------------------------
@router.get("/dashboard/overview", tags=["Analytics"])
def dashboard_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    endpoints = list(db.execute(select(ApiEndpoint)).scalars().all())
    traffic = list(db.execute(select(TrafficEvent).order_by(desc(TrafficEvent.recorded_at)).limit(200)).scalars().all())
    alerts = list(db.execute(select(ThreatAlert).order_by(desc(ThreatAlert.created_at)).limit(100)).scalars().all())
    db_events = list(db.execute(select(DatabaseSecurityEvent).order_by(desc(DatabaseSecurityEvent.created_at)).limit(50)).scalars().all())
    pending_mitigations = list(db.execute(select(MitigationAction).where(MitigationAction.status == "pending_approval")).scalars().all())

    avg_uptime = round(sum(e.uptime_pct for e in endpoints) / len(endpoints), 2) if endpoints else 100.0
    latencies = [e.last_latency_ms for e in endpoints if e.last_latency_ms is not None]
    avg_latency = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    status_counts = {
        "healthy": sum(1 for e in endpoints if e.status == "healthy"),
        "degraded": sum(1 for e in endpoints if e.status == "degraded"),
        "down": sum(1 for e in endpoints if e.status == "down"),
        "paused": sum(1 for e in endpoints if e.status == "paused"),
    }

    bot_breakdown = {
        "legitimate_human": sum(1 for t in traffic if t.bot_class == "legitimate_human"),
        "legitimate_automation": sum(1 for t in traffic if t.bot_class == "legitimate_automation"),
        "suspicious_bot": sum(1 for t in traffic if t.bot_class == "suspicious_bot"),
        "malicious_bot": sum(1 for t in traffic if t.bot_class == "malicious_bot"),
    }

    kpis = compute_reliability_kpis(db)
    forecasts = [forecast_endpoint_risk(db, ep) for ep in endpoints]
    highest_risk = max((f["risk_score"] for f in forecasts), default=0.0)
    db_high_risk = sum(1 for d in db_events if d.anomaly_score >= 50)
    security_risk_score = round(
        min(
            100.0,
            bot_breakdown["malicious_bot"] * 8.0
            + sum(1 for a in alerts if a.severity == "critical" and a.status == "open") * 12.0
            + db_high_risk * 10.0
            + highest_risk * 0.25,
        ),
        1,
    )

    # Build time-series latency trend across endpoints for the overview chart
    samples = db.execute(
        select(MetricSample).order_by(desc(MetricSample.recorded_at)).limit(120)
    ).scalars().all()
    buckets: dict[str, dict[str, Any]] = {}
    for s in reversed(samples):
        label = s.recorded_at.strftime("%H:%M")
        b = buckets.setdefault(label, {"time": label, "latencies": [], "errors": 0, "total": 0})
        b["latencies"].append(s.latency_ms)
        b["total"] += 1
        if not s.is_success:
            b["errors"] += 1
    latency_series = [
        {
            "time": b["time"],
            "avg_latency_ms": round(sum(b["latencies"]) / len(b["latencies"]), 1),
            "error_rate_pct": round((b["errors"] / b["total"]) * 100.0, 1),
            "requests": b["total"],
        }
        for b in list(buckets.values())[-18:]
    ]

    return {
        "system_health": {
            "total_endpoints": len(endpoints),
            "avg_uptime_pct": avg_uptime,
            "avg_latency_ms": avg_latency,
            "status_counts": status_counts,
            "security_risk_score": security_risk_score,
        },
        "incidents": kpis,
        "bot_breakdown": bot_breakdown,
        "open_threat_alerts": sum(1 for a in alerts if a.status == "open"),
        "db_anomalies_high": db_high_risk,
        "pending_approvals": len(pending_mitigations),
        "latency_series": latency_series,
        "predictive_forecasts": sorted(forecasts, key=lambda x: x["risk_score"], reverse=True)[:5],
        "ai_provider": "gemini" if get_settings().gemini_api_key else "deterministic_fallback",
    }


# ---------------------------------------------------------------------------
# API Monitoring Registry & Probes
# ---------------------------------------------------------------------------
@router.get("/endpoints", response_model=list[EndpointOut], tags=["Monitoring"])
def list_endpoints(db: Session = Depends(get_db)) -> list[ApiEndpoint]:
    return list(db.execute(select(ApiEndpoint).order_by(ApiEndpoint.name.asc())).scalars().all())


@router.post("/endpoints", response_model=EndpointOut, status_code=status.HTTP_201_CREATED, tags=["Monitoring"])
def create_endpoint(
    payload: EndpointCreateRequest,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> ApiEndpoint:
    try:
        safe_url = validate_target_url(payload.url)
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    encrypted_headers = encrypt_secret(json.dumps(payload.headers)) if payload.headers else ""
    ep = ApiEndpoint(
        name=payload.name.strip(),
        service_group=payload.service_group.strip(),
        url=safe_url,
        method=payload.method,
        expected_status=payload.expected_status,
        interval_seconds=payload.interval_seconds,
        timeout_seconds=payload.timeout_seconds,
        slo_target_pct=payload.slo_target_pct,
        latency_threshold_ms=payload.latency_threshold_ms,
        encrypted_headers=encrypted_headers,
        status="healthy",
    )
    db.add(ep)
    db.commit()
    db.refresh(ep)
    append_audit_log(
        db,
        actor=principal.email,
        actor_role=principal.role,
        action="endpoint.create",
        resource_type="api_endpoint",
        resource_id=ep.id,
        details={"name": ep.name, "url": ep.url, "headers_encrypted": bool(encrypted_headers)},
    )
    return ep


@router.get("/endpoints/{endpoint_id}", tags=["Monitoring"])
def get_endpoint_detail(endpoint_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    ep = db.get(ApiEndpoint, endpoint_id)
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    samples = db.execute(
        select(MetricSample)
        .where(MetricSample.endpoint_id == endpoint_id)
        .order_by(desc(MetricSample.recorded_at))
        .limit(40)
    ).scalars().all()
    stats = get_endpoint_latency_stats(db, endpoint_id)
    forecast = forecast_endpoint_risk(db, ep)
    return {
        "endpoint": EndpointOut.model_validate(ep),
        "stats": stats,
        "forecast": forecast,
        "has_encrypted_headers": bool(ep.encrypted_headers),
        "samples": [
            {
                "id": s.id,
                "status_code": s.status_code,
                "latency_ms": s.latency_ms,
                "is_success": s.is_success,
                "error_type": s.error_type,
                "error_message": s.error_message,
                "recorded_at": s.recorded_at.isoformat(),
            }
            for s in reversed(samples)
        ],
    }


@router.patch("/endpoints/{endpoint_id}", response_model=EndpointOut, tags=["Monitoring"])
def update_endpoint(
    endpoint_id: str,
    payload: EndpointUpdateRequest,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> ApiEndpoint:
    ep = db.get(ApiEndpoint, endpoint_id)
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    for field, val in payload.model_dump(exclude_none=True).items():
        setattr(ep, field, val)
    if payload.is_active is False:
        ep.status = "paused"
    elif payload.is_active is True and ep.status == "paused":
        ep.status = "healthy"
    db.commit()
    db.refresh(ep)
    return ep


@router.delete("/endpoints/{endpoint_id}", tags=["Monitoring"])
def delete_endpoint(
    endpoint_id: str,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ep = db.get(ApiEndpoint, endpoint_id)
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    db.delete(ep)
    db.commit()
    append_audit_log(
        db,
        actor=principal.email,
        actor_role=principal.role,
        action="endpoint.delete",
        resource_type="api_endpoint",
        resource_id=endpoint_id,
    )
    return {"deleted": True, "id": endpoint_id}


@router.post("/endpoints/{endpoint_id}/probe", tags=["Monitoring"])
async def trigger_endpoint_probe(endpoint_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    ep = db.get(ApiEndpoint, endpoint_id)
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    outcome = await execute_and_record_probe(db, ep)
    if not outcome["result"]["is_success"] and ep.consecutive_failures >= 2:
        create_or_deduplicate_incident(
            db,
            fingerprint=f"endpoint_down:{ep.id}",
            title=f"{ep.name} failing probes ({outcome['result']['error_type']})",
            summary=outcome["result"]["error_message"] or "Repeated health check failure",
            category="availability",
            severity="critical" if ep.consecutive_failures >= 3 else "high",
            endpoint_id=ep.id,
            actor="monitor:probe",
        )
    return {
        "endpoint": EndpointOut.model_validate(outcome["endpoint"]),
        "result": outcome["result"],
    }


# ---------------------------------------------------------------------------
# Traffic Telemetry, Bot Detection & Threat Intelligence
# ---------------------------------------------------------------------------
@router.get("/traffic", tags=["Bots & Threats"])
def list_traffic_events(
    bot_class: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(TrafficEvent).order_by(desc(TrafficEvent.recorded_at)).limit(limit)
    if bot_class:
        stmt = stmt.where(TrafficEvent.bot_class == bot_class)
    rows = db.execute(stmt).scalars().all()
    return [
        {
            "id": r.id,
            "request_id": r.request_id,
            "path": r.path,
            "method": r.method,
            "status_code": r.status_code,
            "latency_ms": r.latency_ms,
            "source_ip": r.source_ip,
            "user_agent": r.user_agent,
            "payload_preview": r.payload_preview,
            "bot_class": r.bot_class,
            "bot_risk_score": r.bot_risk_score,
            "bot_signals": r.bot_signals or [],
            "threat_score": r.threat_score,
            "threat_labels": r.threat_labels or [],
            "recorded_at": r.recorded_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/telemetry/ingest", tags=["Bots & Threats"])
async def ingest_and_analyze_telemetry(
    payload: TelemetryIngestRequest, request: Request, db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Classify a live HTTP request for bots, OWASP threats, and anomalies; create incident on critical risk."""
    # The caller's "I have an API key" flag counts only on a correctly signed request.
    signed = verify_signature(
        get_settings().telemetry_signing_secret,
        request.headers.get("X-Timestamp", ""),
        await request.body(),
        request.headers.get("X-Signature", ""),
    )
    has_key = signed and payload.has_authorized_api_key
    crawler_verified: bool | None = None
    claimed = claimed_crawler(payload.user_agent)
    if claimed and not has_key:
        crawler_verified = await verify_crawler_async(claimed, payload.source_ip)

    res = _record_telemetry_event(
        db,
        endpoint_id=payload.endpoint_id,
        source_ip=payload.source_ip,
        user_agent=payload.user_agent,
        path=payload.path,
        method=payload.method,
        status_code=payload.status_code,
        latency_ms=payload.latency_ms,
        payload=payload.payload,
        requests_per_min=payload.requests_per_min,
        unique_paths_per_min=payload.unique_paths_per_min,
        auth_fail_ratio=payload.auth_fail_ratio,
        avg_interval_ms=payload.avg_interval_ms,
        has_authorized_api_key=has_key,
        crawler_verified=crawler_verified,
    )
    created_incident_id = None
    if res["threat"]["threat_score"] >= 80 or res["bot"]["bot_class"] == "malicious_bot":
        cat = "security" if res["threat"]["threat_score"] >= 80 else "bot"
        inc, _ = create_or_deduplicate_incident(
            db,
            fingerprint=f"{cat}:{payload.source_ip}",
            title=f"{'Threat' if cat == 'security' else 'Malicious bot'} detected from {payload.source_ip} on {payload.path}",
            summary=(
                f"Threat score {res['threat']['threat_score']}/100, "
                f"Bot class {res['bot']['bot_class']} (risk {res['bot']['bot_risk_score']}/100)."
            ),
            category=cat,
            severity="critical" if res["threat"]["threat_score"] >= 85 else "high",
            endpoint_id=payload.endpoint_id,
            actor="telemetry:detector",
        )
        created_incident_id = inc.id
    return {
        "request_id": res["event"].request_id,
        "bot": res["bot"],
        "threat": res["threat"],
        "alerts_created": len(res["alerts"]),
        "incident_id": created_incident_id,
    }


@router.get("/threats/alerts", tags=["Bots & Threats"])
def list_threat_alerts(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(ThreatAlert).order_by(desc(ThreatAlert.created_at)).limit(limit)).scalars().all()
    return [
        {
            "id": a.id,
            "category": a.category,
            "severity": a.severity,
            "rule_id": a.rule_id,
            "cwe": a.cwe,
            "owasp": a.owasp,
            "title": a.title,
            "evidence": a.evidence,
            "source_ip": a.source_ip,
            "target": a.target,
            "threat_score": a.threat_score,
            "status": a.status,
            "created_at": a.created_at.isoformat(),
        }
        for a in rows
    ]


@router.get("/threats/rules", tags=["Bots & Threats"])
def list_threat_rules() -> list[dict[str, Any]]:
    return [
        {
            "rule_id": r.rule_id,
            "category": r.category,
            "title": r.title,
            "severity": r.severity,
            "score": r.score,
            "cwe": r.cwe,
            "owasp": r.owasp,
        }
        for r in THREAT_RULES
    ]


@router.post("/simulator/run", tags=["Bots & Threats"])
def run_simulation(payload: SimulateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    return simulate_attack_scenario(db, payload.scenario)


# ---------------------------------------------------------------------------
# Database Security & Audit Chain
# ---------------------------------------------------------------------------
@router.get("/security/database/posture", tags=["Database Security"])
def database_posture(db: Session = Depends(get_db)) -> dict[str, Any]:
    chain = verify_audit_chain(db)
    return get_db_security_posture(chain)


@router.get("/security/database/events", tags=["Database Security"])
def list_db_security_events(limit: int = Query(default=40, ge=1, le=200), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(DatabaseSecurityEvent).order_by(desc(DatabaseSecurityEvent.created_at)).limit(limit)).scalars().all()
    return [
        {
            "id": r.id,
            "actor": r.actor,
            "event_type": r.event_type,
            "table_name": r.table_name,
            "rows_affected": r.rows_affected,
            "query_fingerprint": r.query_fingerprint,
            "severity": r.severity,
            "anomaly_score": r.anomaly_score,
            "details": r.details,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/security/database/events", status_code=status.HTTP_201_CREATED, tags=["Database Security"])
def ingest_db_event(payload: DbEventIngestRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    ev = evaluate_db_activity(
        actor=payload.actor,
        event_type=payload.event_type,
        table_name=payload.table_name,
        rows_affected=payload.rows_affected,
        query_sample=payload.query_sample,
        hour_utc=payload.hour_utc,
        failed_attempts=payload.failed_attempts,
    )
    row = DatabaseSecurityEvent(
        actor=payload.actor,
        event_type=payload.event_type,
        table_name=payload.table_name,
        rows_affected=payload.rows_affected,
        query_fingerprint=ev["query_fingerprint"],
        severity=ev["severity"],
        anomaly_score=ev["anomaly_score"],
        details={"reasons": ev["reasons"]},
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    incident_id = None
    if ev["anomaly_score"] >= 70:
        inc, _ = create_or_deduplicate_incident(
            db,
            fingerprint=f"db_anomaly:{payload.table_name}:{payload.event_type}",
            title=f"Database {payload.event_type} anomaly on {payload.table_name}",
            summary="; ".join(ev["reasons"]),
            category="database",
            severity=ev["severity"],
            actor="db_security_monitor",
        )
        incident_id = inc.id
    return {"id": row.id, "evaluation": ev, "incident_id": incident_id}


@router.get("/security/audit", tags=["Database Security"])
def list_audit_logs(limit: int = Query(default=40, ge=1, le=200), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(AuditLog).order_by(desc(AuditLog.seq)).limit(limit)).scalars().all()
    return [
        {
            "id": r.id,
            "seq": r.seq,
            "actor": r.actor,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "outcome": r.outcome,
            "details": r.details,
            "prev_hash": r.prev_hash,
            "entry_hash": r.entry_hash,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/security/audit/verify", tags=["Database Security"])
def verify_audit_endpoint(db: Session = Depends(get_db)) -> dict[str, Any]:
    return verify_audit_chain(db)


# ---------------------------------------------------------------------------
# Incidents & Multi-Agent AI Investigation
# ---------------------------------------------------------------------------
@router.get("/incidents", tags=["Incidents"])
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(Incident).order_by(desc(Incident.detected_at))
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    rows = db.execute(stmt).scalars().all()
    return [_serialize_incident(r) for r in rows]


@router.post("/incidents", status_code=status.HTTP_201_CREATED, tags=["Incidents"])
def create_incident(payload: IncidentCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    inc, created = create_or_deduplicate_incident(
        db,
        fingerprint=f"manual:{payload.category}:{payload.title[:48].lower()}",
        title=payload.title,
        summary=payload.summary,
        category=payload.category,
        severity=payload.severity,
        endpoint_id=payload.endpoint_id,
        actor="user:manual",
    )
    return {"incident": _serialize_incident(inc), "created": created}


@router.get("/incidents/{incident_id}", tags=["Incidents"])
def get_incident_detail(incident_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    timeline = db.execute(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == incident_id)
        .order_by(IncidentTimeline.created_at.asc())
    ).scalars().all()
    runs = db.execute(
        select(AgentRun)
        .where(AgentRun.incident_id == incident_id)
        .order_by(desc(AgentRun.created_at))
    ).scalars().all()
    return {
        "incident": _serialize_incident(inc),
        "timeline": [
            {
                "id": t.id,
                "actor": t.actor,
                "event_type": t.event_type,
                "message": t.message,
                "created_at": t.created_at.isoformat(),
            }
            for t in timeline
        ],
        "agent_runs": [_serialize_agent_run(r) for r in runs],
    }


@router.patch("/incidents/{incident_id}/status", tags=["Incidents"])
def update_incident_status(
    incident_id: str,
    payload: IncidentStatusRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    updated = transition_incident_status(
        db, inc, payload.status, actor="analyst:console", note=payload.note, assigned_to=payload.assigned_to
    )
    return _serialize_incident(updated)


@router.post("/incidents/{incident_id}/investigate", tags=["AI Agents"])
async def investigate_incident(incident_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    run = await run_multi_agent_investigation(db, inc, triggered_by="analyst:console", propose_actions=True)
    return _serialize_agent_run(run)


@router.get("/agents/runs", tags=["AI Agents"])
def list_agent_runs(limit: int = Query(default=20, ge=1, le=100), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(AgentRun).order_by(desc(AgentRun.created_at)).limit(limit)).scalars().all()
    return [_serialize_agent_run(r) for r in rows]


# ---------------------------------------------------------------------------
# Controlled Mitigation Policy Gate
# ---------------------------------------------------------------------------
@router.get("/mitigations", tags=["Policy Engine"])
def list_mitigations(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(MitigationAction).order_by(desc(MitigationAction.created_at))).scalars().all()
    return [_serialize_mitigation(r) for r in rows]


@router.post("/mitigations", status_code=status.HTTP_201_CREATED, tags=["Policy Engine"])
def create_mitigation_proposal(
    payload: MitigationProposeRequest,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = propose_mitigation(
        db,
        action_type=payload.action_type,
        target=payload.target,
        reason=payload.reason,
        incident_id=payload.incident_id,
        requested_by=principal.email,
        parameters=payload.parameters,
    )
    return _serialize_mitigation(action)


@router.post("/mitigations/{action_id}/decide", tags=["Policy Engine"])
def decide_mitigation_action(
    action_id: str,
    payload: MitigationDecisionRequest,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = db.get(MitigationAction, action_id)
    if not action:
        raise HTTPException(status_code=404, detail="Mitigation action not found")
    try:
        updated = decide_mitigation(
            db,
            action,
            decision=payload.decision,
            actor=principal.email,
            actor_role=principal.role,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    return _serialize_mitigation(updated)


# ---------------------------------------------------------------------------
# Live Server-Sent Events (SSE) Stream
# ---------------------------------------------------------------------------
@router.get("/stream/events", tags=["Real-Time Stream"])
async def stream_events(request: Request):
    """Stream real-time telemetry, threat alerts, incidents, and notification deliveries over SSE."""
    sub = event_bus.subscribe()
    _, queue = sub

    async def event_generator():
        try:
            yield ":ok\n\n"
            yield format_sse(
                "connected",
                {"status": "live", "subscribers": event_bus.subscriber_count()},
            )
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield format_sse(msg["type"], msg)
                except asyncio.TimeoutError:
                    yield format_sse("heartbeat", {"subscribers": event_bus.subscriber_count()})
        finally:
            event_bus.unsubscribe(sub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ---------------------------------------------------------------------------
# Identity Upgrades: TOTP MFA, Active Sessions & OAuth2 Status
# ---------------------------------------------------------------------------
@router.post("/auth/mfa/setup", tags=["Identity & MFA"])
def mfa_setup(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    if principal.auth_type != "jwt":
        raise HTTPException(status_code=400, detail="JWT authentication required")
    user = db.get(User, principal.id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    secret = generate_totp_secret()
    user.encrypted_totp_secret = encrypt_secret(secret)
    user.mfa_enabled = False
    db.commit()
    return {
        "secret": secret,
        "otpauth_uri": build_totp_uri(secret, user.email),
        "issuer": "PulseOps AI",
        "period": 30,
        "digits": 6,
    }


@router.post("/auth/mfa/enable", tags=["Identity & MFA"])
def mfa_enable(
    payload: MfaVerifyRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if principal.auth_type != "jwt":
        raise HTTPException(status_code=400, detail="JWT authentication required")
    user = db.get(User, principal.id)
    if not user or not user.encrypted_totp_secret:
        raise HTTPException(status_code=400, detail="Call /auth/mfa/setup first")
    secret = decrypt_secret(user.encrypted_totp_secret)
    if not verify_totp_code(secret, payload.code):
        raise HTTPException(status_code=400, detail="Invalid 6-digit authenticator code")
    plain_codes, hashed_codes = generate_backup_codes(6)
    user.mfa_enabled = True
    user.backup_code_hashes = hashed_codes
    db.commit()
    append_audit_log(db, actor=user.email, actor_role=user.role, action="auth.mfa_enabled", resource_type="user", resource_id=user.id)
    return {"mfa_enabled": True, "backup_codes": plain_codes}


@router.post("/auth/mfa/disable", tags=["Identity & MFA"])
def mfa_disable(
    payload: MfaVerifyRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if principal.auth_type != "jwt":
        raise HTTPException(status_code=400, detail="JWT authentication required")
    user = db.get(User, principal.id)
    if not user or not user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is not currently enabled")
    secret = decrypt_secret(user.encrypted_totp_secret)
    ok_totp = verify_totp_code(secret, payload.code)
    ok_backup, _ = verify_and_consume_backup_code(payload.code, list(user.backup_code_hashes or []))
    if not (ok_totp or ok_backup):
        raise HTTPException(status_code=401, detail="Invalid MFA or recovery code")
    user.mfa_enabled = False
    user.encrypted_totp_secret = ""
    user.backup_code_hashes = []
    db.commit()
    append_audit_log(db, actor=user.email, actor_role=user.role, action="auth.mfa_disabled", resource_type="user", resource_id=user.id)
    return {"mfa_enabled": False}


@router.get("/auth/sessions", tags=["Identity & MFA"])
def list_sessions(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    if principal.auth_type != "jwt":
        raise HTTPException(status_code=400, detail="JWT authentication required")
    rows = db.execute(
        select(UserSession).where(UserSession.user_id == principal.id).order_by(desc(UserSession.last_seen_at)).limit(30)
    ).scalars().all()
    return [
        {
            "id": s.id,
            "device_label": s.device_label,
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "is_current": bool(principal.jti and s.jti == principal.jti),
            "is_revoked": s.is_revoked,
            "created_at": s.created_at.isoformat(),
            "last_seen_at": s.last_seen_at.isoformat(),
            "expires_at": s.expires_at.isoformat(),
        }
        for s in rows
    ]


@router.delete("/auth/sessions/{session_id}", tags=["Identity & MFA"])
def revoke_session(
    session_id: str,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    sess = db.get(UserSession, session_id)
    if not sess or (sess.user_id != principal.id and principal.role != "admin"):
        raise HTTPException(status_code=404, detail="Session not found")
    sess.is_revoked = True
    db.commit()
    append_audit_log(db, actor=principal.email, actor_role=principal.role, action="auth.session_revoked", resource_type="user_session", resource_id=session_id)
    return {"revoked": True, "id": session_id}


@router.get("/auth/oauth/providers", tags=["Identity & MFA"])
def list_oauth_providers() -> list[dict[str, Any]]:
    return get_oauth_providers_status()


def _oauth_cookie_secure() -> bool:
    return get_settings().oauth_redirect_base_url.lower().startswith("https://")


@router.get("/auth/oauth/{provider}/start", tags=["Identity & MFA"])
def oauth_start(
    provider: str,
    redirect: bool = Query(default=False),
    link: bool = Query(default=False),
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Initiate OAuth 2.0 PKCE (S256) flow with a browser-bound HttpOnly CSRF state cookie."""
    link_user_id: str | None = None
    if link:
        # Linking requires an authenticated JWT session so users prove ownership of
        # their existing password account before attaching Google or GitHub.
        principal = get_current_principal(authorization=authorization, x_api_key=None, db=db)
        if principal.auth_type != "jwt":
            raise HTTPException(status_code=400, detail="JWT authentication required to link an OAuth provider")
        link_user_id = principal.id

    try:
        data = create_oauth_authorization(provider.lower(), link_user_id=link_user_id)
    except OAuthNotConfiguredError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except OAuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    resp: RedirectResponse | JSONResponse = (
        RedirectResponse(url=data["authorization_url"], status_code=302)
        if redirect
        else JSONResponse(content=data)
    )
    resp.set_cookie(
        key=OAUTH_STATE_COOKIE,
        value=data["state"],
        max_age=OAUTH_STATE_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_oauth_cookie_secure(),
        path="/api/v1/auth/oauth",
    )
    return resp


@router.get("/auth/oauth/{provider}/callback", tags=["Identity & MFA"])
async def oauth_callback(
    provider: str,
    request: Request,
    code: str = Query(default=""),
    state: str = Query(default=""),
    error: str = Query(default=""),
    db: Session = Depends(get_db),
):
    """Validate browser-bound state cookie + single-use state, exchange PKCE code, and never auto-link unlinked password accounts by email."""
    provider = provider.lower()
    frontend = get_settings().frontend_base_url.rstrip("/")

    def _clear_cookie(resp: RedirectResponse) -> RedirectResponse:
        resp.delete_cookie(
            key=OAUTH_STATE_COOKIE,
            path="/api/v1/auth/oauth",
            httponly=True,
            samesite="lax",
            secure=_oauth_cookie_secure(),
        )
        return resp

    def _error_redirect(msg: str) -> RedirectResponse:
        return _clear_cookie(RedirectResponse(url=f"{frontend}/#{urlencode({'oauth_error': msg})}", status_code=302))

    if error:
        return _error_redirect(f"{provider}_denied:{error}")

    cookie_state = request.cookies.get(OAUTH_STATE_COOKIE)
    try:
        state_record = consume_oauth_state(provider, state, cookie_state=cookie_state)
        profile = await exchange_code_for_profile(
            provider,
            code,
            str(state_record["code_verifier"]),
        )
    except OAuthNotConfiguredError as exc:
        return _error_redirect(str(exc))
    except OAuthError as exc:
        return _error_redirect(str(exc))

    email = profile["email"]
    provider_uid = profile["provider_user_id"]
    if not provider_uid:
        return _error_redirect("Provider response missing user identifier")

    link_user_id = state_record.get("link_user_id")
    existing_identity = db.execute(
        select(OAuthIdentity).where(
            OAuthIdentity.provider == provider,
            OAuthIdentity.provider_user_id == provider_uid,
        )
    ).scalar_one_or_none()

    is_new_user = False
    audit_action = "auth.oauth_login"

    if link_user_id:
        # Explicit authenticated linking flow: attach provider identity to signed-in user.
        user = db.get(User, link_user_id)
        if not user or not user.is_active:
            return _error_redirect("Authenticated user not found or inactive")
        if existing_identity and existing_identity.user_id != user.id:
            return _error_redirect(f"This {provider.title()} account is already linked to another user.")
        if existing_identity is None:
            db.add(
                OAuthIdentity(
                    user_id=user.id,
                    provider=provider,
                    provider_user_id=provider_uid,
                    email=email,
                )
            )
            db.commit()
        audit_action = "auth.oauth_linked"
    elif existing_identity is not None:
        user = db.get(User, existing_identity.user_id)
        if not user or not user.is_active:
            return _error_redirect("Account is inactive")
        if user.mfa_enabled:
            append_audit_log(
                db,
                actor=user.email,
                actor_role=user.role,
                action="auth.oauth_mfa_blocked",
                resource_type="user",
                resource_id=user.id,
                outcome="failure",
                details={"provider": provider},
            )
            return _error_redirect("MFA_REQUIRED: Sign in with your password and TOTP authenticator code.")
    else:
        # Prevent pre-account takeover: NEVER auto-link an OAuth identity to an existing
        # password/other-provider account based on matching email alone.
        email_owner = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if email_owner is not None:
            append_audit_log(
                db,
                actor=email,
                actor_role=email_owner.role,
                action="auth.oauth_email_collision_blocked",
                resource_type="user",
                resource_id=email_owner.id,
                outcome="failure",
                details={"provider": provider, "existing_auth_provider": email_owner.auth_provider},
            )
            return _error_redirect(
                "ACCOUNT_EXISTS_LINK_REQUIRED: An account already exists for this email. "
                f"Sign in with your existing method first, then link {provider.title()} from Identity & MFA."
            )

        is_new_user = True
        user = User(
            email=email,
            full_name=profile["full_name"],
            role="viewer",
            auth_provider=provider,
            password_hash=hash_password(secrets.token_urlsafe(32)),
        )
        db.add(user)
        db.flush()
        db.add(
            OAuthIdentity(
                user_id=user.id,
                provider=provider,
                provider_user_id=provider_uid,
                email=email,
            )
        )
        db.commit()
        db.refresh(user)

    token = _issue_session_token(request, db, user, mfa_verified=False)
    append_audit_log(
        db,
        actor=user.email,
        actor_role=user.role,
        action=audit_action,
        resource_type="user",
        resource_id=user.id,
        details={"provider": provider, "created_viewer_account": is_new_user},
    )
    # Return token via URL fragment (#) so it is never sent in HTTP logs or Referer headers.
    return _clear_cookie(RedirectResponse(url=f"{frontend}/#{urlencode({'oauth_token': token})}", status_code=302))


@router.get("/auth/oauth/identities", tags=["Identity & MFA"])
def list_linked_oauth_identities(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    if principal.auth_type != "jwt":
        raise HTTPException(status_code=400, detail="JWT authentication required")
    rows = db.execute(
        select(OAuthIdentity).where(OAuthIdentity.user_id == principal.id).order_by(OAuthIdentity.created_at.asc())
    ).scalars().all()
    return [
        {
            "id": r.id,
            "provider": r.provider,
            "email": r.email,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.delete("/auth/oauth/identities/{provider}", tags=["Identity & MFA"])
def unlink_oauth_identity(
    provider: str,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if principal.auth_type != "jwt":
        raise HTTPException(status_code=400, detail="JWT authentication required")
    provider = provider.lower()
    user = db.get(User, principal.id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    rows = db.execute(
        select(OAuthIdentity).where(OAuthIdentity.user_id == principal.id)
    ).scalars().all()
    target = next((r for r in rows if r.provider == provider), None)
    if not target:
        raise HTTPException(status_code=404, detail=f"No linked {provider} identity found")
    if user.auth_provider != "local" and len(rows) <= 1:
        raise HTTPException(
            status_code=409,
            detail="Cannot unlink your only sign-in method without another linked provider.",
        )

    db.delete(target)
    db.commit()
    append_audit_log(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.oauth_unlinked",
        resource_type="user",
        resource_id=user.id,
        details={"provider": provider},
    )
    return {"unlinked": True, "provider": provider}


# ---------------------------------------------------------------------------
# Real-Time Alerting & Notification Engine
# ---------------------------------------------------------------------------
@router.get("/alerts/channels", tags=["Alerting"])
def list_alert_channels(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(AlertChannel).order_by(desc(AlertChannel.created_at))).scalars().all()
    return [
        {
            "id": c.id,
            "name": c.name,
            "channel_type": c.channel_type,
            "target_preview": c.target_preview,
            "min_severity": c.min_severity,
            "is_enabled": c.is_enabled,
            "created_by": c.created_by,
            "created_at": c.created_at.isoformat(),
        }
        for c in rows
    ]


@router.post("/alerts/channels", status_code=status.HTTP_201_CREATED, tags=["Alerting"])
def create_alert_channel(
    payload: AlertChannelCreateRequest,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.channel_type != "email_log":
        try:
            validate_target_url(payload.target)
        except SSRFValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    ch = AlertChannel(
        name=payload.name.strip(),
        channel_type=payload.channel_type,
        encrypted_target=encrypt_secret(payload.target.strip()),
        target_preview=mask_alert_target(payload.channel_type, payload.target),
        min_severity=payload.min_severity,
        is_enabled=True,
        created_by=principal.email,
    )
    db.add(ch)
    db.commit()
    db.refresh(ch)
    append_audit_log(db, actor=principal.email, actor_role=principal.role, action="alert_channel.create", resource_type="alert_channel", resource_id=ch.id, details={"name": ch.name, "type": ch.channel_type})
    return {
        "id": ch.id,
        "name": ch.name,
        "channel_type": ch.channel_type,
        "target_preview": ch.target_preview,
        "min_severity": ch.min_severity,
        "is_enabled": ch.is_enabled,
        "created_at": ch.created_at.isoformat(),
    }


@router.delete("/alerts/channels/{channel_id}", tags=["Alerting"])
def delete_alert_channel(
    channel_id: str,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ch = db.get(AlertChannel, channel_id)
    if not ch:
        raise HTTPException(status_code=404, detail="Channel not found")
    db.delete(ch)
    db.commit()
    return {"deleted": True, "id": channel_id}


@router.post("/alerts/channels/{channel_id}/test", tags=["Alerting"])
async def test_alert_channel(channel_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    ch = db.get(AlertChannel, channel_id)
    if not ch:
        raise HTTPException(status_code=404, detail="Channel not found")
    d = await send_test_notification(db, ch)
    return {
        "id": d.id,
        "channel_name": d.channel_name,
        "status": d.status,
        "http_status": d.http_status,
        "error_message": d.error_message,
        "created_at": d.created_at.isoformat(),
    }


@router.get("/alerts/rules", tags=["Alerting"])
def list_alert_rules(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(AlertRule).order_by(desc(AlertRule.created_at))).scalars().all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "event_type": r.event_type,
            "min_severity": r.min_severity,
            "cooldown_seconds": r.cooldown_seconds,
            "escalate_after_minutes": r.escalate_after_minutes,
            "channel_ids": r.channel_ids or [],
            "is_enabled": r.is_enabled,
            "last_triggered_at": r.last_triggered_at.isoformat() if r.last_triggered_at else None,
        }
        for r in rows
    ]


@router.post("/alerts/rules", status_code=status.HTTP_201_CREATED, tags=["Alerting"])
def create_alert_rule(
    payload: AlertRuleCreateRequest,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    r = AlertRule(
        name=payload.name.strip(),
        event_type=payload.event_type,
        min_severity=payload.min_severity,
        cooldown_seconds=payload.cooldown_seconds,
        escalate_after_minutes=payload.escalate_after_minutes,
        channel_ids=payload.channel_ids,
        is_enabled=True,
    )
    db.add(r)
    db.commit()
    db.refresh(r)
    append_audit_log(db, actor=principal.email, actor_role=principal.role, action="alert_rule.create", resource_type="alert_rule", resource_id=r.id, details={"name": r.name})
    return {
        "id": r.id,
        "name": r.name,
        "event_type": r.event_type,
        "min_severity": r.min_severity,
        "cooldown_seconds": r.cooldown_seconds,
        "escalate_after_minutes": r.escalate_after_minutes,
        "channel_ids": r.channel_ids or [],
        "is_enabled": r.is_enabled,
    }


@router.patch("/alerts/rules/{rule_id}", tags=["Alerting"])
def update_alert_rule(
    rule_id: str,
    payload: AlertRuleUpdateRequest,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    r = db.get(AlertRule, rule_id)
    if not r:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    for k, v in payload.model_dump(exclude_none=True).items():
        setattr(r, k, v)
    db.commit()
    db.refresh(r)
    return {
        "id": r.id,
        "name": r.name,
        "event_type": r.event_type,
        "min_severity": r.min_severity,
        "cooldown_seconds": r.cooldown_seconds,
        "escalate_after_minutes": r.escalate_after_minutes,
        "is_enabled": r.is_enabled,
    }


@router.delete("/alerts/rules/{rule_id}", tags=["Alerting"])
def delete_alert_rule(
    rule_id: str,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    r = db.get(AlertRule, rule_id)
    if not r:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    db.delete(r)
    db.commit()
    return {"deleted": True, "id": rule_id}


@router.get("/alerts/deliveries", tags=["Alerting"])
def list_alert_deliveries(limit: int = Query(default=40, ge=1, le=200), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(AlertDelivery).order_by(desc(AlertDelivery.created_at)).limit(limit)).scalars().all()
    return [
        {
            "id": d.id,
            "channel_name": d.channel_name,
            "channel_type": d.channel_type,
            "dedup_key": d.dedup_key,
            "severity": d.severity,
            "title": d.title,
            "message": d.message,
            "status": d.status,
            "http_status": d.http_status,
            "error_message": d.error_message,
            "escalation_level": d.escalation_level,
            "created_at": d.created_at.isoformat(),
        }
        for d in rows
    ]


@router.get("/alerts/stats", tags=["Alerting"])
def alert_stats(db: Session = Depends(get_db)) -> dict[str, Any]:
    return compute_alert_stats(db)


# ---------------------------------------------------------------------------
# Historical Reliability Reports & Exports
# ---------------------------------------------------------------------------
@router.get("/reports/reliability", tags=["Reports"])
def reliability_report(days: int = Query(default=30, ge=7, le=90), db: Session = Depends(get_db)) -> dict[str, Any]:
    return build_reliability_report(db, days=days)


@router.get("/reports/reliability/export.csv", tags=["Reports"])
def reliability_report_csv(days: int = Query(default=30, ge=7, le=90), db: Session = Depends(get_db)):
    report = build_reliability_report(db, days=days)
    csv_text = export_report_csv(report)
    return PlainTextResponse(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="pulseops-reliability-{days}d.csv"'},
    )


@router.get("/reports/reliability/export.html", tags=["Reports"])
def reliability_report_html(days: int = Query(default=30, ge=7, le=90), db: Session = Depends(get_db)):
    report = build_reliability_report(db, days=days)
    return HTMLResponse(content=export_report_html(report))


def _serialize_incident(r: Incident) -> dict[str, Any]:
    return {
        "id": r.id,
        "fingerprint": r.fingerprint,
        "title": r.title,
        "summary": r.summary,
        "category": r.category,
        "severity": r.severity,
        "status": r.status,
        "endpoint_id": r.endpoint_id,
        "assigned_to": r.assigned_to,
        "occurrence_count": r.occurrence_count,
        "root_cause_hypothesis": r.root_cause_hypothesis,
        "ai_confidence": r.ai_confidence,
        "detected_at": r.detected_at.isoformat(),
        "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
        "mttd_seconds": r.mttd_seconds,
        "mttr_seconds": r.mttr_seconds,
    }


def _serialize_agent_run(r: AgentRun) -> dict[str, Any]:
    return {
        "id": r.id,
        "incident_id": r.incident_id,
        "provider": r.provider,
        "status": r.status,
        "triggered_by": r.triggered_by,
        "executive_summary": r.executive_summary,
        "root_cause": r.root_cause,
        "confidence_score": r.confidence_score,
        "agent_steps": r.agent_steps or [],
        "evidence_refs": r.evidence_refs or [],
        "recommended_actions": r.recommended_actions or [],
        "duration_ms": r.duration_ms,
        "created_at": r.created_at.isoformat(),
    }


def _serialize_mitigation(r: MitigationAction) -> dict[str, Any]:
    return {
        "id": r.id,
        "incident_id": r.incident_id,
        "agent_run_id": r.agent_run_id,
        "action_type": r.action_type,
        "target": r.target,
        "reason": r.reason,
        "risk_level": r.risk_level,
        "status": r.status,
        "requested_by": r.requested_by,
        "decided_by": r.decided_by,
        "decision_note": r.decision_note,
        "created_at": r.created_at.isoformat(),
        "executed_at": r.executed_at.isoformat() if r.executed_at else None,
    }
