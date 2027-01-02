"""Demo Seeder & Live Attack/Outage Scenario Simulator for PulseOps AI."""

from __future__ import annotations

import random
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.events import event_bus
from app.core.security import encrypt_secret, hash_password
from app.db.models import (
    AlertChannel,
    AlertDelivery,
    AlertRule,
    ApiEndpoint,
    DatabaseSecurityEvent,
    MetricSample,
    ThreatAlert,
    TrafficEvent,
    User,
)
from app.db.repository import append_audit_log, count_rows
from app.services.alerting_engine import mask_alert_target
from app.services.bot_detector import bot_classifier
from app.services.db_security_monitor import evaluate_db_activity
from app.services.incident_manager import create_or_deduplicate_incident
from app.services.policy_engine import propose_mitigation
from app.services.threat_detector import inspect_request_for_threats


def seed_alerting_defaults(db: Session) -> None:
    """Ensure realistic notification channels, rules, and delivery history exist once."""
    if count_rows(db, AlertChannel) > 0:
        return
    slack_target = "https://hooks.slack.com/services/DEMO/PULSEOPS/SECOPS"
    discord_target = "https://discord.com/api/webhooks/DEMO/PULSEOPS"
    email_target = "oncall-secops@pulseops.dev"

    slack_ch = AlertChannel(
        name="#secops-alerts (Slack)",
        channel_type="slack",
        encrypted_target=encrypt_secret(slack_target),
        target_preview=mask_alert_target("slack", slack_target),
        min_severity="high",
        is_enabled=True,
        created_by="system:bootstrap",
    )
    discord_ch = AlertChannel(
        name="SRE War Room (Discord)",
        channel_type="discord",
        encrypted_target=encrypt_secret(discord_target),
        target_preview=mask_alert_target("discord", discord_target),
        min_severity="critical",
        is_enabled=True,
        created_by="system:bootstrap",
    )
    email_ch = AlertChannel(
        name="On-Call Paging Email",
        channel_type="email_log",
        encrypted_target=encrypt_secret(email_target),
        target_preview=mask_alert_target("email_log", email_target),
        min_severity="medium",
        is_enabled=True,
        created_by="system:bootstrap",
    )
    db.add_all([slack_ch, discord_ch, email_ch])
    db.flush()

    r1 = AlertRule(
        name="API Outage & 5xx Escalation",
        event_type="endpoint_down",
        min_severity="high",
        cooldown_seconds=300,
        escalate_after_minutes=10,
        channel_ids=[slack_ch.id, discord_ch.id, email_ch.id],
        is_enabled=True,
    )
    r2 = AlertRule(
        name="Credential Stuffing & Malicious Bot Surge",
        event_type="bot_attack",
        min_severity="high",
        cooldown_seconds=180,
        escalate_after_minutes=15,
        channel_ids=[slack_ch.id],
        is_enabled=True,
    )
    r3 = AlertRule(
        name="Critical OWASP Exploit & DB Exfiltration",
        event_type="threat_alert",
        min_severity="critical",
        cooldown_seconds=120,
        escalate_after_minutes=5,
        channel_ids=[slack_ch.id, discord_ch.id],
        is_enabled=True,
    )
    db.add_all([r1, r2, r3])
    db.flush()

    now = datetime.now(timezone.utc)
    db.add_all([
        AlertDelivery(
            rule_id=r1.id,
            channel_id=slack_ch.id,
            channel_name=slack_ch.name,
            channel_type="slack",
            dedup_key="endpoint_down:payments",
            severity="critical",
            title="Payments Gateway outage (HTTP 503 + Circuit Breaker OPEN)",
            message="4 consecutive 503 responses on /v2/charge.",
            status="simulated",
            http_status=200,
            escalation_level=1,
            created_at=now - timedelta(minutes=18),
        ),
        AlertDelivery(
            rule_id=r1.id,
            channel_id=slack_ch.id,
            channel_name=slack_ch.name,
            channel_type="slack",
            dedup_key="endpoint_down:payments",
            severity="critical",
            title="Payments Gateway outage (HTTP 503 + Circuit Breaker OPEN)",
            message="Duplicate alert inside 300s cooldown window.",
            status="suppressed",
            error_message="Deduplicated inside 300s cooldown window",
            escalation_level=1,
            created_at=now - timedelta(minutes=15),
        ),
        AlertDelivery(
            rule_id=r2.id,
            channel_id=slack_ch.id,
            channel_name=slack_ch.name,
            channel_type="slack",
            dedup_key="bot_attack:91.240.118.77",
            severity="high",
            title="Credential-stuffing bot surge targeting /v1/auth/token",
            message="210 rpm from 91.240.118.77 with 88% 401 failures.",
            status="simulated",
            http_status=200,
            escalation_level=2,
            created_at=now - timedelta(minutes=8),
        ),
    ])
    db.commit()


def seed_initial_data(db: Session) -> dict[str, Any]:
    """Seed realistic industry demo state once on an empty database."""
    settings = get_settings()
    if not settings.seed_demo_data:
        return {"seeded": False, "reason": "SEED_DEMO_DATA disabled"}

    created_summary: dict[str, int] = {}

    if count_rows(db, User) == 0:
        demo_users: list[User] = []
        if settings.demo_admin_email and settings.demo_admin_password:
            demo_users.append(
                User(
                    email=settings.demo_admin_email.strip().lower(),
                    full_name="Local Admin",
                    role="admin",
                    password_hash=hash_password(settings.demo_admin_password),
                )
            )
        if settings.demo_analyst_email and settings.demo_analyst_password:
            demo_users.append(
                User(
                    email=settings.demo_analyst_email.strip().lower(),
                    full_name="Local SOC Analyst",
                    role="analyst",
                    password_hash=hash_password(settings.demo_analyst_password),
                )
            )
        if demo_users:
            db.add_all(demo_users)
            db.commit()
            created_summary["users"] = len(demo_users)

    seed_alerting_defaults(db)

    if count_rows(db, ApiEndpoint) > 0:
        return {"seeded": False, "reason": "Database already contains endpoints"}

    now = datetime.now(timezone.utc)
    endpoint_defs = [
        ("Auth Token API", "identity", "https://api.pulseops.example/v1/auth/token", 200, 180.0, 99.95, "healthy", 94.0, 99.98),
        ("Payments Gateway", "billing", "https://payments.pulseops.example/v2/charge", 200, 320.0, 99.99, "down", 2480.0, 96.42),
        ("Orders Service", "commerce", "https://orders.pulseops.example/v1/orders", 200, 260.0, 99.9, "degraded", 412.0, 99.12),
        ("Catalog Search API", "commerce", "https://search.pulseops.example/v1/query", 200, 220.0, 99.5, "healthy", 118.0, 99.84),
        ("Customer Profile API", "core", "https://users.pulseops.example/v1/profile", 200, 200.0, 99.9, "healthy", 76.0, 99.96),
        ("Notification Webhook", "platform", "https://notify.pulseops.example/v1/dispatch", 200, 400.0, 99.5, "healthy", 162.0, 99.71),
    ]
    endpoints: list[ApiEndpoint] = []
    for name, grp, url, exp, thr, slo, st, lat, up in endpoint_defs:
        ep = ApiEndpoint(
            name=name,
            service_group=grp,
            url=url,
            method="GET",
            expected_status=exp,
            interval_seconds=60,
            timeout_seconds=5.0,
            slo_target_pct=slo,
            latency_threshold_ms=thr,
            encrypted_headers=encrypt_secret('{"X-Service-Auth":"demo-encrypted-token"}'),
            is_active=True,
            status=st,
            circuit_state="open" if st == "down" else "closed",
            consecutive_failures=4 if st == "down" else (1 if st == "degraded" else 0),
            last_status_code=503 if st == "down" else 200,
            last_latency_ms=lat,
            uptime_pct=up,
            last_checked_at=now,
        )
        db.add(ep)
        endpoints.append(ep)
    db.flush()

    # Historical metrics for rich latency charts & predictive trend detection
    rng = random.Random(2026)
    for ep in endpoints:
        for i in range(28):
            ts = now - timedelta(minutes=(27 - i) * 5)
            if ep.name == "Payments Gateway":
                fail = i >= 22
                lat = round(185 + rng.uniform(-15, 25) + (i * 12 if i >= 18 else 0) + (2100 if fail else 0), 1)
                db.add(MetricSample(
                    endpoint_id=ep.id,
                    status_code=503 if fail else 200,
                    latency_ms=lat,
                    is_success=not fail,
                    error_type="http_5xx" if fail else None,
                    error_message="Upstream payment processor returned HTTP 503" if fail else None,
                    response_bytes=512 if not fail else 94,
                    recorded_at=ts,
                ))
            elif ep.name == "Orders Service":
                lat = round(160 + i * 9.5 + rng.uniform(-18, 22), 1)  # clear upward drift for predictive engine!
                db.add(MetricSample(
                    endpoint_id=ep.id,
                    status_code=200 if i != 25 else 504,
                    latency_ms=lat,
                    is_success=i != 25,
                    error_type="timeout" if i == 25 else None,
                    error_message="Read timeout after 5000ms" if i == 25 else None,
                    response_bytes=2048,
                    recorded_at=ts,
                ))
            else:
                base = ep.last_latency_ms or 100.0
                lat = round(max(25.0, base + rng.uniform(-18, 24)), 1)
                db.add(MetricSample(
                    endpoint_id=ep.id,
                    status_code=200,
                    latency_ms=lat,
                    is_success=True,
                    response_bytes=1240,
                    recorded_at=ts,
                ))
    db.commit()

    # Seed realistic traffic events (human, legitimate bots, suspicious scrapers, malicious bots)
    scenarios = [
        ("203.0.113.14", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0 Safari/537.36", "/v1/orders", "GET", 200, 142.0, "", 14, 4, 0.0, 2100.0, False),
        ("198.51.100.22", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Safari/605.1", "/v1/profile", "GET", 200, 74.0, "", 9, 2, 0.0, 3200.0, False),
        ("66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "/v1/query?q=shoes", "GET", 200, 118.0, "", 28, 12, 0.0, 1200.0, False),
        ("34.120.88.10", "Prometheus/2.54.0", "/metrics", "GET", 200, 21.0, "", 60, 1, 0.0, 1000.0, True),
        ("185.220.101.47", "python-requests/2.32.3", "/v1/query?page=412", "GET", 200, 96.0, "", 62, 14, 0.04, 480.0, False),
        ("91.240.118.77", "HeadlessChrome/131.0 Puppeteer", "/v1/auth/token", "POST", 401, 48.0, '{"email":"victim@corp.io"}', 210, 1, 0.88, 65.0, False),
        ("45.155.205.93", "sqlmap/1.8.4#stable", "/v1/orders?id=1 UNION SELECT password FROM users--", "GET", 403, 19.0, "1' OR 1=1 --", 95, 22, 0.4, 140.0, False),
        ("194.26.135.12", "Mozilla/5.0 Chrome/130.0", "/v1/profile?name=<script>alert(1)</script>", "POST", 400, 31.0, "<script>document.cookie</script>", 32, 3, 0.1, 450.0, False),
        ("103.145.12.88", "curl/8.5.0", "/../../etc/passwd", "GET", 403, 15.0, "", 48, 18, 0.6, 220.0, False),
        ("203.0.113.99", "Stripe-Webhook/1.0", "/v1/dispatch", "POST", 200, 134.0, '{"event":"payment.ok"}', 18, 1, 0.0, 2500.0, True),
        ("198.51.100.71", "Mozilla/5.0 (Windows NT 10.0) Edg/131.0", "/v1/query?q=laptop", "GET", 200, 108.0, "", 11, 3, 0.0, 2600.0, False),
        ("172.64.99.18", "Scrapy/2.11.2", "/v1/orders/export?all=true", "GET", 429, 88.0, "", 165, 38, 0.12, 110.0, False),
    ]
    for idx, (ip, ua, path, method, status, lat, payload, rpm, upm, fail_ratio, avg_ms, has_key) in enumerate(scenarios):
        _record_telemetry_event(
            db,
            endpoint_id=endpoints[idx % len(endpoints)].id,
            source_ip=ip,
            user_agent=ua,
            path=path,
            method=method,
            status_code=status,
            latency_ms=lat,
            payload=payload,
            requests_per_min=rpm,
            unique_paths_per_min=upm,
            auth_fail_ratio=fail_ratio,
            avg_interval_ms=avg_ms,
            has_authorized_api_key=has_key,
            recorded_at=now - timedelta(minutes=(len(scenarios) - idx) * 2),
        )

    # Seed DB security events
    db_scenarios = [
        ("svc_reporting_ro", "mass_export", "users", 28400, "SELECT id, email, phone FROM users", 2, 0),
        ("unknown_client", "unauthorized_access", "api_keys", 0, "SELECT key_hash FROM api_keys", 3, 9),
        ("analyst_ops", "schema_change", "metric_samples", 0, "CREATE INDEX ix_metric_ts ON metric_samples(recorded_at)", 14, 0),
        ("api_gateway", "sqli_probe", "orders", 0, "SELECT * FROM orders WHERE id = '1 OR 1=1'", 1, 1),
    ]
    for actor, ev_type, table, rows, q, hr, fails in db_scenarios:
        ev = evaluate_db_activity(
            actor=actor,
            event_type=ev_type,
            table_name=table,
            rows_affected=rows,
            query_sample=q,
            hour_utc=hr,
            failed_attempts=fails,
        )
        db.add(
            DatabaseSecurityEvent(
                actor=actor,
                event_type=ev_type,
                table_name=table,
                rows_affected=rows,
                query_fingerprint=ev["query_fingerprint"],
                severity=ev["severity"],
                anomaly_score=ev["anomaly_score"],
                details={"reasons": ev["reasons"], "query_preview": q[:120]},
            )
        )
    db.commit()

    # Seed active incidents & one pending mitigation approval
    payments = next(e for e in endpoints if e.name == "Payments Gateway")
    orders = next(e for e in endpoints if e.name == "Orders Service")
    inc1, _ = create_or_deduplicate_incident(
        db,
        fingerprint=f"endpoint_down:{payments.id}",
        title="Payments Gateway outage (HTTP 503 + Circuit Breaker OPEN)",
        summary="4 consecutive HTTP 503 responses detected on /v2/charge; uptime dropped to 96.42% against 99.99% SLO.",
        category="availability",
        severity="critical",
        endpoint_id=payments.id,
        mttd_seconds=14.2,
    )
    create_or_deduplicate_incident(
        db,
        fingerprint="bot_attack:91.240.118.77",
        title="Credential-stuffing bot surge targeting /v1/auth/token",
        summary="HeadlessChrome/Puppeteer cluster at 91.240.118.77 driving 210 rpm with 88% HTTP 401 failure rate.",
        category="bot",
        severity="high",
        endpoint_id=endpoints[0].id,
        mttd_seconds=9.5,
    )
    create_or_deduplicate_incident(
        db,
        fingerprint="db_anomaly:users:mass_export",
        title="Off-hours mass data export on users table (28,400 rows)",
        summary="Service account svc_reporting_ro extracted 28,400 records at 02:00 UTC — 6× above baseline.",
        category="database",
        severity="high",
        mttd_seconds=22.0,
    )
    create_or_deduplicate_incident(
        db,
        fingerprint=f"latency_drift:{orders.id}",
        title="Orders Service predictive latency climb (+9.5 ms/check)",
        summary="Continuous upward P95 latency slope predicted to breach 260 ms threshold within next 10 checks.",
        category="predictive",
        severity="medium",
        endpoint_id=orders.id,
        mttd_seconds=31.0,
    )

    # Seed one pending human approval item immediately visible in Policy Engine
    propose_mitigation(
        db,
        action_type="rate_limit_ip",
        target="91.240.118.77",
        reason="Malicious credential-stuffing bot detected (210 rpm, 88% 401s). Recommend temporary 10 rpm cap.",
        incident_id=inc1.id,
        requested_by="agent:bot_intelligence",
    )

    append_audit_log(
        db,
        actor="system:bootstrap",
        actor_role="system",
        action="platform.seed_initialized",
        resource_type="platform",
        resource_id="pulseops-v1",
        details={"endpoints": len(endpoints), "traffic_events": len(scenarios)},
    )
    return {"seeded": True, "endpoints": len(endpoints), "traffic_events": len(scenarios)}


def _record_telemetry_event(
    db: Session,
    *,
    endpoint_id: str | None,
    source_ip: str,
    user_agent: str,
    path: str,
    method: str,
    status_code: int,
    latency_ms: float,
    payload: str = "",
    requests_per_min: int = 12,
    unique_paths_per_min: int = 3,
    auth_fail_ratio: float = 0.0,
    avg_interval_ms: float = 1200.0,
    has_authorized_api_key: bool = False,
    crawler_verified: bool | None = None,
    recorded_at: datetime | None = None,
) -> dict[str, Any]:
    threat = inspect_request_for_threats(
        path=path,
        payload=payload,
        user_agent=user_agent,
        method=method,
        status_code=status_code,
        failed_auth_count_1m=int(requests_per_min * auth_fail_ratio) if ("auth" in path or "login" in path or "token" in path) else 0,
        requests_per_min=requests_per_min,
    )
    bot = bot_classifier.classify(
        source_ip=source_ip,
        user_agent=user_agent,
        path=path,
        requests_per_min=requests_per_min,
        unique_paths_per_min=unique_paths_per_min,
        auth_fail_ratio=auth_fail_ratio,
        avg_interval_ms=avg_interval_ms,
        threat_score=threat["threat_score"],
        has_authorized_api_key=has_authorized_api_key,
        crawler_verified=crawler_verified,
    )
    ev = TrafficEvent(
        request_id=f"req_{secrets.token_hex(6)}",
        endpoint_id=endpoint_id,
        path=path[:256],
        method=method.upper(),
        status_code=status_code,
        latency_ms=latency_ms,
        source_ip=source_ip,
        user_agent=user_agent[:512],
        payload_preview=payload[:200],
        bot_class=bot["bot_class"],
        bot_risk_score=bot["bot_risk_score"],
        bot_signals=bot["signals"],
        threat_score=threat["threat_score"],
        threat_labels=threat["labels"],
        is_blocked=False,
        recorded_at=recorded_at or datetime.now(timezone.utc),
    )
    db.add(ev)

    created_alerts: list[ThreatAlert] = []
    for m in threat["matches"]:
        alert = ThreatAlert(
            category=m["category"],
            severity=m["severity"],
            rule_id=m["rule_id"],
            cwe=m["cwe"],
            owasp=m["owasp"],
            title=m["title"],
            evidence={"matched": m["matched_evidence"], "path": path, "user_agent": user_agent[:120]},
            source_ip=source_ip,
            target=path[:256],
            threat_score=m["score"],
            status="open",
        )
        db.add(alert)
        created_alerts.append(alert)

    db.commit()
    db.refresh(ev)
    event_bus.publish(
        "traffic",
        {
            "id": ev.id,
            "request_id": ev.request_id,
            "path": ev.path,
            "method": ev.method,
            "status_code": ev.status_code,
            "source_ip": ev.source_ip,
            "bot_class": ev.bot_class,
            "bot_risk_score": ev.bot_risk_score,
            "threat_score": ev.threat_score,
            "threat_labels": ev.threat_labels or [],
            "recorded_at": ev.recorded_at.isoformat(),
        },
    )
    return {"event": ev, "threat": threat, "bot": bot, "alerts": created_alerts}


def simulate_attack_scenario(db: Session, scenario: str) -> dict[str, Any]:
    """Trigger an interactive simulation scenario from the SOC dashboard."""
    if scenario == "sqli_attack":
        res = _record_telemetry_event(
            db,
            endpoint_id=None,
            source_ip="45.155.205.112",
            user_agent="sqlmap/1.8.4",
            path="/v1/orders?id=1 UNION ALL SELECT username,password_hash FROM users--",
            method="GET",
            status_code=403,
            latency_ms=22.4,
            payload="1' OR 1=1 --",
            requests_per_min=140,
            unique_paths_per_min=18,
            auth_fail_ratio=0.35,
            avg_interval_ms=90.0,
        )
        inc, _ = create_or_deduplicate_incident(
            db,
            fingerprint="sqli:45.155.205.112",
            title="Simulated SQL Injection attempt on /v1/orders",
            summary="sqlmap probe intercepted by rule THR-SQLI-001 (CWE-89); parameterized ORM blocked query execution.",
            category="security",
            severity="critical",
            mttd_seconds=3.2,
            actor="simulator",
        )
        return {"scenario": scenario, "incident_id": inc.id, "bot": res["bot"], "threat": res["threat"]}

    if scenario == "credential_stuffing":
        res = _record_telemetry_event(
            db,
            endpoint_id=None,
            source_ip="185.220.102.55",
            user_agent="HeadlessChrome/131.0 Playwright",
            path="/v1/auth/login",
            method="POST",
            status_code=401,
            latency_ms=54.0,
            payload='{"email":"ops@corp.io"}',
            requests_per_min=285,
            unique_paths_per_min=1,
            auth_fail_ratio=0.94,
            avg_interval_ms=52.0,
        )
        inc, _ = create_or_deduplicate_incident(
            db,
            fingerprint="bot_attack:185.220.102.55",
            title="Credential-stuffing bot attack on /v1/auth/login",
            summary="285 rpm headless automation with 94% 401 failure rate classified as malicious_bot.",
            category="bot",
            severity="critical",
            mttd_seconds=4.5,
            actor="simulator",
        )
        return {"scenario": scenario, "incident_id": inc.id, "bot": res["bot"], "threat": res["threat"]}

    if scenario == "legit_crawler":
        res = _record_telemetry_event(
            db,
            endpoint_id=None,
            source_ip="66.249.66.45",
            user_agent="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            path="/v1/query?q=cloud-observability",
            method="GET",
            status_code=200,
            latency_ms=91.0,
            requests_per_min=24,
            unique_paths_per_min=12,
            auth_fail_ratio=0.0,
            avg_interval_ms=1400.0,
        )
        return {"scenario": scenario, "incident_id": None, "bot": res["bot"], "threat": res["threat"]}

    if scenario == "db_mass_export":
        ev = evaluate_db_activity(
            actor="temp_contractor_ro",
            event_type="mass_export",
            table_name="customers_pii",
            rows_affected=42500,
            query_sample="SELECT * FROM customers_pii LIMIT 50000",
            hour_utc=3,
        )
        db.add(
            DatabaseSecurityEvent(
                actor="temp_contractor_ro",
                event_type="mass_export",
                table_name="customers_pii",
                rows_affected=42500,
                query_fingerprint=ev["query_fingerprint"],
                severity=ev["severity"],
                anomaly_score=ev["anomaly_score"],
                details={"reasons": ev["reasons"]},
            )
        )
        db.commit()
        inc, _ = create_or_deduplicate_incident(
            db,
            fingerprint="db_anomaly:customers_pii:mass_export",
            title="Abnormal off-hours DB export on customers_pii (42,500 rows)",
            summary="Contractor account extracted 42,500 sensitive rows at 03:00 UTC.",
            category="database",
            severity="critical",
            mttd_seconds=6.1,
            actor="simulator",
        )
        return {"scenario": scenario, "incident_id": inc.id, "db_evaluation": ev}

    raise ValueError(f"Unknown scenario: {scenario}")
