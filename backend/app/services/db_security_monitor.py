"""Database Security & Activity Anomaly Detection Engine."""

from __future__ import annotations

import hashlib
from typing import Any

from app.core.config import get_settings
from app.core.security import encryption_key_source
from app.db.database import check_db_health


def evaluate_db_activity(
    *,
    actor: str,
    event_type: str,
    table_name: str,
    rows_affected: int,
    query_sample: str = "",
    hour_utc: int = 12,
    failed_attempts: int = 0,
) -> dict[str, Any]:
    """Score database operations for abnormal exports, privilege changes, or unauthorized access."""
    score = 0.0
    reasons: list[str] = []

    if event_type == "mass_export" or rows_affected >= 5000:
        score += 55.0 if rows_affected >= 5000 else 42.0
        reasons.append(f"Large data extraction ({rows_affected:,} rows from {table_name})")
        if rows_affected >= 20000:
            score += 22.0
            reasons.append("Volume exceeds critical exfiltration threshold (20,000 rows)")

    if event_type == "privilege_change":
        score += 68.0
        reasons.append(f"Role or privilege modification executed by {actor}")

    if event_type == "unauthorized_access" or failed_attempts >= 5:
        score += min(85.0, 40.0 + failed_attempts * 6.0)
        reasons.append(f"Repeated unauthorized database access ({failed_attempts} attempts)")

    if event_type == "sqli_probe":
        score += 88.0
        reasons.append("Suspicious SQL pattern intercepted by parameterized query boundary")

    if event_type == "schema_change":
        score += 52.0
        reasons.append(f"DDL/schema alteration detected on {table_name}")

    # Off-hours behavioral multiplier (UTC 00:00-04:59)
    if 0 <= hour_utc <= 4 and score >= 30:
        score += 12.0
        reasons.append("Off-hours sensitive activity window (00:00–05:00 UTC)")

    score = round(min(100.0, score), 1)
    if score >= 80:
        severity = "critical"
    elif score >= 60:
        severity = "high"
    elif score >= 35:
        severity = "medium"
    else:
        severity = "low"

    fingerprint = hashlib.sha256(f"{event_type}:{table_name}:{query_sample[:120]}".encode("utf-8")).hexdigest()[:16]

    return {
        "anomaly_score": score,
        "severity": severity,
        "query_fingerprint": fingerprint,
        "reasons": reasons or ["Normal database activity within baseline"],
        "is_anomalous": score >= 35.0,
    }


def get_db_security_posture(audit_chain_status: dict[str, Any]) -> dict[str, Any]:
    settings = get_settings()
    health = check_db_health()
    return {
        "database_dialect": health.get("dialect", "unknown"),
        "database_healthy": health.get("healthy", False),
        "encryption_at_rest": {
            "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
            "scope": "Endpoint authorization headers, API credentials, secrets",
            "key_source": encryption_key_source(),
            "status": "active",
        },
        "encryption_in_transit": {
            "policy": "TLS certificate verification enforced on all outbound HTTP probes",
            "verify_tls": True,
            "status": "enforced",
        },
        "query_safety": {
            "parameterized_orm": True,
            "sql_injection_boundary": "SQLAlchemy 2.0 bound parameters",
            "status": "enforced",
        },
        "rbac": {
            "roles": ["viewer", "analyst", "admin"],
            "least_privilege": True,
            "status": "active",
        },
        "audit_chain": audit_chain_status,
        "retention_days": settings.data_retention_days,
    }
