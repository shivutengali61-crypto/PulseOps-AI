"""Real-Time Alerting & Notification Engine.

Features:
- Slack, Discord, generic JSON webhook (SSRF-guarded + Fernet-encrypted targets), and Email log channels
- Rule matching by event_type + min_severity
- Deduplication & cooldown suppression windows
- Escalation level tracking for repeat unacknowledged alerts
- Delivery audit log + live SSE broadcast
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.events import event_bus
from app.core.security import decrypt_secret
from app.db.models import AlertChannel, AlertDelivery, AlertRule
from app.services.monitoring_engine import SSRFValidationError, validate_target_url

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def mask_alert_target(channel_type: str, target: str) -> str:
    raw = (target or "").strip()
    if channel_type == "email_log":
        if "@" in raw:
            local, domain = raw.split("@", 1)
            return f"{local[:2]}***@{domain}"
        return "***"
    if len(raw) <= 22:
        return "••••••"
    return f"{raw[:22]}…{raw[-6:]}"


def _format_channel_payload(channel_type: str, title: str, message: str, severity: str, escalation_level: int) -> dict[str, Any]:
    prefix = f"[ESC-L{escalation_level}] " if escalation_level > 1 else ""
    if channel_type == "slack":
        color = {"critical": "#DC2626", "high": "#D97706", "medium": "#0284C7", "low": "#64748B"}.get(severity, "#64748B")
        return {
            "text": f"{prefix}[{severity.upper()}] {title}",
            "attachments": [
                {
                    "color": color,
                    "title": title,
                    "text": message,
                    "footer": "PulseOps AI Alert Engine",
                }
            ],
        }
    if channel_type == "discord":
        color_int = {"critical": 0xDC2626, "high": 0xD97706, "medium": 0x0284C7, "low": 0x64748B}.get(severity, 0x64748B)
        return {
            "content": f"**{prefix}[{severity.upper()}]** {title}",
            "embeds": [{"title": title, "description": message, "color": color_int}],
        }
    return {
        "source": "PulseOps AI",
        "severity": severity,
        "escalation_level": escalation_level,
        "title": title,
        "message": message,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


async def _send_to_channel(
    channel: AlertChannel,
    *,
    title: str,
    message: str,
    severity: str,
    escalation_level: int,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_private: bool | None = None,
) -> tuple[str, int | None, str | None]:
    target = decrypt_secret(channel.encrypted_target)
    if channel.channel_type == "email_log":
        # Safe local email dispatch stub (never pretends to send real SMTP without credentials)
        return "simulated", 202, f"Queued email notification to {mask_alert_target('email_log', target)}"

    if not target or ".example" in target or "/DEMO/" in target:
        return "simulated", 200, "Demo webhook target simulated cleanly (no external egress)"

    try:
        safe_url = validate_target_url(target, allow_private=allow_private)
    except SSRFValidationError as exc:
        return "failed", None, f"SSRF blocked: {exc}"

    payload = _format_channel_payload(channel.channel_type, title, message, severity, escalation_level)
    try:
        async with httpx.AsyncClient(timeout=5.0, verify=True, transport=transport) as client:
            resp = await client.post(safe_url, json=payload)
            if 200 <= resp.status_code < 300:
                return "sent", resp.status_code, None
            return "failed", resp.status_code, f"Webhook returned HTTP {resp.status_code}"
    except Exception as exc:
        return "failed", None, str(exc)[:240]


async def dispatch_alert(
    db: Session,
    *,
    event_type: str,
    severity: str,
    title: str,
    message: str,
    dedup_key: str,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_private: bool | None = None,
    force_bypass_cooldown: bool = False,
) -> list[AlertDelivery]:
    """Evaluate active AlertRules, apply deduplication/cooldown/escalation, and dispatch notifications."""
    now = datetime.now(timezone.utc)
    incoming_rank = SEVERITY_RANK.get(severity.lower(), 1)

    rules = db.execute(
        select(AlertRule).where(AlertRule.is_enabled.is_(True), AlertRule.event_type == event_type)
    ).scalars().all()
    if not rules:
        return []

    deliveries: list[AlertDelivery] = []
    for rule in rules:
        if incoming_rank < SEVERITY_RANK.get(rule.min_severity.lower(), 3):
            continue

        # Check recent delivery for deduplication / escalation
        last_delivery = db.execute(
            select(AlertDelivery)
            .where(
                AlertDelivery.rule_id == rule.id,
                AlertDelivery.dedup_key == dedup_key,
                AlertDelivery.status.in_(["sent", "simulated"]),
            )
            .order_by(desc(AlertDelivery.created_at))
            .limit(1)
        ).scalar_one_or_none()

        escalation_level = 1
        suppressed = False
        if last_delivery is not None and not force_bypass_cooldown:
            last_ts = last_delivery.created_at
            if last_ts.tzinfo is None:
                last_ts = last_ts.replace(tzinfo=timezone.utc)
            elapsed_sec = (now - last_ts).total_seconds()
            escalate_sec = max(60, rule.escalate_after_minutes * 60)
            if elapsed_sec < rule.cooldown_seconds:
                suppressed = True
            elif elapsed_sec >= escalate_sec:
                escalation_level = min(3, last_delivery.escalation_level + 1)

        channel_ids = rule.channel_ids or []
        channels = (
            db.execute(select(AlertChannel).where(AlertChannel.id.in_(channel_ids), AlertChannel.is_enabled.is_(True)))
            .scalars()
            .all()
            if channel_ids
            else []
        )
        if not channels:
            channels = list(db.execute(select(AlertChannel).where(AlertChannel.is_enabled.is_(True))).scalars().all())

        for ch in channels:
            if incoming_rank < SEVERITY_RANK.get(ch.min_severity.lower(), 1):
                continue
            if suppressed:
                status = "suppressed"
                http_code = None
                err_msg = f"Deduplicated inside {rule.cooldown_seconds}s cooldown window"
            else:
                status, http_code, err_msg = await _send_to_channel(
                    ch,
                    title=title,
                    message=message,
                    severity=severity,
                    escalation_level=escalation_level,
                    transport=transport,
                    allow_private=allow_private,
                )

            row = AlertDelivery(
                rule_id=rule.id,
                channel_id=ch.id,
                channel_name=ch.name,
                channel_type=ch.channel_type,
                dedup_key=dedup_key[:128],
                severity=severity,
                title=title[:240],
                message=message,
                status=status,
                http_status=http_code,
                error_message=err_msg,
                escalation_level=escalation_level,
                created_at=now,
            )
            db.add(row)
            deliveries.append(row)

        if not suppressed:
            rule.last_triggered_at = now

    db.commit()
    for d in deliveries:
        db.refresh(d)
        event_bus.publish(
            "alert_delivery",
            {
                "id": d.id,
                "channel_name": d.channel_name,
                "channel_type": d.channel_type,
                "severity": d.severity,
                "title": d.title,
                "status": d.status,
                "escalation_level": d.escalation_level,
            },
        )
    return deliveries


async def send_test_notification(
    db: Session,
    channel: AlertChannel,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_private: bool | None = None,
) -> AlertDelivery:
    """Send a synthetic test notification directly to verify a configured channel."""
    status, http_code, err_msg = await _send_to_channel(
        channel,
        title="PulseOps AI Test Alert",
        message=f"Verification ping for notification channel '{channel.name}' ({channel.channel_type}).",
        severity="medium",
        escalation_level=1,
        transport=transport,
        allow_private=allow_private,
    )
    row = AlertDelivery(
        rule_id=None,
        channel_id=channel.id,
        channel_name=channel.name,
        channel_type=channel.channel_type,
        dedup_key=f"test:{channel.id}",
        severity="medium",
        title="PulseOps AI Test Alert",
        message=f"Channel verification test for {channel.name}",
        status=status,
        http_status=http_code,
        error_message=err_msg,
        escalation_level=1,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    event_bus.publish("alert_delivery", {"id": row.id, "channel_name": row.channel_name, "status": row.status, "title": row.title})
    return row


def compute_alert_stats(db: Session) -> dict[str, Any]:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    all_rows = db.execute(select(AlertDelivery).order_by(desc(AlertDelivery.created_at)).limit(200)).scalars().all()
    recent = [
        r for r in all_rows
        if (r.created_at.replace(tzinfo=timezone.utc) if r.created_at.tzinfo is None else r.created_at) >= cutoff
    ]
    return {
        "total_deliveries": len(all_rows),
        "last_24h": len(recent),
        "sent": sum(1 for r in all_rows if r.status in {"sent", "simulated"}),
        "suppressed": sum(1 for r in all_rows if r.status == "suppressed"),
        "failed": sum(1 for r in all_rows if r.status == "failed"),
        "escalated": sum(1 for r in all_rows if r.escalation_level > 1),
    }
