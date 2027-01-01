"""Incident Management Engine: lifecycle, deduplication, timelines, MTTD/MTTR."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.db.models import Incident, IncidentTimeline

VALID_STATUSES = {"open", "investigating", "mitigated", "resolved"}


def create_or_deduplicate_incident(
    db: Session,
    *,
    fingerprint: str,
    title: str,
    summary: str,
    category: str = "availability",
    severity: str = "medium",
    endpoint_id: str | None = None,
    mttd_seconds: float = 15.0,
    actor: str = "system:detector",
    metadata: dict[str, Any] | None = None,
) -> tuple[Incident, bool]:
    """Create a new incident or increment an active duplicate matching the fingerprint."""
    existing = db.execute(
        select(Incident)
        .where(Incident.fingerprint == fingerprint, Incident.status.in_(["open", "investigating"]))
        .order_by(desc(Incident.detected_at))
        .limit(1)
    ).scalar_one_or_none()

    if existing is not None:
        existing.occurrence_count += 1
        existing.summary = summary or existing.summary
        # Escalate severity if newly observed signal is more severe
        order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        if order.get(severity, 1) > order.get(existing.severity, 1):
            existing.severity = severity
        existing.updated_at = datetime.now(timezone.utc)
        db.add(
            IncidentTimeline(
                incident_id=existing.id,
                actor=actor,
                event_type="alert",
                message=f"Deduplicated repeat signal (#{existing.occurrence_count}): {title}",
                metadata_json=metadata or {},
            )
        )
        db.commit()
        db.refresh(existing)
        return existing, False

    inc = Incident(
        fingerprint=fingerprint,
        title=title[:240],
        summary=summary,
        category=category,
        severity=severity,
        status="open",
        endpoint_id=endpoint_id,
        mttd_seconds=round(max(1.0, mttd_seconds), 1),
        detected_at=datetime.now(timezone.utc),
    )
    db.add(inc)
    db.flush()
    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=actor,
            event_type="created",
            message=f"Incident created ({severity.upper()} / {category}): {title}",
            metadata_json=metadata or {},
        )
    )
    db.commit()
    db.refresh(inc)
    from app.core.events import event_bus
    event_bus.publish(
        "incident",
        {
            "id": inc.id,
            "title": inc.title,
            "severity": inc.severity,
            "category": inc.category,
            "status": inc.status,
            "occurrence_count": inc.occurrence_count,
        },
    )
    return inc, True


def transition_incident_status(
    db: Session,
    incident: Incident,
    new_status: str,
    *,
    actor: str,
    note: str = "",
    assigned_to: str | None = None,
) -> Incident:
    if new_status not in VALID_STATUSES:
        raise ValueError(f"Unsupported incident status: {new_status}")

    now = datetime.now(timezone.utc)
    prev = incident.status
    incident.status = new_status
    if assigned_to is not None:
        incident.assigned_to = assigned_to
    if new_status == "investigating" and incident.acknowledged_at is None:
        incident.acknowledged_at = now
    if new_status == "resolved":
        incident.resolved_at = now
        detected = incident.detected_at
        if detected.tzinfo is None:
            detected = detected.replace(tzinfo=timezone.utc)
        incident.mttr_seconds = round(max(1.0, (now - detected).total_seconds()), 1)

    incident.updated_at = now
    msg = f"Status changed: {prev} → {new_status}"
    if note:
        msg = f"{msg} — {note}"
    db.add(
        IncidentTimeline(
            incident_id=incident.id,
            actor=actor,
            event_type="status",
            message=msg,
            metadata_json={"from": prev, "to": new_status},
        )
    )
    db.commit()
    db.refresh(incident)
    return incident


def compute_reliability_kpis(db: Session) -> dict[str, Any]:
    incidents = db.execute(select(Incident)).scalars().all()
    if not incidents:
        return {
            "total_incidents": 0,
            "active_incidents": 0,
            "critical_open": 0,
            "avg_mttd_seconds": 0.0,
            "avg_mttr_seconds": 0.0,
        }
    active = [i for i in incidents if i.status in {"open", "investigating"}]
    critical_open = sum(1 for i in active if i.severity == "critical")
    mttds = [i.mttd_seconds for i in incidents if i.mttd_seconds]
    mttrs = [i.mttr_seconds for i in incidents if i.mttr_seconds]
    return {
        "total_incidents": len(incidents),
        "active_incidents": len(active),
        "critical_open": critical_open,
        "avg_mttd_seconds": round(sum(mttds) / len(mttds), 1) if mttds else 0.0,
        "avg_mttr_seconds": round(sum(mttrs) / len(mttrs), 1) if mttrs else 0.0,
    }
