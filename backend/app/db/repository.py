"""Repository helpers including tamper-evident SHA-256 audit log hash chaining."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.core.security import compute_audit_hash
from app.db.models import AuditLog

GENESIS_HASH = "0" * 64


def append_audit_log(
    db: Session,
    *,
    actor: str,
    action: str,
    actor_role: str = "system",
    resource_type: str = "",
    resource_id: str = "",
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append an immutable-style hash-chained audit entry."""
    last = db.execute(select(AuditLog).order_by(desc(AuditLog.seq)).limit(1)).scalar_one_or_none()
    seq = (last.seq + 1) if last else 1
    prev_hash = last.entry_hash if last else GENESIS_HASH
    created_at = datetime.now(timezone.utc)
    safe_details = details or {}

    payload = {
        "seq": seq,
        "actor": actor,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome,
        "details": safe_details,
        "created_at": created_at.isoformat(),
    }
    entry_hash = compute_audit_hash(prev_hash, payload)
    row = AuditLog(
        seq=seq,
        actor=actor,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        details=safe_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Recompute every entry hash from genesis to detect tampering or deletions."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.seq.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    expected_seq = 1

    for row in rows:
        created_iso = (
            row.created_at.replace(tzinfo=timezone.utc).isoformat()
            if row.created_at.tzinfo is None
            else row.created_at.astimezone(timezone.utc).isoformat()
        )
        if row.seq != expected_seq:
            return {
                "valid": False,
                "checked_entries": expected_seq - 1,
                "broken_at_seq": row.seq,
                "reason": f"Sequence gap detected: expected {expected_seq}, found {row.seq}",
            }
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_entries": expected_seq - 1,
                "broken_at_seq": row.seq,
                "reason": "prev_hash link mismatch — prior record may have been altered or deleted",
            }
        payload = {
            "seq": row.seq,
            "actor": row.actor,
            "actor_role": row.actor_role,
            "action": row.action,
            "resource_type": row.resource_type,
            "resource_id": row.resource_id,
            "outcome": row.outcome,
            "details": row.details or {},
            "created_at": created_iso,
        }
        recomputed = compute_audit_hash(expected_prev, payload)
        if row.entry_hash != recomputed:
            return {
                "valid": False,
                "checked_entries": expected_seq - 1,
                "broken_at_seq": row.seq,
                "reason": "entry_hash mismatch — record payload was tampered with",
            }
        expected_prev = row.entry_hash
        expected_seq += 1

    return {
        "valid": True,
        "checked_entries": len(rows),
        "head_hash": expected_prev,
        "broken_at_seq": None,
        "reason": "All audit chain links verified intact",
    }


def count_rows(db: Session, model) -> int:
    return int(db.execute(select(func.count()).select_from(model)).scalar_one() or 0)
