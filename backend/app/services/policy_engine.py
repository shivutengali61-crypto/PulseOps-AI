"""Controlled Mitigation & Approval Policy Engine.

Security invariant: AI agents can ONLY propose actions in `pending_approval` state.
High-impact actions require explicit human approval by an analyst or admin,
every decision is hash-chain audited, and executed actions remain reversible via rollback.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import IncidentTimeline, MitigationAction
from app.db.repository import append_audit_log

ACTION_RISK_POLICY = {
    "alert_oncall": "low",
    "rate_limit_ip": "medium",
    "tighten_waf": "medium",
    "enable_circuit_breaker": "medium",
    "quarantine_token": "high",
    "block_ip": "high",
}


def propose_mitigation(
    db: Session,
    *,
    action_type: str,
    target: str,
    reason: str,
    incident_id: str | None = None,
    agent_run_id: str | None = None,
    requested_by: str = "agent:incident_response",
    parameters: dict[str, Any] | None = None,
) -> MitigationAction:
    risk = ACTION_RISK_POLICY.get(action_type, "high")
    action = MitigationAction(
        incident_id=incident_id,
        agent_run_id=agent_run_id,
        action_type=action_type,
        target=target[:256],
        reason=reason,
        risk_level=risk,
        status="pending_approval",
        requested_by=requested_by,
        parameters=parameters or {},
    )
    db.add(action)
    db.flush()
    if incident_id:
        db.add(
            IncidentTimeline(
                incident_id=incident_id,
                actor=requested_by,
                event_type="mitigation",
                message=f"Proposed mitigation awaiting approval: {action_type} on {target} (risk: {risk})",
                metadata_json={"mitigation_id": action.id, "risk": risk},
            )
        )
    db.commit()
    db.refresh(action)
    append_audit_log(
        db,
        actor=requested_by,
        actor_role="agent" if requested_by.startswith("agent:") else "analyst",
        action="mitigation.propose",
        resource_type="mitigation_action",
        resource_id=action.id,
        details={"action_type": action_type, "target": target, "risk_level": risk},
    )
    return action


def decide_mitigation(
    db: Session,
    action: MitigationAction,
    *,
    decision: str,  # approve | reject | rollback
    actor: str,
    actor_role: str,
    note: str = "",
) -> MitigationAction:
    now = datetime.now(timezone.utc)
    if decision == "approve":
        if action.status != "pending_approval":
            raise ValueError(f"Cannot approve action in state '{action.status}'")
        if action.risk_level == "high" and actor_role not in {"admin", "analyst"}:
            raise PermissionError("Insufficient role to approve high-risk mitigation")
        action.status = "executed"
        action.decided_by = actor
        action.decision_note = note or "Approved and executed under policy gate"
        action.decided_at = now
        action.executed_at = now
        timeline_msg = f"Approved & executed {action.action_type} on {action.target} by {actor}"
        audit_action = "mitigation.approve_execute"
    elif decision == "reject":
        if action.status != "pending_approval":
            raise ValueError(f"Cannot reject action in state '{action.status}'")
        action.status = "rejected"
        action.decided_by = actor
        action.decision_note = note or "Rejected by reviewer"
        action.decided_at = now
        timeline_msg = f"Rejected proposed {action.action_type} on {action.target} by {actor}"
        audit_action = "mitigation.reject"
    elif decision == "rollback":
        if action.status not in {"executed", "approved"}:
            raise ValueError(f"Cannot rollback action in state '{action.status}'")
        action.status = "rolled_back"
        action.decision_note = note or f"Rolled back by {actor}"
        action.decided_by = actor
        action.decided_at = now
        timeline_msg = f"Rolled back {action.action_type} on {action.target} by {actor}"
        audit_action = "mitigation.rollback"
    else:
        raise ValueError(f"Invalid decision: {decision}")

    if action.incident_id:
        db.add(
            IncidentTimeline(
                incident_id=action.incident_id,
                actor=actor,
                event_type="mitigation",
                message=timeline_msg,
                metadata_json={"mitigation_id": action.id, "decision": decision},
            )
        )
    db.commit()
    db.refresh(action)
    append_audit_log(
        db,
        actor=actor,
        actor_role=actor_role,
        action=audit_action,
        resource_type="mitigation_action",
        resource_id=action.id,
        details={"action_type": action.action_type, "target": action.target, "note": note},
    )
    return action
