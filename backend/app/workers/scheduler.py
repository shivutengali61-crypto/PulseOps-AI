"""Fault-isolated background API monitoring scheduler."""

from __future__ import annotations

import asyncio

from sqlalchemy import select

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.database import SessionLocal
from app.db.models import ApiEndpoint
from app.services.incident_manager import create_or_deduplicate_incident
from app.services.monitoring_engine import execute_and_record_probe

logger = get_logger(__name__)


async def run_monitor_loop(stop_event: asyncio.Event) -> None:
    """Periodically probe real active endpoints (skips demo .example domains automatically)."""
    settings = get_settings()
    interval = max(15, settings.background_monitor_interval_seconds)

    while not stop_event.is_set():
        try:
            with SessionLocal() as db:
                endpoints = db.execute(
                    select(ApiEndpoint).where(ApiEndpoint.is_active.is_(True))
                ).scalars().all()
                real_endpoints = [
                    ep for ep in endpoints if ".pulseops.example" not in ep.url
                ]
                for ep in real_endpoints:
                    if stop_event.is_set():
                        break
                    outcome = await execute_and_record_probe(db, ep)
                    if not outcome["result"]["is_success"] and ep.consecutive_failures >= 2:
                        create_or_deduplicate_incident(
                            db,
                            fingerprint=f"endpoint_down:{ep.id}",
                            title=f"{ep.name} failing health checks ({outcome['result']['error_type']})",
                            summary=outcome["result"]["error_message"] or "Repeated failed probes",
                            category="availability",
                            severity="critical" if ep.consecutive_failures >= 3 else "high",
                            endpoint_id=ep.id,
                            actor="worker:scheduler",
                        )
        except Exception as exc:
            logger.warning(f"Background monitor iteration error: {exc}")

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            continue
