"""Predictive Intelligence Engine: latency drift forecasting, z-score anomalies, failure risk scoring."""

from __future__ import annotations

import math
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.db.models import ApiEndpoint, MetricSample


def linear_slope(values: list[float]) -> float:
    """Least-squares slope per sample (positive = upward drift)."""
    n = len(values)
    if n < 3:
        return 0.0
    x_mean = (n - 1) / 2.0
    y_mean = sum(values) / n
    num = sum((i - x_mean) * (y - y_mean) for i, y in enumerate(values))
    den = sum((i - x_mean) ** 2 for i in range(n))
    return num / den if den else 0.0


def z_score_latest(values: list[float]) -> float:
    if len(values) < 5:
        return 0.0
    baseline = values[:-1]
    mean = sum(baseline) / len(baseline)
    variance = sum((v - mean) ** 2 for v in baseline) / len(baseline)
    std = math.sqrt(variance)
    if std < 1e-6:
        return 0.0
    return (values[-1] - mean) / std


def forecast_endpoint_risk(db: Session, endpoint: ApiEndpoint) -> dict[str, Any]:
    rows = db.execute(
        select(MetricSample)
        .where(MetricSample.endpoint_id == endpoint.id)
        .order_by(desc(MetricSample.recorded_at))
        .limit(30)
    ).scalars().all()
    if len(rows) < 5:
        return {
            "endpoint_id": endpoint.id,
            "endpoint_name": endpoint.name,
            "risk_score": 10.0 if endpoint.status == "healthy" else 55.0,
            "trend": "insufficient_data",
            "slope_ms_per_sample": 0.0,
            "latency_z_score": 0.0,
            "predicted_breach_in_samples": None,
            "recommendation": "Continue collecting baseline telemetry.",
        }

    ordered = list(reversed(rows))
    latencies = [r.latency_ms for r in ordered]
    error_ratio = sum(1 for r in ordered[-10:] if not r.is_success) / min(10, len(ordered))
    slope = linear_slope(latencies)
    z_val = z_score_latest(latencies)
    current = latencies[-1]

    predicted_breach = None
    if slope > 1.0 and current < endpoint.latency_threshold_ms:
        steps = math.ceil((endpoint.latency_threshold_ms - current) / slope)
        if steps <= 60:
            predicted_breach = steps

    risk = 0.0
    if error_ratio > 0:
        risk += min(55.0, error_ratio * 100.0)
    if z_val > 1.5:
        risk += min(25.0, (z_val - 1.5) * 8.0)
    if slope > 3.0:
        risk += min(25.0, slope * 1.8)
    if current > endpoint.latency_threshold_ms:
        risk += 18.0
    risk = round(min(100.0, risk), 1)

    if error_ratio >= 0.3 or risk >= 75:
        trend = "critical_degradation"
        rec = "Immediate triage recommended: inspect upstream dependencies and trigger AI investigation."
    elif slope > 3.0 or z_val >= 2.5:
        trend = "latency_climbing"
        rec = f"Latency trending upward (+{slope:.1f} ms/check). Pre-warm capacity or inspect slow DB queries."
    elif slope < -2.0:
        trend = "recovering"
        rec = "Latency is improving toward baseline."
    else:
        trend = "stable"
        rec = "Service operating within normal predictive envelope."

    return {
        "endpoint_id": endpoint.id,
        "endpoint_name": endpoint.name,
        "risk_score": risk,
        "trend": trend,
        "slope_ms_per_sample": round(slope, 2),
        "latency_z_score": round(z_val, 2),
        "predicted_breach_in_samples": predicted_breach,
        "recommendation": rec,
    }
