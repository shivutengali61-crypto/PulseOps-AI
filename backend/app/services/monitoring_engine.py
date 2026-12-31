"""Async API Monitoring Engine with SSRF guard, retry/backoff, circuit breaker, and SLI/SLO metrics."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import socket
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decrypt_secret
from app.db.models import ApiEndpoint, MetricSample

CIRCUIT_FAILURE_THRESHOLD = 3


class SSRFValidationError(ValueError):
    """Raised when a target URL violates SSRF safety controls."""


def validate_target_url(url: str, *, allow_private: bool | None = None) -> str:
    """Validate scheme and reject loopback/private/link-local/metadata destinations by default."""
    settings = get_settings()
    permit_private = settings.allow_private_monitor_targets if allow_private is None else allow_private

    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise SSRFValidationError("Only http:// and https:// schemes are allowed")
    hostname = parsed.hostname
    if not hostname:
        raise SSRFValidationError("URL must include a valid hostname")
    if hostname.lower() in {"metadata.google.internal", "metadata.goog"}:
        raise SSRFValidationError("Cloud metadata endpoints are strictly forbidden")

    if not permit_private:
        try:
            ip_obj = ipaddress.ip_address(hostname)
            _check_public_ip(ip_obj)
        except ValueError:
            try:
                resolved = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
                for entry in resolved:
                    ip_str = entry[4][0]
                    _check_public_ip(ipaddress.ip_address(ip_str))
            except socket.gaierror:
                # Allow DNS resolution errors to surface during live probes rather than crashing registration
                pass
    return url.strip()


def _check_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    ):
        raise SSRFValidationError(f"Target resolves to forbidden non-public address ({ip_obj})")


def compute_percentiles(values: list[float]) -> dict[str, float]:
    if not values:
        return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "avg": 0.0, "max": 0.0}
    ordered = sorted(values)

    def pct(p: float) -> float:
        idx = (len(ordered) - 1) * (p / 100.0)
        lo = math.floor(idx)
        hi = math.ceil(idx)
        if lo == hi:
            return round(ordered[lo], 2)
        return round(ordered[lo] + (ordered[hi] - ordered[lo]) * (idx - lo), 2)

    return {
        "p50": pct(50),
        "p95": pct(95),
        "p99": pct(99),
        "avg": round(sum(ordered) / len(ordered), 2),
        "max": round(ordered[-1], 2),
    }


def classify_http_failure(status_code: int | None, expected: int, exc: Exception | None = None) -> tuple[bool, str | None, str | None]:
    if exc is not None:
        if isinstance(exc, httpx.TimeoutException):
            return False, "timeout", str(exc)[:240]
        if isinstance(exc, httpx.ConnectError):
            msg = str(exc)
            if "certificate" in msg.lower() or "ssl" in msg.lower() or "tls" in msg.lower():
                return False, "tls", msg[:240]
            if "name or service not known" in msg.lower() or "nodename" in msg.lower():
                return False, "dns", msg[:240]
            return False, "connection", msg[:240]
        return False, "request_error", str(exc)[:240]

    if status_code is None:
        return False, "no_response", "No HTTP status received"
    if status_code == expected or (expected == 200 and 200 <= status_code < 300):
        return True, None, None
    if 500 <= status_code < 600:
        return False, "http_5xx", f"Upstream server error HTTP {status_code}"
    if 400 <= status_code < 500:
        return False, "http_4xx", f"Client/Auth error HTTP {status_code}"
    return False, "unexpected_status", f"Expected HTTP {expected}, got HTTP {status_code}"


def update_circuit_breaker(endpoint: ApiEndpoint, is_success: bool) -> str:
    """Simple closed -> open -> half_open circuit breaker transition."""
    if is_success:
        endpoint.consecutive_failures = 0
        endpoint.circuit_state = "closed"
        return "closed"

    endpoint.consecutive_failures += 1
    if endpoint.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD:
        endpoint.circuit_state = "open"
    elif endpoint.circuit_state == "open":
        endpoint.circuit_state = "half_open"
    return endpoint.circuit_state


def compute_endpoint_status(endpoint: ApiEndpoint, is_success: bool, latency_ms: float) -> str:
    if not endpoint.is_active:
        return "paused"
    if not is_success:
        return "down" if endpoint.consecutive_failures >= 2 else "degraded"
    if latency_ms > endpoint.latency_threshold_ms:
        return "degraded"
    return "healthy"


async def probe_endpoint(
    url: str,
    *,
    method: str = "GET",
    expected_status: int = 200,
    timeout_seconds: float = 5.0,
    headers: dict[str, str] | None = None,
    retries: int = 1,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_private: bool | None = None,
) -> dict[str, Any]:
    """Send an SSRF-validated, TLS-verified async HTTP probe with bounded retries & backoff."""
    validate_target_url(url, allow_private=allow_private)

    last_result: dict[str, Any] = {}
    for attempt in range(retries + 1):
        started = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                timeout=timeout_seconds,
                verify=True,  # Never disable TLS verification
                follow_redirects=False,
                transport=transport,
            ) as client:
                req_headers = {"User-Agent": "PulseOps-AI-Monitor/1.0"}
                if headers:
                    req_headers.update(headers)
                response = await client.request(method.upper(), url, headers=req_headers)
                elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
                ok, err_type, err_msg = classify_http_failure(response.status_code, expected_status)
                last_result = {
                    "is_success": ok,
                    "status_code": response.status_code,
                    "latency_ms": elapsed_ms,
                    "error_type": err_type,
                    "error_message": err_msg,
                    "response_bytes": len(response.content or b""),
                    "attempts": attempt + 1,
                }
                if ok or (response.status_code is not None and 400 <= response.status_code < 500):
                    return last_result
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            ok, err_type, err_msg = classify_http_failure(None, expected_status, exc)
            last_result = {
                "is_success": ok,
                "status_code": None,
                "latency_ms": elapsed_ms,
                "error_type": err_type,
                "error_message": err_msg,
                "response_bytes": 0,
                "attempts": attempt + 1,
            }
        if attempt < retries:
            await asyncio.sleep(0.15 * (2 ** attempt))

    return last_result


async def execute_and_record_probe(
    db: Session,
    endpoint: ApiEndpoint,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_private: bool | None = None,
) -> dict[str, Any]:
    """Probe a registered endpoint, persist metric sample, update SLI/circuit state."""
    headers: dict[str, str] = {}
    if endpoint.encrypted_headers:
        raw = decrypt_secret(endpoint.encrypted_headers)
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    headers = {str(k): str(v) for k, v in parsed.items()}
            except json.JSONDecodeError:
                pass

    try:
        result = await probe_endpoint(
            endpoint.url,
            method=endpoint.method,
            expected_status=endpoint.expected_status,
            timeout_seconds=endpoint.timeout_seconds,
            headers=headers,
            retries=1,
            transport=transport,
            allow_private=allow_private,
        )
    except SSRFValidationError as exc:
        result = {
            "is_success": False,
            "status_code": None,
            "latency_ms": 0.0,
            "error_type": "ssrf_blocked",
            "error_message": str(exc),
            "response_bytes": 0,
            "attempts": 0,
        }

    sample = MetricSample(
        endpoint_id=endpoint.id,
        status_code=result["status_code"],
        latency_ms=result["latency_ms"],
        is_success=result["is_success"],
        error_type=result["error_type"],
        error_message=result["error_message"],
        response_bytes=result["response_bytes"],
        recorded_at=datetime.now(timezone.utc),
    )
    db.add(sample)

    endpoint.last_status_code = result["status_code"]
    endpoint.last_latency_ms = result["latency_ms"]
    endpoint.last_checked_at = sample.recorded_at
    update_circuit_breaker(endpoint, result["is_success"])
    endpoint.status = compute_endpoint_status(endpoint, result["is_success"], result["latency_ms"])

    recent = db.execute(
        select(MetricSample.is_success)
        .where(MetricSample.endpoint_id == endpoint.id)
        .order_by(desc(MetricSample.recorded_at))
        .limit(100)
    ).scalars().all()
    if recent:
        success_count = sum(1 for ok in recent if ok)
        endpoint.uptime_pct = round((success_count / len(recent)) * 100.0, 2)

    db.commit()
    db.refresh(endpoint)
    db.refresh(sample)
    return {"sample": sample, "endpoint": endpoint, "result": result}


def get_endpoint_latency_stats(db: Session, endpoint_id: str, limit: int = 120) -> dict[str, Any]:
    rows = db.execute(
        select(MetricSample)
        .where(MetricSample.endpoint_id == endpoint_id)
        .order_by(desc(MetricSample.recorded_at))
        .limit(limit)
    ).scalars().all()
    latencies = [r.latency_ms for r in rows if r.latency_ms is not None]
    errors = sum(1 for r in rows if not r.is_success)
    stats = compute_percentiles(latencies)
    stats["sample_count"] = len(rows)
    stats["error_count"] = errors
    stats["error_rate_pct"] = round((errors / len(rows)) * 100.0, 2) if rows else 0.0
    return stats
