"""Comprehensive unit & integration test suite for PulseOps AI."""

from __future__ import annotations

import httpx
import pytest

from app.core.logging import redact_secrets
from app.core.security import decrypt_secret, encrypt_secret, generate_api_key, hash_api_key
from app.db.database import SessionLocal
from app.db.models import AuditLog
from app.db.repository import append_audit_log, verify_audit_chain
from app.services.bot_detector import bot_classifier
from app.services.db_security_monitor import evaluate_db_activity
from app.services.monitoring_engine import (
    SSRFValidationError,
    compute_percentiles,
    probe_endpoint,
    validate_target_url,
)
from app.services.predictive_engine import linear_slope, z_score_latest
from app.services.threat_detector import inspect_request_for_threats


# --- Security & Cryptography ---
def test_encryption_at_rest_and_secret_redaction():
    plaintext = '{"Authorization": "Bearer super_secret_token_xyz"}'
    ct = encrypt_secret(plaintext)
    assert ct != plaintext
    assert decrypt_secret(ct) == plaintext

    raw_key, prefix, digest = generate_api_key()
    assert raw_key.startswith("po_live_")
    assert raw_key.startswith(prefix)
    assert hash_api_key(raw_key) == digest

    redacted = redact_secrets("Authorization: Bearer abcdef123456789 api_key=mysecretkey")
    assert "abcdef123456789" not in redacted
    assert "mysecretkey" not in redacted


def test_audit_chain_detects_tampering(client):
    with SessionLocal() as db:
        append_audit_log(db, actor="tester", action="test.event_1")
        entry = append_audit_log(db, actor="tester", action="test.event_2", details={"k": "clean"})
        ok = verify_audit_chain(db)
        assert ok["valid"] is True

        # Simulate malicious direct DB tampering
        tampered = db.get(AuditLog, entry.id)
        tampered.details = {"k": "tampered"}
        db.commit()

        bad = verify_audit_chain(db)
        assert bad["valid"] is False
        assert bad["broken_at_seq"] == entry.seq


# --- Monitoring Engine & SSRF Guard ---
def test_ssrf_guard_blocks_private_and_metadata_urls():
    with pytest.raises(SSRFValidationError):
        validate_target_url("http://127.0.0.1:8000/admin", allow_private=False)
    with pytest.raises(SSRFValidationError):
        validate_target_url("http://169.254.169.254/latest/meta-data", allow_private=False)
    with pytest.raises(SSRFValidationError):
        validate_target_url("file:///etc/passwd", allow_private=False)
    assert validate_target_url("https://api.example.com/health", allow_private=False).startswith("https://")


@pytest.mark.asyncio
async def test_probe_endpoint_mock_transport():
    async def handler(request: httpx.Request) -> httpx.Response:
        if "fail" in str(request.url):
            return httpx.Response(503, text="down")
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    ok_res = await probe_endpoint("https://mock.example/ok", transport=transport, allow_private=True)
    assert ok_res["is_success"] is True
    assert ok_res["status_code"] == 200

    fail_res = await probe_endpoint("https://mock.example/fail", transport=transport, retries=1, allow_private=True)
    assert fail_res["is_success"] is False
    assert fail_res["error_type"] == "http_5xx"
    assert fail_res["attempts"] == 2


def test_latency_percentiles_and_predictive_math():
    pct = compute_percentiles([10, 20, 30, 40, 100])
    assert pct["p50"] == 30
    assert pct["max"] == 100
    assert linear_slope([10, 20, 30, 40, 50]) == pytest.approx(10.0)
    assert z_score_latest([10, 11, 9, 10, 10, 50]) > 5.0


# --- Threat Detection & Bot Intelligence ---
def test_threat_detector_identifies_owasp_attacks():
    sqli = inspect_request_for_threats(path="/v1/users?id=1 UNION SELECT password FROM users--")
    assert sqli["threat_score"] >= 85
    assert "sqli" in sqli["labels"]

    xss = inspect_request_for_threats(path="/search", payload="<script>alert(1)</script>")
    assert "xss" in xss["labels"]

    trav = inspect_request_for_threats(path="/files/%2e%2e/%2e%2e/etc/passwd")
    assert "path_traversal" in trav["labels"]

    brute = inspect_request_for_threats(path="/v1/login", status_code=401, failed_auth_count_1m=24)
    assert "brute_force" in brute["labels"]

    clean = inspect_request_for_threats(path="/v1/catalog?page=2", payload="shoes")
    assert clean["threat_score"] == 0.0


def test_bot_classifier_distinguishes_good_vs_malicious_bots():
    good = bot_classifier.classify(
        user_agent="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        path="/v1/products",
        requests_per_min=25,
        unique_paths_per_min=10,
        auth_fail_ratio=0.0,
        avg_interval_ms=1500.0,
    )
    assert good["bot_class"] == "legitimate_automation"

    bad = bot_classifier.classify(
        user_agent="HeadlessChrome/131.0 Playwright",
        path="/v1/auth/login",
        requests_per_min=260,
        unique_paths_per_min=2,
        auth_fail_ratio=0.92,
        avg_interval_ms=50.0,
        threat_score=78.0,
    )
    assert bad["bot_class"] == "malicious_bot"
    assert bad["bot_risk_score"] >= 68.0


def test_db_security_anomaly_scoring():
    ev = evaluate_db_activity(
        actor="svc_export",
        event_type="mass_export",
        table_name="users_pii",
        rows_affected=35000,
        hour_utc=2,
    )
    assert ev["is_anomalous"] is True
    assert ev["severity"] == "critical"


# --- End-to-End FastAPI Integration Flows ---
def test_auth_rbac_endpoints_agents_and_policy_flow(client):
    # Health
    h = client.get("/api/v1/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert h.headers.get("X-Content-Type-Options") == "nosniff"
    assert h.headers.get("X-Request-ID")

    # Protected route blocks unauthenticated requests
    assert client.post("/api/v1/endpoints", json={"name": "NoAuth", "url": "https://example.com"}).status_code == 401

    # Login as seeded admin
    login = client.post("/api/v1/auth/login", json={"email": "admin@pulseops.dev", "password": "PulseOps!Admin2026"})
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Reject SSRF endpoint creation
    bad_ep = client.post("/api/v1/endpoints", json={"name": "Bad", "url": "http://169.254.169.254/latest"}, headers=headers)
    assert bad_ep.status_code == 400

    # Create API key and verify prefix
    key_res = client.post("/api/v1/api-keys", json={"name": "ci-probe", "role": "analyst"}, headers=headers)
    assert key_res.status_code == 201
    assert key_res.json()["plaintext_key"].startswith("po_live_")

    # Overview dashboard returns rich seeded state
    ov = client.get("/api/v1/dashboard/overview")
    assert ov.status_code == 200
    assert ov.json()["system_health"]["total_endpoints"] >= 6

    # Simulate SQLi attack -> creates incident
    sim = client.post("/api/v1/simulator/run", json={"scenario": "sqli_attack"})
    assert sim.status_code == 200
    inc_id = sim.json()["incident_id"]
    assert inc_id

    # Run 6-agent AI investigation on the incident
    run = client.post(f"/api/v1/incidents/{inc_id}/investigate")
    assert run.status_code == 200
    body = run.json()
    assert len(body["agent_steps"]) == 6
    assert body["confidence_score"] > 0.5

    # Approve and then rollback a pending mitigation action
    mits = client.get("/api/v1/mitigations").json()
    pending = next(m for m in mits if m["status"] == "pending_approval")
    approved = client.post(
        f"/api/v1/mitigations/{pending['id']}/decide",
        json={"decision": "approve", "note": "Verified malicious"},
        headers=headers,
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "executed"

    rolled = client.post(
        f"/api/v1/mitigations/{pending['id']}/decide",
        json={"decision": "rollback", "note": "False positive cleared"},
        headers=headers,
    )
    assert rolled.status_code == 200
    assert rolled.json()["status"] == "rolled_back"

    # Audit hash chain remains completely valid after all operations
    verify = client.get("/api/v1/security/audit/verify").json()
    assert verify["valid"] is True
