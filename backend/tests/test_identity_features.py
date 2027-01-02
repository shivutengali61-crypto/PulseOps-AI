import secrets
import time

from app.core.security import sign_payload, verify_signature
from app.services import bot_detector, crawler_verify


def test_signup_gets_viewer_role_and_long_password_rejected(client):
    body = {"email": "new@example.com", "full_name": "New User", "password": secrets.token_urlsafe(16)}
    res = client.post("/api/v1/auth/register", json=body)
    assert res.status_code == 201
    assert res.json()["user"]["role"] == "viewer"
    body.update(email="long@example.com", password="x" * 73)
    assert client.post("/api/v1/auth/register", json=body).status_code == 422


def test_signature_rejects_tampering_and_replay_after_window():
    now = str(int(time.time()))
    sig = sign_payload("k", now, b"data")
    assert verify_signature("k", now, b"data", sig)
    assert not verify_signature("k", now, b"datA", sig)
    old = str(int(time.time()) - 600)
    assert not verify_signature("k", old, b"data", sign_payload("k", old, b"data"))


def test_fake_and_verified_googlebot(monkeypatch):
    args = {"user_agent": "Googlebot/2.1", "path": "/", "source_ip": "203.0.113.5"}
    monkeypatch.setattr(bot_detector, "verify_crawler", lambda *a: False)
    assert bot_detector.bot_classifier.classify(**args)["bot_class"] != "legitimate_automation"
    monkeypatch.setattr(bot_detector, "verify_crawler", lambda *a: True)
    assert bot_detector.bot_classifier.classify(**args)["bot_class"] == "legitimate_automation"


def test_crawler_dns_must_match_vendor_domain(monkeypatch):
    monkeypatch.setattr(crawler_verify.socket, "gethostbyaddr", lambda ip: ("googlebot.com.evil.test", [], [ip]))
    assert not crawler_verify.verify_crawler("googlebot", "203.0.113.5")
