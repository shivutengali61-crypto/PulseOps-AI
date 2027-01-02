"""Tests for Google/GitHub OAuth 2.0 (PKCE + CSRF state + verified email) and async cached DNS verification."""

from __future__ import annotations

import base64
import hashlib
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from app.core.config import get_settings
from app.services import crawler_verify, oauth_service


def _configure_oauth(monkeypatch):
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-google-client-id")
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_SECRET", "test-google-client-secret")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "test-github-client-id")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "test-github-client-secret")
    monkeypatch.setenv("FRONTEND_BASE_URL", "http://localhost:5173")
    monkeypatch.setenv("OAUTH_REDIRECT_BASE_URL", "http://localhost:8000")
    get_settings.cache_clear()


def test_pkce_s256_pair_matches_rfc7636():
    verifier, challenge = oauth_service.generate_pkce_pair()
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    assert challenge == expected
    assert "=" not in challenge
    assert len(verifier) >= 43


def test_oauth_providers_and_unconfigured_start(client, monkeypatch):
    monkeypatch.delenv("GOOGLE_OAUTH_CLIENT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_OAUTH_CLIENT_SECRET", raising=False)
    get_settings.cache_clear()

    provs = client.get("/api/v1/auth/oauth/providers").json()
    google = next(p for p in provs if p["provider"] == "google")
    assert google["configured"] is False
    assert client.get("/api/v1/auth/oauth/google/start").status_code == 503
    assert client.get("/api/v1/auth/oauth/unsupported/start").status_code == 400


def test_oauth_start_includes_pkce_and_state(client, monkeypatch):
    _configure_oauth(monkeypatch)
    provs = client.get("/api/v1/auth/oauth/providers").json()
    assert next(p for p in provs if p["provider"] == "google")["configured"] is True
    assert next(p for p in provs if p["provider"] == "github")["configured"] is True

    start = client.get("/api/v1/auth/oauth/google/start")
    assert start.status_code == 200
    body = start.json()
    parsed = urlparse(body["authorization_url"])
    qs = parse_qs(parsed.query)
    assert parsed.netloc == "accounts.google.com"
    assert qs["state"][0] == body["state"]
    assert qs["code_challenge_method"][0] == "S256"
    assert qs["code_challenge"][0]


def test_oauth_callback_rejects_invalid_and_replayed_state(client, monkeypatch):
    _configure_oauth(monkeypatch)

    # Invalid state redirects with fragment oauth_error
    bad = client.get("/api/v1/auth/oauth/google/callback?code=abc&state=bogus", follow_redirects=False)
    assert bad.status_code == 302
    assert "#oauth_error=" in bad.headers["location"]

    # Cross-provider state mismatch fails and consumes state
    start = client.get("/api/v1/auth/oauth/google/start").json()
    cross = client.get(f"/api/v1/auth/oauth/github/callback?code=abc&state={start['state']}", follow_redirects=False)
    assert cross.status_code == 302
    assert "#oauth_error=" in cross.headers["location"]

    # Replaying the consumed state fails
    replay = client.get(f"/api/v1/auth/oauth/google/callback?code=abc&state={start['state']}", follow_redirects=False)
    assert replay.status_code == 302
    assert "#oauth_error=" in replay.headers["location"]


def test_google_oauth_creates_viewer_account_and_returns_fragment_token(client, monkeypatch):
    _configure_oauth(monkeypatch)

    async def fake_exchange(provider, code, verifier, transport=None):
        assert provider == "google"
        assert code == "g-code-123"
        assert verifier
        return {
            "provider": "google",
            "provider_user_id": "sub-123",
            "email": "oauth-google@example.com",
            "full_name": "Google Viewer",
        }

    monkeypatch.setattr("app.api.routes.exchange_code_for_profile", fake_exchange)

    start = client.get("/api/v1/auth/oauth/google/start").json()
    cb = client.get(f"/api/v1/auth/oauth/google/callback?code=g-code-123&state={start['state']}", follow_redirects=False)
    assert cb.status_code == 302
    loc = cb.headers["location"]
    assert loc.startswith("http://localhost:5173/#oauth_token=")
    token = parse_qs(urlparse(loc).fragment)["oauth_token"][0]

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "oauth-google@example.com"
    assert me.json()["role"] == "viewer"


@pytest.mark.asyncio
async def test_google_and_github_exchange_require_verified_email(monkeypatch):
    _configure_oauth(monkeypatch)

    async def unverified_google_handler(request: httpx.Request) -> httpx.Response:
        if "oauth2.googleapis.com/token" in str(request.url):
            return httpx.Response(200, json={"access_token": "tok"})
        return httpx.Response(200, json={"sub": "1", "email": "unv@example.com", "email_verified": False})

    with pytest.raises(oauth_service.OAuthError, match="verified"):
        await oauth_service.exchange_code_for_profile(
            "google",
            "code",
            "verifier",
            transport=httpx.MockTransport(unverified_google_handler),
        )

    async def github_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "login/oauth/access_token" in url:
            return httpx.Response(200, json={"access_token": "gh-tok"})
        if url.endswith("/user"):
            return httpx.Response(200, json={"id": 42, "login": "octocat", "name": "Octo Cat"})
        if url.endswith("/user/emails"):
            return httpx.Response(
                200,
                json=[
                    {"email": "secondary@example.com", "primary": False, "verified": True},
                    {"email": "primary@example.com", "primary": True, "verified": True},
                ],
            )
        return httpx.Response(404)

    profile = await oauth_service.exchange_code_for_profile(
        "github",
        "code",
        "verifier",
        transport=httpx.MockTransport(github_handler),
    )
    assert profile["email"] == "primary@example.com"
    assert profile["full_name"] == "Octo Cat"


def test_oauth_does_not_bypass_mfa_enabled_account(client, admin_creds, monkeypatch):
    from app.core.security import compute_totp_code

    _configure_oauth(monkeypatch)
    login = client.post("/api/v1/auth/login", json=admin_creds)
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    secret = client.post("/api/v1/auth/mfa/setup", headers=headers).json()["secret"]
    assert client.post("/api/v1/auth/mfa/enable", json={"code": compute_totp_code(secret)}, headers=headers).status_code == 200

    async def fake_exchange(provider, code, verifier, transport=None):
        return {
            "provider": "github",
            "provider_user_id": "99",
            "email": admin_creds["email"],
            "full_name": "Admin",
        }

    monkeypatch.setattr("app.api.routes.exchange_code_for_profile", fake_exchange)
    start = client.get("/api/v1/auth/oauth/github/start").json()
    cb = client.get(f"/api/v1/auth/oauth/github/callback?code=c&state={start['state']}", follow_redirects=False)
    assert cb.status_code == 302
    assert "MFA_REQUIRED" in cb.headers["location"]


@pytest.mark.asyncio
async def test_verify_crawler_async_caches_dns_lookups(monkeypatch):
    crawler_verify.clear_dns_cache()
    calls = 0

    def fake_reverse(ip: str):
        nonlocal calls
        calls += 1
        return ("crawl-66-249-66-1.googlebot.com", [], [ip])

    def fake_forward(host: str, port):
        return [(2, 1, 6, "", ("66.249.66.1", 0))]

    monkeypatch.setattr(crawler_verify.socket, "gethostbyaddr", fake_reverse)
    monkeypatch.setattr(crawler_verify.socket, "getaddrinfo", fake_forward)

    first = await crawler_verify.verify_crawler_async("googlebot", "66.249.66.1")
    second = await crawler_verify.verify_crawler_async("googlebot", "66.249.66.1")
    assert first is True
    assert second is True
    assert calls == 1
