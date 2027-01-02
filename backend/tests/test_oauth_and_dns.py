"""Tests for Google/GitHub OAuth 2.0 (PKCE, HttpOnly cookie-bound CSRF state, pre-account takeover defense, explicit linking) and async cached DNS."""

from __future__ import annotations

import base64
import hashlib
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from app.core.config import get_settings
from app.services import crawler_verify, oauth_service


def _configure_oauth(monkeypatch, redirect_base: str = "http://localhost:8000"):
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-google-client-id")
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_SECRET", "test-google-client-secret")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "test-github-client-id")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "test-github-client-secret")
    monkeypatch.setenv("FRONTEND_BASE_URL", "http://localhost:5173")
    monkeypatch.setenv("OAUTH_REDIRECT_BASE_URL", redirect_base)
    get_settings.cache_clear()


def _start_and_get_state(client, provider: str, *, link: bool = False, headers: dict | None = None):
    url = f"/api/v1/auth/oauth/{provider}/start{'?link=true' if link else ''}"
    resp = client.get(url, headers=headers or {})
    assert resp.status_code == 200
    set_cookie = resp.headers.get("set-cookie", "")
    assert f"{oauth_service.OAUTH_STATE_COOKIE}=" in set_cookie
    assert "httponly" in set_cookie.lower()
    assert "samesite=lax" in set_cookie.lower()
    data = resp.json()
    return data, resp.cookies.get(oauth_service.OAUTH_STATE_COOKIE)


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


def test_oauth_start_sets_browser_cookie_and_pkce(client, monkeypatch):
    _configure_oauth(monkeypatch, redirect_base="https://api.pulseops.example")
    start = client.get("/api/v1/auth/oauth/google/start")
    assert start.status_code == 200
    set_cookie = start.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie
    assert "secure" in set_cookie
    assert "path=/api/v1/auth/oauth" in set_cookie

    body = start.json()
    parsed = urlparse(body["authorization_url"])
    qs = parse_qs(parsed.query)
    assert parsed.netloc == "accounts.google.com"
    assert qs["state"][0] == body["state"]
    assert qs["code_challenge_method"][0] == "S256"
    assert qs["code_challenge"][0]


def test_oauth_callback_requires_matching_browser_cookie_and_prevents_replay(client, monkeypatch):
    _configure_oauth(monkeypatch)
    data, cookie_val = _start_and_get_state(client, "google")
    state = data["state"]
    assert cookie_val == state

    # Victim browser with NO cookie cannot be logged in via attacker's callback link
    client.cookies.clear()
    no_cookie = client.get(f"/api/v1/auth/oauth/google/callback?code=abc&state={state}", follow_redirects=False)
    assert no_cookie.status_code == 302
    assert "cookie" in no_cookie.headers["location"].lower()

    # Mismatched cookie also fails without consuming the real state
    client.cookies.set(oauth_service.OAUTH_STATE_COOKIE, "wrong-cookie", path="/api/v1/auth/oauth")
    bad_cookie = client.get(f"/api/v1/auth/oauth/google/callback?code=abc&state={state}", follow_redirects=False)
    assert bad_cookie.status_code == 302
    assert "cookie" in bad_cookie.headers["location"].lower()

    # Cross-provider state mismatch fails and consumes state when cookie matches
    client.cookies.set(oauth_service.OAUTH_STATE_COOKIE, state, path="/api/v1/auth/oauth")
    cross = client.get(f"/api/v1/auth/oauth/github/callback?code=abc&state={state}", follow_redirects=False)
    assert cross.status_code == 302
    assert "#oauth_error=" in cross.headers["location"]

    # Replaying consumed state fails even with matching cookie
    client.cookies.set(oauth_service.OAUTH_STATE_COOKIE, state, path="/api/v1/auth/oauth")
    replay = client.get(f"/api/v1/auth/oauth/google/callback?code=abc&state={state}", follow_redirects=False)
    assert replay.status_code == 302
    assert "#oauth_error=" in replay.headers["location"]


def test_pre_account_takeover_blocked_until_explicitly_linked(client, monkeypatch):
    _configure_oauth(monkeypatch)

    # Attacker pre-registers with victim's email using unverified password signup
    attacker_pw = "AttackerPass123!"
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "victim@example.com", "full_name": "Attacker", "password": attacker_pw},
    )
    assert reg.status_code == 201
    existing_token = reg.json()["access_token"]
    assert reg.json()["user"]["auth_provider"] == "local"

    async def fake_google(provider, code, verifier, transport=None):
        return {
            "provider": "google",
            "provider_user_id": "google-sub-victim",
            "email": "victim@example.com",
            "full_name": "Real Victim",
        }

    monkeypatch.setattr("app.api.routes.exchange_code_for_profile", fake_google)

    # Unauthenticated Google Sign-In MUST NOT auto-link into the existing password account
    data, _ = _start_and_get_state(client, "google")
    cb = client.get(f"/api/v1/auth/oauth/google/callback?code=c&state={data['state']}", follow_redirects=False)
    assert cb.status_code == 302
    assert "ACCOUNT_EXISTS_LINK_REQUIRED" in cb.headers["location"]

    # Linking requires authenticated JWT (unauthenticated link=true rejected)
    assert client.get("/api/v1/auth/oauth/google/start?link=true").status_code == 401

    # Explicit authenticated link attaches Google identity to the signed-in account
    link_data, _ = _start_and_get_state(client, "google", link=True, headers={"Authorization": f"Bearer {existing_token}"})
    link_cb = client.get(f"/api/v1/auth/oauth/google/callback?code=c&state={link_data['state']}", follow_redirects=False)
    assert link_cb.status_code == 302
    assert "#oauth_token=" in link_cb.headers["location"]

    linked = client.get("/api/v1/auth/oauth/identities", headers={"Authorization": f"Bearer {existing_token}"})
    assert linked.status_code == 200
    assert [i["provider"] for i in linked.json()] == ["google"]

    # Now Google login succeeds because the identity is explicitly linked
    login_data, _ = _start_and_get_state(client, "google")
    login_cb = client.get(f"/api/v1/auth/oauth/google/callback?code=c&state={login_data['state']}", follow_redirects=False)
    assert login_cb.status_code == 302
    assert "#oauth_token=" in login_cb.headers["location"]

    # Local account can safely unlink Google
    assert client.delete("/api/v1/auth/oauth/identities/google", headers={"Authorization": f"Bearer {existing_token}"}).status_code == 200


def test_google_oauth_creates_viewer_account_and_prevents_lockout_unlink(client, monkeypatch):
    _configure_oauth(monkeypatch)

    async def fake_exchange(provider, code, verifier, transport=None):
        return {
            "provider": "google",
            "provider_user_id": "sub-brand-new",
            "email": "oauth-new@example.com",
            "full_name": "Google Viewer",
        }

    monkeypatch.setattr("app.api.routes.exchange_code_for_profile", fake_exchange)

    data, _ = _start_and_get_state(client, "google")
    cb = client.get(f"/api/v1/auth/oauth/google/callback?code=g-code-123&state={data['state']}", follow_redirects=False)
    assert cb.status_code == 302
    loc = cb.headers["location"]
    assert loc.startswith("http://localhost:5173/#oauth_token=")
    token = parse_qs(urlparse(loc).fragment)["oauth_token"][0]

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "oauth-new@example.com"
    assert me.json()["role"] == "viewer"
    assert me.json()["auth_provider"] == "google"

    # Cannot unlink the sole sign-in method of an OAuth-only account
    unlink = client.delete("/api/v1/auth/oauth/identities/google", headers={"Authorization": f"Bearer {token}"})
    assert unlink.status_code == 409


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


def test_linked_oauth_does_not_bypass_mfa_enabled_account(client, admin_creds, monkeypatch):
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
            "provider_user_id": "gh-admin-99",
            "email": admin_creds["email"],
            "full_name": "Admin",
        }

    monkeypatch.setattr("app.api.routes.exchange_code_for_profile", fake_exchange)

    # Explicitly link GitHub while signed in
    link_data, _ = _start_and_get_state(client, "github", link=True, headers=headers)
    link_cb = client.get(f"/api/v1/auth/oauth/github/callback?code=c&state={link_data['state']}", follow_redirects=False)
    assert link_cb.status_code == 302
    assert "#oauth_token=" in link_cb.headers["location"]

    # Subsequent unauthenticated GitHub login still respects MFA_REQUIRED
    data, _ = _start_and_get_state(client, "github")
    cb = client.get(f"/api/v1/auth/oauth/github/callback?code=c&state={data['state']}", follow_redirects=False)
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
