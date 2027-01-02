"""OAuth 2.0 / OIDC sign-in service for Google and GitHub with PKCE (S256) and single-use CSRF state.

Security invariants:
- Client IDs and secrets are strictly environment-driven (never hardcoded).
- Every authorization flow generates a fresh 256-bit CSRF `state` stored for 10 minutes
  and consumed atomically on callback (single-use; replay rejected).
- Every flow uses PKCE (`code_challenge_method=S256`).
- Only verified email addresses are accepted (`email_verified=True` on Google;
  primary + verified email on GitHub).
- Outbound token/userinfo requests enforce TLS certificate verification (`verify=True`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import httpx

from app.core.cache import cache_service
from app.core.config import get_settings

SUPPORTED_PROVIDERS = ("google", "github")
OAUTH_STATE_TTL_SECONDS = 600
OAUTH_STATE_COOKIE = "pulseops_oauth_state"


class OAuthError(RuntimeError):
    """Raised when an OAuth flow fails validation or upstream exchange."""


class OAuthNotConfiguredError(OAuthError):
    """Raised when client credentials for a provider are missing."""


def get_provider_credentials(provider: str) -> tuple[str, str]:
    settings = get_settings()
    if provider == "google":
        return settings.google_oauth_client_id.strip(), settings.google_oauth_client_secret.strip()
    if provider == "github":
        return settings.github_oauth_client_id.strip(), settings.github_oauth_client_secret.strip()
    raise OAuthError(f"Unsupported OAuth provider: {provider}")


def is_provider_configured(provider: str) -> bool:
    if provider not in SUPPORTED_PROVIDERS:
        return False
    cid, secret = get_provider_credentials(provider)
    return bool(cid and secret)


def get_redirect_uri(provider: str) -> str:
    base = get_settings().oauth_redirect_base_url.rstrip("/")
    return f"{base}/api/v1/auth/oauth/{provider}/callback"


def get_oauth_providers_status() -> list[dict[str, Any]]:
    return [
        {
            "provider": "google",
            "label": "Google",
            "protocol": "OAuth2 / OIDC (PKCE S256)",
            "configured": is_provider_configured("google"),
        },
        {
            "provider": "github",
            "label": "GitHub",
            "protocol": "OAuth2 (PKCE S256)",
            "configured": is_provider_configured("github"),
        },
        {
            "provider": "okta",
            "label": "Okta / SAML 2.0",
            "protocol": "OIDC / SAML",
            "configured": False,
        },
    ]


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) using RFC 7636 S256."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def verify_state_cookie(cookie_state: str | None, query_state: str) -> bool:
    """Require the browser's HttpOnly OAuth state cookie to match the callback query state."""
    if not (cookie_state and query_state):
        return False
    return hmac.compare_digest(cookie_state.encode("utf-8"), query_state.encode("utf-8"))


def create_oauth_authorization(provider: str, *, link_user_id: str | None = None) -> dict[str, str]:
    """Create CSRF state + PKCE pair, persist state in TTL store, and build vendor auth URL."""
    if provider not in SUPPORTED_PROVIDERS:
        raise OAuthError(f"Unsupported OAuth provider: {provider}")
    client_id, client_secret = get_provider_credentials(provider)
    if not (client_id and client_secret):
        raise OAuthNotConfiguredError(f"{provider.title()} OAuth is not configured on this server")

    state = secrets.token_urlsafe(32)
    verifier, challenge = generate_pkce_pair()
    redirect_uri = get_redirect_uri(provider)

    cache_service.set_json(
        f"oauth_state:{state}",
        {
            "provider": provider,
            "code_verifier": verifier,
            "link_user_id": link_user_id,
            "created_at": int(time.time()),
        },
        ttl_seconds=OAUTH_STATE_TTL_SECONDS,
    )

    if provider == "google":
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "access_type": "online",
            "prompt": "select_account",
        }
        auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"
    else:
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "read:user user:email",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        auth_url = f"https://github.com/login/oauth/authorize?{urlencode(params)}"

    return {"provider": provider, "state": state, "authorization_url": auth_url}


def consume_oauth_state(provider: str, state: str, *, cookie_state: str | None = None) -> dict[str, Any]:
    """Validate browser cookie binding and consume single-use CSRF state token."""
    if not state:
        raise OAuthError("Missing OAuth state parameter")
    # Check browser cookie binding before consuming server-side state so an attacker
    # sending a crafted callback link cannot burn a victim's legitimate pending state.
    if not verify_state_cookie(cookie_state, state):
        raise OAuthError("OAuth state cookie missing or does not match browser session")
    record = cache_service.pop_json(f"oauth_state:{state}")
    if not record or not isinstance(record, dict):
        raise OAuthError("Invalid or expired OAuth state")
    if record.get("provider") != provider:
        raise OAuthError("OAuth state provider mismatch")
    return record


async def exchange_code_for_profile(
    provider: str,
    code: str,
    code_verifier: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, str]:
    """Exchange authorization code + PKCE verifier for a verified user profile."""
    if not code:
        raise OAuthError("Missing authorization code")
    client_id, client_secret = get_provider_credentials(provider)
    if not (client_id and client_secret):
        raise OAuthNotConfiguredError(f"{provider.title()} OAuth is not configured on this server")
    redirect_uri = get_redirect_uri(provider)

    async with httpx.AsyncClient(timeout=10.0, verify=True, transport=transport) as client:
        if provider == "google":
            return await _exchange_google(client, client_id, client_secret, code, code_verifier, redirect_uri)
        if provider == "github":
            return await _exchange_github(client, client_id, client_secret, code, code_verifier, redirect_uri)
        raise OAuthError(f"Unsupported OAuth provider: {provider}")


async def _exchange_google(
    client: httpx.AsyncClient,
    client_id: str,
    client_secret: str,
    code: str,
    code_verifier: str,
    redirect_uri: str,
) -> dict[str, str]:
    token_resp = await client.post(
        "https://oauth2.googleapis.com/token",
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        },
        headers={"Accept": "application/json"},
    )
    if token_resp.status_code != 200:
        raise OAuthError("Failed to exchange Google authorization code")
    access_token = token_resp.json().get("access_token")
    if not access_token:
        raise OAuthError("Google token response missing access_token")

    info_resp = await client.get(
        "https://openidconnect.googleapis.com/v1/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    if info_resp.status_code != 200:
        raise OAuthError("Failed to fetch Google user profile")
    info = info_resp.json()
    email = str(info.get("email") or "").strip().lower()
    if not email or info.get("email_verified") is not True:
        raise OAuthError("Google account email must be verified")
    full_name = str(info.get("name") or email.split("@", 1)[0]).strip()[:120]
    return {
        "provider": "google",
        "provider_user_id": str(info.get("sub") or ""),
        "email": email,
        "full_name": full_name,
    }


async def _exchange_github(
    client: httpx.AsyncClient,
    client_id: str,
    client_secret: str,
    code: str,
    code_verifier: str,
    redirect_uri: str,
) -> dict[str, str]:
    token_resp = await client.post(
        "https://github.com/login/oauth/access_token",
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
        },
        headers={"Accept": "application/json"},
    )
    if token_resp.status_code != 200:
        raise OAuthError("Failed to exchange GitHub authorization code")
    token_body = token_resp.json()
    access_token = token_body.get("access_token")
    if not access_token:
        raise OAuthError("GitHub token response missing access_token")

    gh_headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
    }
    user_resp = await client.get("https://api.github.com/user", headers=gh_headers)
    if user_resp.status_code != 200:
        raise OAuthError("Failed to fetch GitHub user profile")
    gh_user = user_resp.json()

    emails_resp = await client.get("https://api.github.com/user/emails", headers=gh_headers)
    if emails_resp.status_code != 200:
        raise OAuthError("Failed to fetch GitHub email addresses")
    emails = emails_resp.json()
    verified_primary = next(
        (e for e in emails if isinstance(e, dict) and e.get("primary") and e.get("verified") and e.get("email")),
        None,
    )
    if not verified_primary:
        raise OAuthError("GitHub account must have a primary verified email")

    email = str(verified_primary["email"]).strip().lower()
    full_name = str(gh_user.get("name") or gh_user.get("login") or email.split("@", 1)[0]).strip()[:120]
    return {
        "provider": "github",
        "provider_user_id": str(gh_user.get("id") or ""),
        "email": email,
        "full_name": full_name,
    }
