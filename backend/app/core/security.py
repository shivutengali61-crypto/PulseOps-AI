"""Cryptographic primitives: bcrypt hashing, JWT auth, Fernet encryption-at-rest, API keys, audit hash chaining."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import bcrypt
import jwt
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except Exception:
        return False


def create_access_token(
    subject: str,
    role: str,
    email: str,
    expires_minutes: int | None = None,
    jti: str | None = None,
    mfa_verified: bool = False,
) -> str:
    settings = get_settings()
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=expires_minutes or settings.jwt_expire_minutes
    )
    payload = {
        "sub": subject,
        "role": role,
        "email": email,
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": int(expire.timestamp()),
        "jti": jti or secrets.token_hex(12),
        "mfa": mfa_verified,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    return jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "exp", "role"]},
    )


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext_key, prefix, sha256_hash). Plaintext is shown once."""
    token = f"po_live_{secrets.token_urlsafe(24)}"
    prefix = token[:14]
    digest = hash_api_key(token)
    return token, prefix, digest


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _get_fernet() -> Fernet:
    settings = get_settings()
    if settings.data_encryption_key:
        raw_key = settings.data_encryption_key.encode("utf-8")
        try:
            return Fernet(raw_key)
        except Exception:
            derived = base64.urlsafe_b64encode(hashlib.sha256(raw_key).digest())
            return Fernet(derived)
    # Deterministic dev derivation from JWT secret so encrypted fields survive restarts in dev.
    derived = base64.urlsafe_b64encode(
        hashlib.sha256(f"pulseops-enc:{settings.jwt_secret_key}".encode("utf-8")).digest()
    )
    return Fernet(derived)


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""


def encryption_key_source() -> str:
    settings = get_settings()
    return "env_key" if settings.data_encryption_key else "derived_dev_key"


def sign_payload(secret: str, timestamp: str, body: bytes) -> str:
    """HMAC-SHA256 over "<timestamp>.<body>"."""
    return hmac.new(secret.encode("utf-8"), timestamp.encode("utf-8") + b"." + body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, timestamp: str, body: bytes, signature: str, max_age: int = 300) -> bool:
    if not (secret and timestamp and signature):
        return False
    try:
        if abs(time.time() - int(timestamp)) > max_age:
            return False
        return hmac.compare_digest(sign_payload(secret, timestamp, body).encode(), signature.encode())
    except ValueError:
        return False


def compute_audit_hash(prev_hash: str, record_payload: dict[str, Any]) -> str:
    """Compute SHA-256 tamper-evident link for an audit log entry."""
    canonical = json.dumps(record_payload, sort_keys=True, separators=(",", ":"), default=str)
    material = f"{prev_hash}|{canonical}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def mask_headers_dict(headers: dict[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    sensitive = {"authorization", "x-api-key", "api-key", "cookie", "x-auth-token", "proxy-authorization"}
    return {
        k: ("••••••" if k.lower() in sensitive else v)
        for k, v in headers.items()
    }


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 RFC 6238 TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(secret: str, email: str, issuer: str = "PulseOps AI") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def compute_totp_code(secret: str, for_time: int | None = None, period: int = 30, digits: int = 6) -> str:
    padded = secret.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def verify_totp_code(secret: str, candidate_code: str, window: int = 1) -> bool:
    code = (candidate_code or "").strip()
    if not (len(code) == 6 and code.isdigit()) or not secret:
        return False
    now = int(time.time())
    for step in range(-window, window + 1):
        expected = compute_totp_code(secret, for_time=now + step * 30)
        if hmac.compare_digest(expected, code):
            return True
    return False


def generate_backup_codes(count: int = 6) -> tuple[list[str], list[str]]:
    """Return (plaintext_codes, sha256_hashes)."""
    plain = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]
    hashes = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in plain]
    return plain, hashes


def verify_and_consume_backup_code(candidate: str, stored_hashes: list[str]) -> tuple[bool, list[str]]:
    norm = (candidate or "").strip().upper()
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
    for idx, h in enumerate(stored_hashes):
        if hmac.compare_digest(h, digest):
            remaining = [x for i, x in enumerate(stored_hashes) if i != idx]
            return True, remaining
    return False, stored_hashes


def parse_device_label(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    browser = "Browser"
    if "edg/" in ua:
        browser = "Edge"
    elif "chrome/" in ua:
        browser = "Chrome"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"
    elif "curl/" in ua:
        browser = "curl CLI"
    elif "python" in ua or "httpx" in ua:
        browser = "Python Client"

    os_name = "Unknown OS"
    if "windows" in ua:
        os_name = "Windows"
    elif "mac os x" in ua or "macintosh" in ua:
        os_name = "macOS"
    elif "iphone" in ua or "ipad" in ua:
        os_name = "iOS"
    elif "android" in ua:
        os_name = "Android"
    elif "linux" in ua:
        os_name = "Linux"
    return f"{browser} · {os_name}"
