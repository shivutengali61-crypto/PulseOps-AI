"""Cryptographic primitives: bcrypt hashing, JWT auth, Fernet encryption-at-rest, API keys, audit hash chaining."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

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


def create_access_token(subject: str, role: str, email: str, expires_minutes: int | None = None) -> str:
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
        "jti": secrets.token_hex(12),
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
