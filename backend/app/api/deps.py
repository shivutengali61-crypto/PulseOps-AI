"""Authentication & RBAC FastAPI dependencies."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

import jwt
from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import decode_access_token, hash_api_key
from app.db.database import get_db
from app.db.models import ApiKey, User, UserSession


@dataclass
class Principal:
    id: str
    email: str
    role: str
    auth_type: str  # jwt | api_key
    jti: str | None = None


def get_current_principal(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> Principal:
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = decode_access_token(token)
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired token: {exc}",
            )
        user = db.get(User, payload["sub"])
        if not user or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not active")
        jti = payload.get("jti")
        if jti:
            sess = db.execute(select(UserSession).where(UserSession.jti == jti)).scalar_one_or_none()
            if sess and sess.is_revoked:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has been revoked")
            if sess:
                sess.last_seen_at = datetime.now(timezone.utc)
                db.commit()
        return Principal(id=user.id, email=user.email, role=user.role, auth_type="jwt", jti=jti)

    if x_api_key:
        digest = hash_api_key(x_api_key.strip())
        api_key = db.execute(
            select(ApiKey).where(ApiKey.key_hash == digest, ApiKey.is_revoked.is_(False))
        ).scalar_one_or_none()
        if not api_key:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key")
        api_key.last_used_at = datetime.now(timezone.utc)
        db.commit()
        return Principal(id=api_key.id, email=f"apikey:{api_key.name}", role=api_key.role, auth_type="api_key")

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")


def require_roles(*allowed_roles: str):
    def _checker(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role}' lacks permission. Required: {', '.join(allowed_roles)}",
            )
        return principal

    return _checker
