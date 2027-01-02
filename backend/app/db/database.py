"""SQLAlchemy 2.0 database engine and session management (PostgreSQL primary, SQLite fallback)."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


def _build_engine(database_url: str):
    is_sqlite = database_url.startswith("sqlite")
    kwargs: dict[str, Any] = {"pool_pre_ping": True, "future": True}
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        kwargs["pool_size"] = 10
        kwargs["max_overflow"] = 20

    eng = create_engine(database_url, **kwargs)
    if is_sqlite:
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()
    return eng


settings = get_settings()
engine = _build_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def configure_database(database_url: str) -> None:
    """Rebind engine and existing SessionLocal in place (useful in isolated pytest fixtures)."""
    global engine
    engine = _build_engine(database_url)
    SessionLocal.configure(bind=engine)


def init_db() -> None:
    from sqlalchemy import inspect
    from app.db import models  # noqa: F401
    Base.metadata.create_all(bind=engine)

    # Lightweight additive migration for pre-existing local databases
    insp = inspect(engine)
    if insp.has_table("users"):
        existing_cols = {c["name"] for c in insp.get_columns("users")}
        with engine.begin() as conn:
            if "encrypted_totp_secret" not in existing_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN encrypted_totp_secret TEXT NOT NULL DEFAULT ''"))
            if "backup_code_hashes" not in existing_cols:
                col_type = "JSON" if engine.dialect.name != "sqlite" else "TEXT"
                conn.execute(text(f"ALTER TABLE users ADD COLUMN backup_code_hashes {col_type} NOT NULL DEFAULT '[]'"))
            if "auth_provider" not in existing_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN auth_provider VARCHAR(32) NOT NULL DEFAULT 'local'"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_db_health() -> dict[str, Any]:
    dialect = engine.dialect.name
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"dialect": dialect, "healthy": True}
    except Exception as exc:
        return {"dialect": dialect, "healthy": False, "error": str(exc)}
