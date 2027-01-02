"""Shared pytest fixtures for isolated PulseOps AI tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))


import secrets


TEST_ADMIN_EMAIL = "test-admin@example.com"
TEST_ADMIN_PASSWORD = secrets.token_urlsafe(24)


@pytest.fixture()
def admin_creds():
    return {"email": TEST_ADMIN_EMAIL, "password": TEST_ADMIN_PASSWORD}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_pulseops.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("BACKGROUND_MONITOR_ENABLED", "false")
    monkeypatch.setenv("SEED_DEMO_DATA", "true")
    monkeypatch.setenv("DEMO_ADMIN_EMAIL", TEST_ADMIN_EMAIL)
    monkeypatch.setenv("DEMO_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    monkeypatch.setenv("DEMO_ANALYST_EMAIL", "")
    monkeypatch.setenv("DEMO_ANALYST_PASSWORD", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(32))

    from app.core.config import get_settings
    get_settings.cache_clear()

    from app.db.database import configure_database, init_db
    configure_database(f"sqlite:///{db_file}")
    init_db()

    from main import create_app
    app = create_app()
    with TestClient(app) as c:
        yield c
