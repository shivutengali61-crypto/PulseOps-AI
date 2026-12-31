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


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_pulseops.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["BACKGROUND_MONITOR_ENABLED"] = "false"
    os.environ["SEED_DEMO_DATA"] = "true"
    os.environ["GEMINI_API_KEY"] = ""
    os.environ["JWT_SECRET_KEY"] = "test-secret-key-for-pulseops-ai-suite-32bytes"

    from app.core.config import get_settings
    get_settings.cache_clear()

    from app.db.database import configure_database, init_db
    configure_database(f"sqlite:///{db_file}")
    init_db()

    from main import create_app
    app = create_app()
    with TestClient(app) as c:
        yield c
