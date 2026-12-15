"""Unit and API tests for the target FastAPI application."""

import os
from pathlib import Path
import tempfile

import pytest
from fastapi.testclient import TestClient

# Configure isolated SQLite DB before importing app
_tmp_db = Path(tempfile.gettempdir()) / "test_devsecops_app.db"
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db}"

from app.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def clean_db():
    """Reset tables before each test."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


def test_health_and_readiness():
    with TestClient(app) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json()["database"] == "connected"


def test_security_headers_present():
    with TestClient(app) as client:
        res = client.get("/healthz")
        assert res.headers["X-Content-Type-Options"] == "nosniff"
        assert res.headers["X-Frame-Options"] == "DENY"


def test_asset_crud_lifecycle():
    with TestClient(app) as client:
        create_res = client.post(
            "/api/assets",
            json={"name": "billing-api", "environment": "prod", "owner": "secops"},
        )
        assert create_res.status_code == 201
        asset_id = create_res.json()["id"]

        # Duplicate should return 409
        dup_res = client.post(
            "/api/assets",
            json={"name": "billing-api", "environment": "prod", "owner": "secops"},
        )
        assert dup_res.status_code == 409

        list_res = client.get("/api/assets")
        assert list_res.status_code == 200
        assert len(list_res.json()) == 1

        del_res = client.delete(f"/api/assets/{asset_id}")
        assert del_res.status_code == 204
        assert client.get("/api/assets").json() == []


def test_asset_rejects_invalid_name():
    with TestClient(app) as client:
        res = client.post(
            "/api/assets",
            json={"name": "bad name; DROP TABLE", "environment": "prod", "owner": "secops"},
        )
        assert res.status_code == 422


def test_metrics_endpoint():
    with TestClient(app) as client:
        res = client.get("/metrics")
        assert res.status_code == 200
        assert "devsecops_app_assets_total" in res.text
