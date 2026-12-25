"""Health-check and error-handling tests (Phase 0)."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from surfaceshift.api.app import create_app
from surfaceshift.config import Settings
from surfaceshift.db.base import get_db


def test_health_reports_empty_database(test_client: TestClient) -> None:
    response = test_client.get("/api/v1/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "SurfaceShift"
    assert payload["status"] == "ok"
    assert payload["database"]["reachable"] is True
    assert payload["database"]["state"] == "empty"
    assert payload["database"]["counts"]["domains"] == 0
    assert payload["database"]["counts"]["assets"] == 0
    assert payload["database"]["counts"]["findings"] == 0


def test_db_health_returns_503_when_database_fails(tmp_path: Path) -> None:
    settings = Settings(env="test", database_url=f"sqlite:///{tmp_path / 'unused.db'}")
    app = create_app(settings)

    class _BrokenSession:
        def execute(self, *_args, **_kwargs):
            raise OperationalError("SELECT 1", {}, Exception("simulated disk error"))

        def close(self) -> None:
            return None

    def _broken_db() -> Generator[Session, None, None]:
        yield _BrokenSession()  # type: ignore[misc]

    app.dependency_overrides[get_db] = _broken_db

    with TestClient(app) as client:
        response = client.get("/api/v1/health/db")
        assert response.status_code == 503
        body = response.json()
        assert body["reachable"] is False
        assert body["state"] == "unavailable"


def test_health_reports_schema_missing_before_migration(tmp_path: Path) -> None:
    unmigrated_db = tmp_path / "unmigrated.db"
    settings = Settings(env="test", database_url=f"sqlite:///{unmigrated_db}")
    app = create_app(settings)

    with TestClient(app) as client:
        response = client.get("/api/v1/health/db")
        assert response.status_code == 503
        body = response.json()
        assert body["reachable"] is True
        assert body["state"] == "schema_missing"


def test_404_uses_consistent_error_envelope(test_client: TestClient) -> None:
    response = test_client.get("/api/v1/nonexistent")
    assert response.status_code == 404
    body = response.json()
    assert "error" in body
    assert body["error"]["code"] == "http_404"
