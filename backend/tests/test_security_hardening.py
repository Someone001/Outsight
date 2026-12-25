"""Regression tests for Phase 6+ defensive security hardening."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.db.models import BackgroundJob, Domain, Project
from surfaceshift.engine.job_worker import execute_job


def test_api_responses_include_defensive_security_headers(test_client: TestClient) -> None:
    resp = test_client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "no-referrer"


def test_backup_validate_rejects_non_db_filename(test_client: TestClient) -> None:
    resp = test_client.post("/api/v1/backups/notes.meta.json/validate")
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "invalid_backup_name"


def test_assessment_request_rejects_out_of_range_ports(test_client: TestClient) -> None:
    resp = test_client.post("/api/v1/assets/1/assess", json={"http_port": 99999, "https_port": -1})
    assert resp.status_code == 422


def test_job_worker_handles_malformed_port_payload_safely(tmp_path: Path) -> None:
    db_path = tmp_path / "hardening.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        p = Project(name="HardeningProj")
        s.add(p)
        s.flush()
        d = Domain(project_id=p.id, root_domain="example.org", is_active_scan_allowed=True)
        s.add(d)
        s.flush()
        bad_job = BackgroundJob(
            domain_id=d.id,
            job_type="http_assessment",
            status="running",
            payload_json='{"http_port": 99999}',
            next_run_at=datetime.now(timezone.utc),
        )
        s.add(bad_job)
        s.commit()

        result = execute_job(s, bad_job, settings)
        assert result.status == "failed"
        assert "Invalid job port configuration" in (result.error_summary or "")
