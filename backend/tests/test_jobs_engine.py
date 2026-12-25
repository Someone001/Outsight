"""Tests for SQLite background job queue, concurrency, retries, cancellation, recovery, and security."""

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
from surfaceshift.db.models import Asset, BackgroundJob, Domain, Project
from surfaceshift.engine.job_worker import (
    claim_next_job,
    execute_job,
    recover_interrupted_jobs,
)


def _setup(tmp_path: Path):
    db_path = tmp_path / "jobs.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING", discovery_rate_limit_seconds=0.0)
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        p = Project(name="JobsProj")
        s.add(p)
        s.flush()
        d1 = Domain(project_id=p.id, root_domain="one.test", is_active_scan_allowed=True)
        d2 = Domain(project_id=p.id, root_domain="two.test", is_active_scan_allowed=True)
        s.add_all([d1, d2])
        s.flush()
        a1 = Asset(domain_id=d1.id, hostname="one.test", source="manual", authorization_state="candidate", lifecycle_state="dns_validated")
        s.add(a1)
        s.commit()
        ids = (d1.id, d2.id, a1.id)

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        sess = SessionLocal()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), SessionLocal, settings, ids


def test_enqueue_dedup_cancel_and_retry(tmp_path: Path) -> None:
    client, _SessionLocal, _settings, (d1_id, _d2_id, a1_id) = _setup(tmp_path)

    j1 = client.post("/api/v1/jobs", json={"domain_id": d1_id, "job_type": "http_assessment", "asset_id": a1_id})
    assert j1.status_code == 201
    job_id = j1.json()["id"]
    assert j1.json()["status"] == "queued"

    # Duplicate active job rejected
    dup = client.post("/api/v1/jobs", json={"domain_id": d1_id, "job_type": "http_assessment", "asset_id": a1_id})
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "duplicate_job"

    # Cancel queued job
    cancelled = client.post(f"/api/v1/jobs/{job_id}/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    # Retry cancelled job
    retried = client.post(f"/api/v1/jobs/{job_id}/retry")
    assert retried.status_code == 200
    assert retried.json()["status"] == "queued"


def test_per_domain_and_global_concurrency_locks(tmp_path: Path) -> None:
    _client, SessionLocal, _settings, (d1_id, d2_id, _a1_id) = _setup(tmp_path)
    now = datetime.now(timezone.utc)
    with SessionLocal() as s:
        s.add_all(
            [
                BackgroundJob(domain_id=d1_id, job_type="drift_comparison", status="queued", next_run_at=now),
                BackgroundJob(domain_id=d1_id, job_type="domain_discovery", status="queued", next_run_at=now),
                BackgroundJob(domain_id=d2_id, job_type="drift_comparison", status="queued", next_run_at=now),
            ]
        )
        s.commit()

        claimed1 = claim_next_job(s, worker_id="w1", global_concurrency=2, now=now)
        assert claimed1 is not None and claimed1.domain_id == d1_id

        # Second claim MUST skip d1_id (per-domain lock) and pick d2_id
        claimed2 = claim_next_job(s, worker_id="w2", global_concurrency=2, now=now)
        assert claimed2 is not None and claimed2.domain_id == d2_id

        # Third claim MUST return None (global_concurrency=2 reached)
        claimed3 = claim_next_job(s, worker_id="w3", global_concurrency=2, now=now)
        assert claimed3 is None


def test_recover_interrupted_jobs_and_security_revalidation(tmp_path: Path) -> None:
    _client, SessionLocal, settings, (d1_id, _d2_id, a1_id) = _setup(tmp_path)
    now = datetime.now(timezone.utc)
    with SessionLocal() as s:
        stuck = BackgroundJob(
            domain_id=d1_id,
            asset_id=a1_id,
            job_type="http_assessment",
            status="running",
            attempts=1,
            max_attempts=3,
            next_run_at=now,
        )
        s.add(stuck)
        s.commit()
        stuck_id = stuck.id

        # Simulate worker restart recovery
        recovered = recover_interrupted_jobs(s, base_backoff_seconds=0.0)
        assert recovered == 1
        refreshed = s.get(BackgroundJob, stuck_id)
        assert refreshed is not None and refreshed.status == "queued"

        # Revoke domain ownership AFTER queueing — worker MUST refuse execution
        dom = s.get(Domain, d1_id)
        assert dom is not None
        dom.is_active_scan_allowed = False
        s.commit()

        claimed = claim_next_job(s, worker_id="w1", global_concurrency=2, now=datetime.now(timezone.utc))
        assert claimed is not None
        finished = execute_job(s, claimed, settings, base_backoff_seconds=0.0)
        assert finished.status == "failed"
        assert "ownership_not_verified" in (finished.error_summary or "")
