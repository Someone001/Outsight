"""Tests for scheduled monitoring, overlap protection, missed recovery, and ownership enforcement."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.db.models import BackgroundJob, Domain, MonitoringSchedule, Project
from surfaceshift.engine.scheduler import dispatch_due_schedules


def _setup(tmp_path: Path):
    db_path = tmp_path / "schedules.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        p = Project(name="SchedProj")
        s.add(p)
        s.flush()
        d_ver = Domain(project_id=p.id, root_domain="verified.test", is_active_scan_allowed=True)
        d_unver = Domain(project_id=p.id, root_domain="unverified.test", is_active_scan_allowed=False)
        s.add_all([d_ver, d_unver])
        s.commit()
        ids = (d_ver.id, d_unver.id)

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        sess = SessionLocal()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), SessionLocal, ids


def test_schedule_crud_and_ownership_enforcement(tmp_path: Path) -> None:
    client, _SessionLocal, (d_ver_id, d_unver_id) = _setup(tmp_path)

    # Unverified domain CANNOT schedule active assessments
    blocked = client.post(
        "/api/v1/schedules",
        json={"domain_id": d_unver_id, "schedule_type": "http_assessment", "cadence": "daily"},
    )
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "ownership_not_verified"

    # Custom interval < 15 minutes rejected
    bad_custom = client.post(
        "/api/v1/schedules",
        json={"domain_id": d_ver_id, "schedule_type": "dns_discovery", "cadence": "custom", "custom_interval_minutes": 5},
    )
    assert bad_custom.status_code == 422

    # Create valid schedule
    created = client.post(
        "/api/v1/schedules",
        json={"domain_id": d_ver_id, "schedule_type": "tls_monitoring", "cadence": "every_6h"},
    )
    assert created.status_code == 201
    sched_id = created.json()["id"]
    assert created.json()["interval_minutes"] == 360
    assert created.json()["enabled"] is True

    # Edit cadence
    edited = client.patch(f"/api/v1/schedules/{sched_id}", json={"cadence": "weekly"})
    assert edited.status_code == 200
    assert edited.json()["interval_minutes"] == 10080

    # Pause & resume
    paused = client.post(f"/api/v1/schedules/{sched_id}/pause")
    assert paused.status_code == 200
    assert paused.json()["enabled"] is False

    resumed = client.post(f"/api/v1/schedules/{sched_id}/resume")
    assert resumed.status_code == 200
    assert resumed.json()["enabled"] is True

    # Delete
    deleted = client.delete(f"/api/v1/schedules/{sched_id}")
    assert deleted.status_code == 200
    assert client.get("/api/v1/schedules").json() == []


def test_dispatch_missed_schedule_overlap_protection_and_revocation(tmp_path: Path) -> None:
    _client, SessionLocal, (d_ver_id, _d_unver_id) = _setup(tmp_path)
    now = datetime.now(timezone.utc)
    past = now - timedelta(hours=24)

    with SessionLocal() as s:
        sched = MonitoringSchedule(
            domain_id=d_ver_id,
            schedule_type="http_assessment",
            cadence="every_6h",
            interval_minutes=360,
            enabled=True,
            next_run_at=past,
        )
        s.add(sched)
        s.commit()

        # Missed schedule after restart dispatches exactly ONCE
        assert dispatch_due_schedules(s, now=now) == 1
        jobs = s.execute(select(BackgroundJob)).scalars().all()
        assert len(jobs) == 1

        # Running dispatch again immediately does NOT create duplicates
        sched.next_run_at = past
        s.commit()
        assert dispatch_due_schedules(s, now=now) == 0
        assert len(s.execute(select(BackgroundJob)).scalars().all()) == 1

        # Clear active job, revoke ownership -> dispatch MUST skip active schedule
        jobs[0].status = "completed"
        dom = s.get(Domain, d_ver_id)
        assert dom is not None
        dom.is_active_scan_allowed = False
        sched.next_run_at = past
        s.commit()

        assert dispatch_due_schedules(s, now=now) == 0
        assert len(s.execute(select(BackgroundJob)).scalars().all()) == 1
