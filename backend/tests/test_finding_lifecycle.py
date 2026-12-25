"""Tests for finding lifecycle transitions, history, deduplication, and risk overview."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.api.routes.assessment import _persist_finding
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.db.models import Asset, Domain, Finding, Project, ScanRun, Snapshot
from surfaceshift.engine.finding_rules import FindingRecord


def _setup(tmp_path: Path):
    db_path = tmp_path / "finding_lifecycle.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        p = Project(name="RiskProj")
        s.add(p)
        s.flush()
        d = Domain(project_id=p.id, root_domain="example.org", is_active_scan_allowed=True)
        s.add(d)
        s.flush()
        a = Asset(domain_id=d.id, hostname="api.example.org", source="ct_crtsh", authorization_state="candidate", lifecycle_state="dns_validated")
        s.add(a)
        s.flush()
        scan = ScanRun(domain_id=d.id, status="completed", scan_mode="active_assessment")
        s.add(scan)
        s.flush()
        snap = Snapshot(scan_run_id=scan.id, domain_id=d.id, snapshot_hash="h1", asset_count=1)
        s.add(snap)
        s.commit()
        ids = (d.id, a.id, snap.id)

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        sess = SessionLocal()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), SessionLocal, ids


def test_finding_dedup_lifecycle_history_and_overview(tmp_path: Path) -> None:
    client, SessionLocal, (dom_id, asset_id, snap_id) = _setup(tmp_path)
    now = datetime.now(timezone.utc)

    rec = FindingRecord(
        finding_id="det-1",
        asset_hostname="api.example.org",
        finding_type="tls_certificate_expiring_soon",
        category="tls",
        severity="medium",
        confidence="high",
        observation_status="observed",
        first_observed=now,
        last_observed=now,
        title="TLS certificate expires within 30 days",
        explanation="Approaching expiration.",
        recommendation="Renew certificate.",
        evidence={"remaining_days": 14},
    )

    with SessionLocal() as s:
        _persist_finding(s, domain_id=dom_id, asset_id=asset_id, snapshot_id=snap_id, rec=rec, source="tls_inspector")
        _persist_finding(s, domain_id=dom_id, asset_id=asset_id, snapshot_id=snap_id, rec=rec, source="tls_inspector")
        s.commit()
        rows = s.execute(select(Finding)).scalars().all()
        assert len(rows) == 1  # Deduplicated!
        finding_id = rows[0].id
        assert rows[0].confidence == "high"
        assert rows[0].severity == "medium"

    # Transition across lifecycle states
    for next_state in ("acknowledged", "in_progress", "accepted_risk", "false_positive", "resolved"):
        resp = client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"status": next_state, "resolution_note": f"Moved to {next_state}"},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == next_state

    detail = client.get(f"/api/v1/findings/{finding_id}").json()
    assert detail["observation_state"] == "confirmed_resolved"
    assert detail["resolved_at"] is not None
    assert len(detail["events"]) == 7  # detected + reobserved + 5 transitions

    ov = client.get("/api/v1/findings/overview").json()
    assert ov["total_findings"] == 1
    assert ov["by_severity"]["medium"] == 1
    assert ov["resolved_findings"] == 1
    assert "risk_score" not in ov  # No invented numerical risk scores
