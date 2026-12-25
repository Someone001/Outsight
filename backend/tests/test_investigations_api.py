"""Integration tests for the Investigation Management API."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.db.models import Asset, Domain, Finding, Project, ScanRun, Snapshot


def _setup(tmp_path: Path):
    db_path = tmp_path / "investigations_api.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        p = Project(name="InvProj")
        s.add(p)
        s.flush()
        d = Domain(project_id=p.id, root_domain="example.org", is_active_scan_allowed=True)
        s.add(d)
        s.flush()
        a1 = Asset(domain_id=d.id, hostname="staging.example.org", source="ct_crtsh", authorization_state="candidate", lifecycle_state="dns_validated")
        a2 = Asset(domain_id=d.id, hostname="old.example.org", source="ct_crtsh", authorization_state="candidate", lifecycle_state="dns_validated")
        s.add_all([a1, a2])
        s.flush()
        scan = ScanRun(domain_id=d.id, status="completed", scan_mode="passive_only")
        s.add(scan)
        s.flush()
        snap = Snapshot(scan_run_id=scan.id, domain_id=d.id, snapshot_hash="h1", asset_count=2)
        s.add(snap)
        s.flush()
        f1 = Finding(domain_id=d.id, asset_id=a1.id, snapshot_id=snap.id, rule_id="missing_csp", category="headers", severity="info", status="open", title="CSP missing", summary="Observation")
        s.add(f1)
        s.commit()
        ids = (d.id, a1.id, a2.id, f1.id)

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        sess = SessionLocal()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), ids


def test_investigation_lifecycle_dedup_notes_and_timeline(tmp_path: Path) -> None:
    client, (dom_id, a1_id, a2_id, f1_id) = _setup(tmp_path)

    # 1. Create investigation (severity and confidence tracked separately)
    create_resp = client.post(
        "/api/v1/investigations",
        json={
            "domain_id": dom_id,
            "title": "Review potentially dangling CNAME on staging.example.org",
            "summary": "Suspicious DNS configuration — not a confirmed subdomain takeover.",
            "rule_id": "potentially_dangling_cname",
            "severity": "medium",
            "confidence": "low",
            "asset_ids": [a1_id],
            "finding_ids": [f1_id],
            "evidence": {"cname": "old.cloud.test", "nxdomain_observations": 2},
        },
    )
    assert create_resp.status_code == 201
    inv = create_resp.json()
    inv_id = inv["id"]
    assert inv["status"] == "open"
    assert inv["severity"] == "medium"
    assert inv["confidence"] == "low"
    assert inv["asset_count"] == 1
    assert inv["finding_count"] == 1

    # 2. Duplicate unresolved investigation for same underlying issue is blocked (409)
    dup_resp = client.post(
        "/api/v1/investigations",
        json={
            "domain_id": dom_id,
            "title": "Duplicate",
            "summary": "Should be rejected",
            "rule_id": "potentially_dangling_cname",
            "severity": "medium",
            "confidence": "low",
            "asset_ids": [a1_id],
            "finding_ids": [f1_id],
        },
    )
    assert dup_resp.status_code == 409
    assert dup_resp.json()["error"]["code"] == "duplicate_investigation"

    # 3. Link second asset
    link_resp = client.post(f"/api/v1/investigations/{inv_id}/link", json={"asset_ids": [a2_id]})
    assert link_resp.status_code == 200
    assert link_resp.json()["asset_count"] == 2

    # 4. Add analyst note
    note_resp = client.post(
        f"/api/v1/investigations/{inv_id}/notes",
        json={"author": "sec-analyst", "body": "Checking DNS ownership with platform team."},
    )
    assert note_resp.status_code == 201
    assert len(note_resp.json()["notes"]) == 1

    # 5. Transition to investigating, then resolved with explanation
    p1 = client.patch(f"/api/v1/investigations/{inv_id}", json={"status": "investigating"})
    assert p1.status_code == 200
    assert p1.json()["resolved_at"] is None

    p2 = client.patch(
        f"/api/v1/investigations/{inv_id}",
        json={"status": "resolved", "resolution_note": "Stale DNS record removed by owner."},
    )
    assert p2.status_code == 200
    assert p2.json()["status"] == "resolved"
    assert p2.json()["resolved_at"] is not None
    assert p2.json()["resolution_note"] == "Stale DNS record removed by owner."
    assert len(p2.json()["events"]) == 5

    # 6. Search & filters
    assert len(client.get("/api/v1/investigations?status=resolved&severity=medium&q=staging").json()) == 1
    assert len(client.get("/api/v1/investigations?status=open").json()) == 0

    # 7. After resolution, a fresh investigation for the same rule/asset is allowed
    recreate_resp = client.post(
        "/api/v1/investigations",
        json={
            "domain_id": dom_id,
            "title": "Follow-up investigation",
            "summary": "Re-observed suspicious CNAME",
            "rule_id": "potentially_dangling_cname",
            "severity": "medium",
            "confidence": "medium",
            "asset_ids": [a1_id],
            "finding_ids": [f1_id],
        },
    )
    assert recreate_resp.status_code == 201
