"""Tests for the forgotten-infrastructure investigation engine and report accuracy."""

from __future__ import annotations

import json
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
from surfaceshift.db.models import Asset, Domain, Project, ScanRun, Snapshot
from surfaceshift.engine.investigation_engine import build_investigation_candidates


def test_investigation_rules_and_repeated_observation_requirement() -> None:
    t1 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)

    # Single snapshot: single DNS NXDOMAIN CNAME and single HTTP timeout must NOT flag yet
    single = build_investigation_candidates(
        root_domain="example.org",
        snapshots=[
            {
                "id": 1,
                "scan_run_id": 1,
                "created_at": t1,
                "is_complete": True,
                "discovery_source_status": "ok",
                "assets": {
                    "dev.example.org": {"dns": {"A": ["93.184.216.1"]}, "dns_statuses": {"A": "ok"}},
                    "staging.example.org": {
                        "dns": {"CNAME": ["old.cloud.test"]},
                        "dns_statuses": {"A": "nxdomain", "CNAME": "ok"},
                        "http": {"https": {"outcome": "timeout"}},
                        "tls": {"remaining_days": 12, "not_after": "2026-12-14T00:00:00+00:00", "issuer": "CN=CA"},
                    },
                },
            }
        ],
    )
    single_rules = {(c.asset_hostname, c.rule_id) for c in single}
    assert ("dev.example.org", "dev_labelled_subdomain") in single_rules
    assert ("staging.example.org", "staging_labelled_subdomain") in single_rules
    assert ("staging.example.org", "expiring_tls_certificate") in single_rules
    assert ("staging.example.org", "potentially_dangling_cname") not in single_rules
    assert ("staging.example.org", "repeatedly_unavailable_service") not in single_rules

    # Two snapshots: repeated NXDOMAIN CNAME & repeated timeout + DNS change + newly reachable service
    double = build_investigation_candidates(
        root_domain="example.org",
        snapshots=[
            {
                "id": 1,
                "scan_run_id": 1,
                "created_at": t1,
                "is_complete": True,
                "discovery_source_status": "ok",
                "assets": {
                    "dev.example.org": {
                        "dns": {"A": ["93.184.216.1"]},
                        "dns_statuses": {"A": "ok"},
                        "http": {"https": {"outcome": "connection_error"}},
                    },
                    "staging.example.org": {
                        "dns": {"CNAME": ["old.cloud.test"]},
                        "dns_statuses": {"A": "nxdomain", "CNAME": "ok"},
                        "http": {"https": {"outcome": "timeout"}},
                    },
                },
            },
            {
                "id": 2,
                "scan_run_id": 2,
                "created_at": t2,
                "is_complete": True,
                "discovery_source_status": "ok",
                "assets": {
                    "dev.example.org": {
                        "dns": {"A": ["93.184.216.99"]},
                        "dns_statuses": {"A": "ok"},
                        "http": {"https": {"outcome": "ok", "status_code": 200}},
                    },
                    "staging.example.org": {
                        "dns": {"CNAME": ["old.cloud.test"]},
                        "dns_statuses": {"A": "nxdomain", "CNAME": "ok"},
                        "http": {"https": {"outcome": "timeout"}},
                    },
                },
            },
        ],
    )
    by_key = {(c.asset_hostname, c.rule_id): c for c in double}
    assert ("staging.example.org", "potentially_dangling_cname") in by_key
    assert "not a confirmed subdomain takeover" in by_key[("staging.example.org", "potentially_dangling_cname")].observed_condition
    assert ("staging.example.org", "repeatedly_unavailable_service") in by_key
    assert ("dev.example.org", "unexpected_dns_change") in by_key
    assert ("dev.example.org", "newly_reachable_service") in by_key


def test_reports_match_database_and_include_incomplete_warnings(tmp_path: Path) -> None:
    db_path = tmp_path / "phase5_reports.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        proj = Project(name="Ops")
        s.add(proj)
        s.flush()
        dom = Domain(project_id=proj.id, root_domain="example.org", is_active_scan_allowed=True)
        s.add(dom)
        s.flush()
        asset = Asset(
            domain_id=dom.id,
            hostname="dev.example.org",
            asset_type="subdomain",
            source="ct_crtsh",
            authorization_state="candidate",
            lifecycle_state="dns_validated",
        )
        s.add(asset)
        scan = ScanRun(domain_id=dom.id, status="partial", scan_mode="passive_only")
        s.add(scan)
        s.flush()
        snap = Snapshot(
            scan_run_id=scan.id,
            domain_id=dom.id,
            snapshot_hash="abc",
            asset_count=1,
            discovery_source_status="failed",
            is_complete=False,
            snapshot_payload_json=json.dumps({"dev.example.org": {"dns": {"A": ["93.184.216.1"]}, "dns_statuses": {"A": "ok"}}}),
        )
        s.add(snap)
        s.commit()
        dom_id = dom.id

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        sess = SessionLocal()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    inv_resp = client.get(f"/api/v1/domains/{dom_id}/investigations")
    assert inv_resp.status_code == 200
    assert any(i["rule_id"] == "dev_labelled_subdomain" for i in inv_resp.json())

    rep_json = client.get(f"/api/v1/reports/export?format=json&domain_id={dom_id}").json()
    assert rep_json["summary"]["assets"] == 1
    assert rep_json["summary"]["investigation_candidates"] == 1
    assert any("incomplete" in w.lower() for w in rep_json["warnings"])
    assert len(rep_json["limitations"]) >= 3

    rep_csv = client.get(f"/api/v1/reports/export?format=csv&domain_id={dom_id}").text
    assert "dev.example.org" in rep_csv
    assert "finding_id,rule_id,severity" in rep_csv

    rep_pdf = client.get(f"/api/v1/reports/export?format=pdf&domain_id={dom_id}")
    assert rep_pdf.status_code == 200
    assert rep_pdf.content.startswith(b"%PDF")
