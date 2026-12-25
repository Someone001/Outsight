"""Tests for domain deletion and DNS TXT ownership verification reset."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from types import SimpleNamespace

import dns.resolver
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.api.routes.domains import get_dns_service
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.db.models import (
    Asset,
    DnsRecord,
    Domain,
    Evidence,
    Finding,
    HttpObservation,
    OwnershipVerification,
    Project,
    ScanRun,
    Snapshot,
    TlsObservation,
)
from surfaceshift.engine.dns_service import DnsService


class _Ans(list):
    def __init__(self, vals):
        super().__init__(vals)
        self.rrset = SimpleNamespace(ttl=300)


class _MapResolver:
    def __init__(self, mapping: dict):
        self.mapping = mapping

    def resolve(self, hostname: str, rtype: str, raise_on_no_answer: bool = True):
        val = self.mapping.get((hostname, rtype))
        if isinstance(val, Exception):
            raise val
        if val is None:
            raise dns.resolver.NoAnswer()
        return val


def _make_env(tmp_path: Path, dns_map: dict):
    db_path = tmp_path / "domain_mgmt.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    def _override_dns() -> DnsService:
        return DnsService(resolver=_MapResolver(dns_map))  # type: ignore[arg-type]

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_dns_service] = _override_dns
    return TestClient(app), SessionLocal


def _seed_domain_with_data(SessionLocal, project_id: int, root_domain: str, verified: bool = True) -> tuple[int, int]:
    with SessionLocal() as s:
        dom = Domain(project_id=project_id, root_domain=root_domain, is_active_scan_allowed=verified)
        s.add(dom)
        s.flush()
        ver = OwnershipVerification(
            domain_id=dom.id,
            method="dns_txt",
            record_name=f"_surfaceshift-verify.{root_domain}",
            challenge_token=f"surfaceshift-verification=old-{root_domain}",
            status="verified" if verified else "pending",
        )
        s.add(ver)
        asset = Asset(
            domain_id=dom.id,
            hostname=root_domain,
            asset_type="root_domain",
            source="root_domain_input",
            authorization_state="candidate",
            lifecycle_state="dns_validated",
        )
        s.add(asset)
        s.flush()
        scan = ScanRun(domain_id=dom.id, status="completed", scan_mode="passive_only")
        s.add(scan)
        s.flush()
        snap = Snapshot(scan_run_id=scan.id, domain_id=dom.id, snapshot_hash="abc", asset_count=1)
        s.add(snap)
        s.flush()
        s.add(DnsRecord(snapshot_id=snap.id, asset_id=asset.id, record_type="A", value="93.184.216.34", resolution_status="ok"))
        s.add(HttpObservation(snapshot_id=snap.id, asset_id=asset.id, scheme="https", port=443, outcome="ok", status_code=200))
        s.add(TlsObservation(snapshot_id=snap.id, asset_id=asset.id, port=443, outcome="ok", validation_passed=True))
        finding = Finding(
            domain_id=dom.id,
            asset_id=asset.id,
            snapshot_id=snap.id,
            rule_id="missing_csp",
            category="headers",
            severity="info",
            status="open",
            title="CSP missing",
            summary="Observation",
        )
        s.add(finding)
        s.flush()
        s.add(Evidence(finding_id=finding.id, evidence_type="headers", source="http_assessor", payload_json="{}"))
        s.commit()
        return dom.id, asset.id


def test_delete_domain_requires_confirmation_and_cascades_cleanly(tmp_path: Path) -> None:
    client, SessionLocal = _make_env(tmp_path, {})
    with SessionLocal() as s:
        p = Project(name="Mgmt")
        s.add(p)
        s.commit()
        proj_id = p.id

    dom_a_id, _ = _seed_domain_with_data(SessionLocal, proj_id, "alpha.test")
    dom_b_id, _ = _seed_domain_with_data(SessionLocal, proj_id, "beta.test")

    # Wrong confirmation must fail
    bad = client.delete(f"/api/v1/domains/{dom_a_id}?confirm_domain=beta.test")
    assert bad.status_code == 400
    assert bad.json()["error"]["code"] == "confirmation_mismatch"

    # Non-existent domain must return 404
    missing = client.delete("/api/v1/domains/9999?confirm_domain=alpha.test")
    assert missing.status_code == 404

    # Correct confirmation deletes alpha.test and cascades cleanly
    ok = client.delete(f"/api/v1/domains/{dom_a_id}?confirm_domain=ALPHA.TEST.")
    assert ok.status_code == 200
    assert ok.json()["deleted"] is True

    with SessionLocal() as s:
        assert s.get(Domain, dom_a_id) is None
        assert s.execute(select(Asset).where(Asset.domain_id == dom_a_id)).scalars().all() == []
        assert s.execute(select(ScanRun).where(ScanRun.domain_id == dom_a_id)).scalars().all() == []
        assert s.execute(select(Snapshot).where(Snapshot.domain_id == dom_a_id)).scalars().all() == []
        assert s.execute(select(Finding).where(Finding.domain_id == dom_a_id)).scalars().all() == []
        assert s.execute(select(OwnershipVerification).where(OwnershipVerification.domain_id == dom_a_id)).scalars().all() == []
        # beta.test and its child records remain completely intact
        assert s.get(Domain, dom_b_id) is not None
        assert len(s.execute(select(Asset).where(Asset.domain_id == dom_b_id)).scalars().all()) == 1
        assert len(s.execute(select(DnsRecord)).scalars().all()) == 1
        assert len(s.execute(select(HttpObservation)).scalars().all()) == 1
        assert len(s.execute(select(TlsObservation)).scalars().all()) == 1
        assert len(s.execute(select(Evidence)).scalars().all()) == 1


def test_regenerate_verification_token_revokes_old_and_preserves_data(tmp_path: Path) -> None:
    dns_map: dict = {}
    client, SessionLocal = _make_env(tmp_path, dns_map)
    with SessionLocal() as s:
        p = Project(name="Regen")
        s.add(p)
        s.commit()
        proj_id = p.id

    dom_id, asset_id = _seed_domain_with_data(SessionLocal, proj_id, "saffron.test", verified=True)
    old_token = "surfaceshift-verification=old-saffron.test"

    # Regenerate token
    r1 = client.post(f"/api/v1/domains/{dom_id}/verification/regenerate")
    assert r1.status_code == 200
    body1 = r1.json()
    new_token = body1["verification"]["challenge_token"]
    assert new_token != old_token
    assert body1["is_active_scan_allowed"] is False
    assert body1["verification"]["status"] == "pending"

    # Assets and snapshots MUST be preserved
    with SessionLocal() as s:
        assert len(s.execute(select(Asset).where(Asset.domain_id == dom_id)).scalars().all()) == 1
        assert len(s.execute(select(Snapshot).where(Snapshot.domain_id == dom_id)).scalars().all()) == 1

    # Active assessment must be blocked after reset
    blocked = client.post(f"/api/v1/assets/{asset_id}/assess")
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "ownership_not_verified"

    # Old token in DNS must NOT verify
    record_name = "_surfaceshift-verify.saffron.test"
    dns_map[(record_name, "TXT")] = _Ans([SimpleNamespace(strings=[old_token.encode("utf-8")])])
    fail_verify = client.post(f"/api/v1/domains/{dom_id}/verify")
    assert fail_verify.status_code == 200
    assert fail_verify.json()["is_active_scan_allowed"] is False
    assert fail_verify.json()["verification"]["status"] == "failed"

    # Publishing NEW token in DNS succeeds
    dns_map[(record_name, "TXT")] = _Ans([SimpleNamespace(strings=[new_token.encode("utf-8")])])
    ok_verify = client.post(f"/api/v1/domains/{dom_id}/verify")
    assert ok_verify.status_code == 200
    assert ok_verify.json()["is_active_scan_allowed"] is True
    assert ok_verify.json()["verification"]["status"] == "verified"

    # Repeated reset works cleanly
    r2 = client.post(f"/api/v1/domains/{dom_id}/verification/regenerate")
    assert r2.status_code == 200
    assert r2.json()["verification"]["challenge_token"] != new_token
    assert r2.json()["is_active_scan_allowed"] is False
