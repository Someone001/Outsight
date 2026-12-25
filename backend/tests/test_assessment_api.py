"""Integration tests for active HTTP, HTTPS, and TLS assessment API endpoints."""

from __future__ import annotations

import ipaddress
from collections.abc import Generator
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.api.routes.assessment import get_http_assessor, get_tls_inspector
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.db.models import Asset, Domain, Project
from surfaceshift.engine.http_assessor import HttpAssessor
from surfaceshift.engine.tls_inspector import TlsInspector
from test_exposure_local_servers import _TestHandler, _run_http_server, _write_test_certs


def _allow_loopback_only(ip: str) -> tuple[bool, str | None]:
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return True, None
    return False, f"Blocked non-loopback IP in test: {ip}"


def _setup_app(tmp_path: Path, *, ca_file: str | None = None, verified: bool = True, hostname: str = "local.test"):
    db_path = tmp_path / "assess_api.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING", discovery_rate_limit_seconds=0.0)
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        proj = Project(name="TestProj")
        s.add(proj)
        s.flush()
        dom = Domain(project_id=proj.id, root_domain="local.test", is_active_scan_allowed=verified)
        s.add(dom)
        s.flush()
        asset = Asset(
            domain_id=dom.id,
            hostname=hostname,
            asset_type="root_domain",
            source="manual",
            authorization_state="candidate",
            lifecycle_state="dns_validated",
        )
        s.add(asset)
        s.commit()
        dom_id, asset_id = dom.id, asset.id

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        sess = SessionLocal()
        try:
            yield sess
        finally:
            sess.close()

    def _override_http() -> HttpAssessor:
        return HttpAssessor(
            timeout_seconds=2.0,
            ca_file=ca_file,
            resolver_fn=lambda _h, _p: ["127.0.0.1"],
            ip_validator=_allow_loopback_only,
        )

    def _override_tls() -> TlsInspector:
        return TlsInspector(
            timeout_seconds=2.0,
            ca_file=ca_file,
            resolver_fn=lambda _h, _p: ["127.0.0.1"],
            ip_validator=_allow_loopback_only,
        )

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_http_assessor] = _override_http
    app.dependency_overrides[get_tls_inspector] = _override_tls
    return TestClient(app), dom_id, asset_id


def test_assessment_rejects_unverified_domain(tmp_path: Path) -> None:
    client, dom_id, asset_id = _setup_app(tmp_path, verified=False)

    # Asset list clearly distinguishes 'not_authorised'
    assets = client.get("/api/v1/assets").json()
    assert assets[0]["assessment_state"] == "not_authorised"
    assert assets[0]["http_status"] is None

    resp = client.post(f"/api/v1/assets/{asset_id}/assess")
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "ownership_not_verified"

    dom_resp = client.post(f"/api/v1/domains/{dom_id}/assess")
    assert dom_resp.status_code == 403
    assert dom_resp.json()["error"]["code"] == "ownership_not_verified"


def test_assessment_rejects_out_of_scope_asset(tmp_path: Path) -> None:
    client, _dom_id, asset_id = _setup_app(tmp_path, verified=True, hostname="local.test.attacker.invalid")
    resp = client.post(f"/api/v1/assets/{asset_id}/assess")
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "out_of_scope"


def test_assessment_persists_http_https_tls_and_drift(tmp_path: Path) -> None:
    certs = _write_test_certs(tmp_path)
    client, dom_id, asset_id = _setup_app(tmp_path, ca_file=str(certs["ca"]), verified=True)

    # Before assessment: state must be 'not_assessed' (never falsely offline or secure)
    before_assets = client.get("/api/v1/assets").json()
    assert before_assets[0]["assessment_state"] == "not_assessed"

    with _run_http_server(_TestHandler) as http_port:
        with _run_http_server(_TestHandler, cert_path=certs["valid_cert"], key_path=certs["valid_key"]) as https_port:
            r1 = client.post(
                f"/api/v1/assets/{asset_id}/assess",
                json={"http_port": http_port, "https_port": https_port},
            )
            assert r1.status_code == 200
            body1 = r1.json()
            assert body1["status"] == "completed"
            assert body1["https"]["outcome"] == "ok"
            assert body1["tls"]["validation_passed"] is True
            assert body1["tls"]["hostname_verified"] is True

        # Swap to expired certificate for second assessment
        with _run_http_server(_TestHandler, cert_path=certs["expired_cert"], key_path=certs["expired_key"]) as exp_port:
            r2 = client.post(
                f"/api/v1/assets/{asset_id}/assess",
                json={"http_port": http_port, "https_port": exp_port},
            )
            assert r2.status_code == 200
            body2 = r2.json()
            assert body2["tls"]["validation_passed"] is False
            assert body2["tls"]["remaining_days"] < 0

    # Observations & findings persisted in SQLite
    obs = client.get(f"/api/v1/assets/{asset_id}/observations").json()
    assert len(obs["http_observations"]) == 4  # 2 scans x (http + https)
    assert len(obs["tls_observations"]) == 2

    findings = client.get(f"/api/v1/findings?domain_id={dom_id}").json()
    assert any(f["rule_id"] == "tls_certificate_expired" for f in findings)

    # Snapshot comparison detects TLS change and refuses false removal claims
    diff = client.get(
        f"/api/v1/snapshots/compare?base_id={body1['snapshot_id']}&target_id={body2['snapshot_id']}"
    ).json()
    assert diff["comparable_for_removals"] is False
    assert any(e["event_type"] == "tls_certificate_changed" for e in diff["events"])
    assert any(e["event_type"] == "tls_validation_changed" for e in diff["events"])
