"""Unit and API integration tests for historical snapshots and exposure drift detection."""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path
from types import SimpleNamespace

import dns.resolver
import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.api.routes.domains import get_ct_collector, get_dns_service
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.engine.discovery.crtsh import CrtShCollector
from surfaceshift.engine.dns_service import DnsService
from surfaceshift.engine.drift_engine import compare_snapshots


def _base_asset(
    *,
    a_records=None,
    cname=None,
    http_status=200,
    http_outcome="ok",
    final_url="https://api.example.com/",
    tls_fp="aaa111",
    tls_issuer="CN=CA1",
    tls_expiry="2027-01-01T00:00:00+00:00",
    tls_valid=True,
):
    return {
        "dns": {
            "A": a_records if a_records is not None else ["93.184.216.34"],
            "CNAME": cname if cname is not None else [],
        },
        "dns_statuses": {"A": "ok", "CNAME": "no_answer" if not cname else "ok"},
        "http": {
            "https": {
                "outcome": http_outcome,
                "status_code": http_status,
                "final_url": final_url,
            }
        },
        "tls": {
            "outcome": "ok",
            "sha256_fingerprint": tls_fp,
            "issuer": tls_issuer,
            "not_after": tls_expiry,
            "validation_passed": tls_valid,
        },
    }


def test_identical_snapshots_produce_no_drift() -> None:
    assets = {"api.example.com": _base_asset()}
    res = compare_snapshots(
        base_snapshot_id=1,
        target_snapshot_id=2,
        base_scan_id=10,
        target_scan_id=11,
        base_is_complete=True,
        target_is_complete=True,
        base_discovery_status="ok",
        target_discovery_status="ok",
        base_assets=assets,
        target_assets=assets,
    )
    assert res.comparable_for_removals is True
    assert res.events == []


def test_new_removed_and_reappearing_assets() -> None:
    res = compare_snapshots(
        base_snapshot_id=1,
        target_snapshot_id=2,
        base_scan_id=10,
        target_scan_id=11,
        base_is_complete=True,
        target_is_complete=True,
        base_discovery_status="ok",
        target_discovery_status="ok",
        base_assets={"old.example.com": _base_asset()},
        target_assets={
            "new.example.com": _base_asset(),
            "back.example.com": _base_asset(),
        },
        prior_seen_hostnames={"back.example.com"},
    )
    by_type = {(e.hostname, e.event_type): e for e in res.events}
    assert by_type[("new.example.com", "asset_added")].conclusive is True
    assert by_type[("back.example.com", "asset_reappeared")].conclusive is True
    assert by_type[("old.example.com", "asset_removed_candidate")].conclusive is True
    assert by_type[("old.example.com", "asset_removed_candidate")].observation_state == "not_observed"


def test_changed_ip_cname_and_tls_certificate() -> None:
    base = {"api.example.com": _base_asset(a_records=["93.184.216.34"], cname=["v1.cdn.test"], tls_fp="aaa")}
    target = {
        "api.example.com": _base_asset(
            a_records=["93.184.216.99"],
            cname=["v2.cdn.test"],
            tls_fp="bbb",
            tls_issuer="CN=CA2",
            tls_expiry="2028-01-01T00:00:00+00:00",
            tls_valid=False,
        )
    }
    res = compare_snapshots(
        base_snapshot_id=1,
        target_snapshot_id=2,
        base_scan_id=1,
        target_scan_id=2,
        base_is_complete=True,
        target_is_complete=True,
        base_discovery_status="ok",
        target_discovery_status="ok",
        base_assets=base,
        target_assets=target,
    )
    event_types = {e.event_type for e in res.events}
    assert {
        "dns_a_changed",
        "dns_cname_changed",
        "tls_certificate_changed",
        "tls_issuer_changed",
        "tls_expiry_changed",
        "tls_validation_changed",
    }.issubset(event_types)


def test_failed_discovery_source_and_incomplete_scan_never_claim_removal() -> None:
    res = compare_snapshots(
        base_snapshot_id=1,
        target_snapshot_id=2,
        base_scan_id=1,
        target_scan_id=2,
        base_is_complete=True,
        target_is_complete=False,
        base_discovery_status="ok",
        target_discovery_status="failed",
        base_assets={"api.example.com": _base_asset()},
        target_assets={},
    )
    assert res.comparable_for_removals is False
    assert len(res.warnings) == 1
    assert res.events[0].event_type == "asset_not_observed_incomplete"
    assert res.events[0].conclusive is False
    assert res.events[0].observation_state == "unknown"


def test_temporary_service_failure_and_dns_timeout_are_inconclusive() -> None:
    base = {"api.example.com": _base_asset(http_outcome="ok", http_status=200)}
    target = {
        "api.example.com": {
            "dns": {},
            "dns_statuses": {"A": "timeout"},
            "http": {"https": {"outcome": "timeout", "status_code": None, "final_url": None}},
            "tls": {"outcome": "timeout"},
        }
    }
    res = compare_snapshots(
        base_snapshot_id=1,
        target_snapshot_id=2,
        base_scan_id=1,
        target_scan_id=2,
        base_is_complete=True,
        target_is_complete=True,
        base_discovery_status="ok",
        target_discovery_status="ok",
        base_assets=base,
        target_assets=target,
    )
    by_type = {e.event_type: e for e in res.events}
    assert by_type["dns_a_lookup_failed"].conclusive is False
    assert by_type["dns_a_lookup_failed"].observation_state == "assessment_failed"
    assert by_type["http_became_unavailable"].conclusive is False
    assert by_type["http_became_unavailable"].observation_state == "assessment_failed"


def test_two_independent_scans_compare_via_api(tmp_path: Path) -> None:
    db_path = tmp_path / "drift_api.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    state = {"ct_hosts": ["api.example.org"], "api_ip": "93.184.216.34"}

    class _DynamicResolver:
        def resolve(self, hostname: str, rtype: str, raise_on_no_answer: bool = True):
            if hostname == "example.org" and rtype == "A":
                return _Ans(["93.184.216.10"])
            if hostname == "api.example.org" and rtype == "A":
                return _Ans([state["api_ip"]])
            if hostname == "new.example.org" and rtype == "A":
                return _Ans(["93.184.216.50"])
            raise dns.resolver.NoAnswer()

    class _Ans(list):
        def __init__(self, vals):
            super().__init__(vals)
            self.rrset = SimpleNamespace(ttl=300)

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    def _override_dns() -> DnsService:
        return DnsService(resolver=_DynamicResolver())  # type: ignore[arg-type]

    def _override_ct() -> CrtShCollector:
        payload = [{"common_name": h, "name_value": h} for h in state["ct_hosts"]]
        return CrtShCollector(
            http_client=httpx.Client(
                transport=httpx.MockTransport(lambda _r: httpx.Response(200, content=json.dumps(payload).encode()))
            )
        )

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_dns_service] = _override_dns
    app.dependency_overrides[get_ct_collector] = _override_ct

    client = TestClient(app)
    proj_id = client.post("/api/v1/projects", json={"name": "DriftTest"}).json()["id"]
    dom_id = client.post("/api/v1/domains", json={"project_id": proj_id, "root_domain": "example.org"}).json()["id"]

    # Scan 1
    s1 = client.post(f"/api/v1/domains/{dom_id}/discover", json={"resolve_dns": True}).json()
    # Mutate external state between scans
    state["ct_hosts"] = ["api.example.org", "new.example.org"]
    state["api_ip"] = "93.184.216.99"
    # Scan 2
    s2 = client.post(f"/api/v1/domains/{dom_id}/discover", json={"resolve_dns": True}).json()

    snaps = client.get(f"/api/v1/domains/{dom_id}/snapshots").json()
    assert len(snaps) == 2

    diff = client.get(f"/api/v1/snapshots/compare?base_id={s1['snapshot_id']}&target_id={s2['snapshot_id']}").json()
    assert diff["comparable_for_removals"] is True
    assert any(e["hostname"] == "new.example.org" and e["event_type"] == "asset_added" for e in diff["events"])
    assert any(e["hostname"] == "api.example.org" and e["event_type"] == "dns_a_changed" for e in diff["events"])

    assert len(client.get(f"/api/v1/domains/{dom_id}/drift/new").json()) == 1
    assert len(client.get(f"/api/v1/domains/{dom_id}/drift/changed").json()) == 1
    assert len(client.get(f"/api/v1/domains/{dom_id}/drift/removed").json()) == 0

    history = client.get(f"/api/v1/domains/{dom_id}/assets/api.example.org/history").json()
    assert len(history) == 2
    assert history[0]["dns"]["A"] == ["93.184.216.34"]
    assert history[1]["dns"]["A"] == ["93.184.216.99"]
