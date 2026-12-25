"""API integration tests for domain registration, ownership verification, and discovery."""

from __future__ import annotations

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
from surfaceshift.cli import main as cli_main
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.engine.discovery.crtsh import CrtShCollector
from surfaceshift.engine.dns_service import DnsService


class _FakeAnswer(list):
    def __init__(self, items, ttl: int = 300):
        super().__init__(items)
        self.rrset = SimpleNamespace(ttl=ttl)


class _FakeResolver:
    def __init__(self, mapping):
        self.mapping = mapping

    def resolve(self, hostname: str, rtype: str, raise_on_no_answer: bool = True):
        val = self.mapping.get((hostname, rtype))
        if isinstance(val, Exception):
            raise val
        if val is None:
            raise dns.resolver.NoAnswer()
        return val


def _make_client(tmp_path: Path, dns_mapping: dict, ct_response: httpx.Response) -> TestClient:
    db_path = tmp_path / "api_phase1.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        session = SessionLocal()
        try:
            yield session
        finally:
            session.close()

    def _override_dns() -> DnsService:
        return DnsService(resolver=_FakeResolver(dns_mapping))  # type: ignore[arg-type]

    def _override_ct() -> CrtShCollector:
        return CrtShCollector(
            http_client=httpx.Client(transport=httpx.MockTransport(lambda _req: ct_response))
        )

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_dns_service] = _override_dns
    app.dependency_overrides[get_ct_collector] = _override_ct
    return TestClient(app)


def test_register_verify_and_discover_workflow(tmp_path: Path) -> None:
    dns_map: dict = {
        ("example.org", "A"): _FakeAnswer(["93.184.216.34"]),
        ("api.example.org", "A"): _FakeAnswer(["93.184.216.35"]),
    }
    ct_resp = httpx.Response(
        200,
        json=[
            {"common_name": "api.example.org", "name_value": "api.example.org"},
            {"common_name": "example.org.attacker.test", "name_value": "example.org.attacker.test"},
        ],
    )
    client = _make_client(tmp_path, dns_map, ct_resp)

    # 1. Create project
    proj_resp = client.post("/api/v1/projects", json={"name": "Primary"})
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    # 2. Register domain
    dom_resp = client.post(
        "/api/v1/domains",
        json={"project_id": project_id, "root_domain": "EXAMPLE.ORG."},
    )
    assert dom_resp.status_code == 201
    dom = dom_resp.json()
    assert dom["root_domain"] == "example.org"
    assert dom["is_active_scan_allowed"] is False
    token = dom["verification"]["challenge_token"]
    record_name = dom["verification"]["record_name"]

    # 3. Attempting verify before publishing TXT must fail
    fail_verify = client.post(f"/api/v1/domains/{dom['id']}/verify")
    assert fail_verify.status_code == 200
    assert fail_verify.json()["is_active_scan_allowed"] is False
    assert fail_verify.json()["verification"]["status"] == "failed"

    # 4. Publish TXT record and verify
    dns_map[(record_name, "TXT")] = _FakeAnswer([SimpleNamespace(strings=[token.encode("utf-8")])])
    ok_verify = client.post(f"/api/v1/domains/{dom['id']}/verify")
    assert ok_verify.status_code == 200
    assert ok_verify.json()["is_active_scan_allowed"] is True
    assert ok_verify.json()["verification"]["status"] == "verified"

    # 5. Run discovery — assets must stay 'candidate' (never auto-authorised)
    disc_resp = client.post(f"/api/v1/domains/{dom['id']}/discover", json={"resolve_dns": True})
    assert disc_resp.status_code == 200
    disc = disc_resp.json()
    assert disc["status"] == "completed"
    assert disc["discovered_count"] == 2
    assert disc["dns_validated_count"] == 2
    assert disc["out_of_scope_count"] == 1
    assert disc["out_of_scope_hostnames"] == ["example.org.attacker.test"]
    assert all(a["authorization_state"] == "candidate" for a in disc["assets"])

    # 6. List persisted assets
    assets_resp = client.get(f"/api/v1/domains/{dom['id']}/assets")
    assert assets_resp.status_code == 200
    assert {a["hostname"] for a in assets_resp.json()} == {"example.org", "api.example.org"}


def test_cli_rejects_invalid_domain(capsys) -> None:
    exit_code = cli_main(["discover", "https://invalid-domain"])
    assert exit_code == 2
    err = capsys.readouterr().err
    assert "invalid_domain" in err
