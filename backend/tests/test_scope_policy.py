"""Tests for explicit assessment scope management, wildcard boundaries, CIDRs, and audit history."""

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
from surfaceshift.db.models import Asset, Domain, Project
from surfaceshift.security.scope_policy import evaluate_asset_scope


def test_wildcard_boundaries_and_ipv4_ipv6_cidr_exclusions() -> None:
    rules = [
        {"rule_type": "exclude_host", "pattern": "*.internal.example.org"},
        {"rule_type": "exclude_cidr", "pattern": "203.0.113.0/24"},
        {"rule_type": "exclude_cidr", "pattern": "2001:db8::/32"},
    ]

    # Subdomain inside wildcard exclusion -> excluded
    d1 = evaluate_asset_scope(hostname="app.internal.example.org", root_domain="example.org", domain_verified=True, rules=rules)
    assert d1.eligible is False and d1.decision == "excluded"

    # Lookalike domain MUST NOT falsely match wildcard exclusion
    d2 = evaluate_asset_scope(hostname="myinternal.example.org", root_domain="example.org", domain_verified=True, rules=rules)
    assert d2.eligible is True and d2.decision == "authorised"

    # External CNAME target stays out of scope
    d3 = evaluate_asset_scope(hostname="vendor.external-cdn.net", root_domain="example.org", domain_verified=True, rules=rules)
    assert d3.eligible is False and d3.decision == "out_of_scope"

    # Excluded IPv4 and IPv6 CIDRs
    d4 = evaluate_asset_scope(hostname="api.example.org", root_domain="example.org", domain_verified=True, rules=rules, resolved_ips=["203.0.113.42"])
    assert d4.eligible is False and d4.decision == "excluded"

    d5 = evaluate_asset_scope(hostname="api.example.org", root_domain="example.org", domain_verified=True, rules=rules, resolved_ips=["2001:db8::10"])
    assert d5.eligible is False and d5.decision == "excluded"

    # Unverified domain -> not eligible
    d6 = evaluate_asset_scope(hostname="api.example.org", root_domain="example.org", domain_verified=False, rules=[])
    assert d6.eligible is False and d6.decision == "not_eligible"


def test_scope_api_blocks_excluded_asset_and_logs_history(tmp_path: Path) -> None:
    db_path = tmp_path / "scope_api.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        p = Project(name="ScopeProj")
        s.add(p)
        s.flush()
        dom = Domain(project_id=p.id, root_domain="example.org", is_active_scan_allowed=True)
        s.add(dom)
        s.flush()
        asset = Asset(domain_id=dom.id, hostname="admin.example.org", source="ct_crtsh", authorization_state="candidate", lifecycle_state="dns_validated")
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

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    # Add exclusion rule
    rule = client.post(
        f"/api/v1/domains/{dom_id}/scope/rules",
        json={"rule_type": "exclude_host", "pattern": "admin.example.org", "note": "Do not probe admin"},
    )
    assert rule.status_code == 201
    rule_id = rule.json()["id"]

    # Out-of-scope rule pattern rejected
    bad = client.post(
        f"/api/v1/domains/{dom_id}/scope/rules",
        json={"rule_type": "include_host", "pattern": "attacker.example.net"},
    )
    assert bad.status_code == 400

    # Evaluation explains why excluded
    ev = client.get(f"/api/v1/domains/{dom_id}/scope/evaluate?hostname=admin.example.org").json()
    assert ev["eligible"] is False
    assert ev["decision"] == "excluded"

    # Active assessment blocked with 403 scope_excluded
    blocked = client.post(f"/api/v1/assets/{asset_id}/assess")
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "scope_excluded"

    # Update permitted assessments and verify audit history
    perms = client.put(f"/api/v1/domains/{dom_id}/scope/permissions", json={"assessment_types": ["https", "tls"]})
    assert perms.status_code == 200
    assert perms.json()["permitted_assessments"] == ["https", "tls"]

    # Remove rule
    assert client.delete(f"/api/v1/domains/{dom_id}/scope/rules/{rule_id}").status_code == 200
    scope = client.get(f"/api/v1/domains/{dom_id}/scope").json()
    assert len(scope["rules"]) == 0
    assert len(scope["history"]) == 3
