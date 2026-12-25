"""Tests for immutable audit event log, sensitive-data redaction, survival after domain delete, and export."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db
from surfaceshift.db.models import Domain, Project
from surfaceshift.engine.audit import record_audit_event, redact_value


def test_redact_value_scrubs_nested_secrets_and_tokens() -> None:
    payload = {
        "domain": "example.org",
        "challenge_token": "abc123",
        "nested": {
            "Authorization": "Bearer secret",
            "password": "hunter2",
            "note": "TXT value surfaceshift-verification=XYZ_987 leaked",
        },
    }
    cleaned = redact_value(payload)
    assert cleaned["domain"] == "example.org"
    assert cleaned["challenge_token"] == "[REDACTED]"
    assert cleaned["nested"]["Authorization"] == "[REDACTED]"
    assert cleaned["nested"]["password"] == "[REDACTED]"
    assert "XYZ_987" not in cleaned["nested"]["note"]
    assert "[REDACTED]" in cleaned["nested"]["note"]


def test_audit_log_immutability_redaction_and_domain_delete_survival(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        p = Project(name="AuditProj")
        s.add(p)
        s.flush()
        dom = Domain(project_id=p.id, root_domain="gone.test", is_active_scan_allowed=False)
        s.add(dom)
        s.commit()
        dom_id = dom.id
        record_audit_event(
            s,
            event_type="domain_registered",
            object_type="domain",
            object_id="gone.test",
            summary="Registered gone.test with surfaceshift-verification=TOPSECRET",
            metadata={"api_key": "should-redact"},
            commit=True,
        )

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        sess = SessionLocal()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    # Delete domain -> audit log MUST survive and record domain_deleted
    del_resp = client.delete(f"/api/v1/domains/{dom_id}?confirm_domain=gone.test")
    assert del_resp.status_code == 200

    events = client.get("/api/v1/audit?q=gone.test").json()
    assert len(events) == 2
    assert {e["event_type"] for e in events} == {"domain_registered", "domain_deleted"}
    reg_ev = next(e for e in events if e["event_type"] == "domain_registered")
    assert "TOPSECRET" not in reg_ev["summary"]
    assert reg_ev["metadata"]["api_key"] == "[REDACTED]"

    # Ordinary mutation/deletion endpoints MUST NOT exist
    assert client.delete("/api/v1/audit/1").status_code in (404, 405)
    assert client.patch("/api/v1/audit/1", json={}).status_code in (404, 405)

    # Exports work
    assert client.get("/api/v1/audit/export?format=json").status_code == 200
    csv_resp = client.get("/api/v1/audit/export?format=csv")
    assert csv_resp.status_code == 200
    assert "domain_deleted" in csv_resp.text
