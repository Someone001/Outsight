"""Tests for local-first notifications, idempotency, redaction, preferences, and ownership alerts."""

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
from surfaceshift.db.models import Domain, Project
from surfaceshift.engine.notifications import emit_notification


def _setup(tmp_path: Path):
    db_path = tmp_path / "notif.db"
    settings = Settings(env="test", database_url=f"sqlite:///{db_path}", log_level="WARNING")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with SessionLocal() as s:
        p = Project(name="NotifProj")
        s.add(p)
        s.flush()
        d = Domain(project_id=p.id, root_domain="alerts.test", is_active_scan_allowed=True)
        s.add(d)
        s.commit()
        dom_id = d.id

    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        sess = SessionLocal()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), SessionLocal, dom_id


def test_idempotency_redaction_read_state_and_preferences(tmp_path: Path) -> None:
    client, SessionLocal, dom_id = _setup(tmp_path)

    with SessionLocal() as s:
        n1 = emit_notification(
            s,
            event_key="tls_expired:1",
            event_type="tls_expired",
            severity="high",
            title="Expired cert on api.alerts.test",
            message="Debug leak surfaceshift-verification=supersecret123 should be redacted",
            domain_id=dom_id,
            target_link="/findings",
            commit=True,
        )
        assert n1 is not None
        assert "supersecret123" not in n1.message
        assert "[REDACTED]" in n1.message

        # Duplicate event_key MUST NOT create a second alert
        n_dup = emit_notification(
            s,
            event_key="tls_expired:1",
            event_type="tls_expired",
            severity="high",
            title="Duplicate",
            message="Should be ignored",
            commit=True,
        )
        assert n_dup is None

    assert client.get("/api/v1/notifications/unread-count").json()["unread_count"] == 1
    items = client.get("/api/v1/notifications").json()
    assert len(items) == 1

    # Mark read
    read_resp = client.post(f"/api/v1/notifications/{items[0]['id']}/read")
    assert read_resp.status_code == 200
    assert read_resp.json()["is_read"] is True
    assert client.get("/api/v1/notifications/unread-count").json()["unread_count"] == 0

    # Disable event type via preferences
    pref_resp = client.put(
        "/api/v1/notifications/preferences",
        json={"event_type": "new_asset", "enabled": False, "min_severity": "info"},
    )
    assert pref_resp.status_code == 200
    with SessionLocal() as s:
        skipped = emit_notification(
            s,
            event_key="new_asset:99",
            event_type="new_asset",
            severity="info",
            title="New asset",
            message="Should be suppressed by preference",
            commit=True,
        )
        assert skipped is None

    # Regenerating verification token emits ownership_revoked alert automatically
    regen = client.post(f"/api/v1/domains/{dom_id}/verification/regenerate")
    assert regen.status_code == 200
    assert client.get("/api/v1/notifications/unread-count").json()["unread_count"] == 1
    latest = client.get("/api/v1/notifications?unread_only=true").json()
    assert latest[0]["event_type"] == "ownership_revoked"
    assert "surfaceshift-verification=" not in latest[0]["message"]
