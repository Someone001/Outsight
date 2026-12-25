"""In-app notification centre and alert preference endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from surfaceshift.db.base import get_db
from surfaceshift.db.models import AlertPreference, Notification
from surfaceshift.engine.notifications import ALERT_EVENT_TYPES
from surfaceshift.exceptions import SurfaceShiftError

router = APIRouter(tags=["notifications"])


class PreferenceUpdate(BaseModel):
    event_type: str
    enabled: bool
    min_severity: Literal["info", "low", "medium", "high", "critical"] = "info"


def _serialize(n: Notification) -> dict[str, Any]:
    return {
        "id": n.id,
        "domain_id": n.domain_id,
        "event_key": n.event_key,
        "event_type": n.event_type,
        "severity": n.severity,
        "title": n.title,
        "message": n.message,
        "target_link": n.target_link,
        "is_read": n.is_read,
        "created_at": n.created_at.isoformat(),
        "read_at": n.read_at.isoformat() if n.read_at else None,
    }


@router.get("/notifications")
def list_notifications(
    unread_only: bool = Query(default=False),
    severity: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(Notification).order_by(Notification.id.desc()).limit(100)
    if unread_only:
        stmt = stmt.where(Notification.is_read.is_(False))
    if severity and severity != "all":
        stmt = stmt.where(Notification.severity == severity)
    if event_type and event_type != "all":
        stmt = stmt.where(Notification.event_type == event_type)
    rows = db.execute(stmt).scalars().all()
    return [_serialize(n) for n in rows]


@router.get("/notifications/unread-count")
def get_unread_count(db: Session = Depends(get_db)) -> dict[str, int]:
    count = int(
        db.execute(select(func.count(Notification.id)).where(Notification.is_read.is_(False))).scalar_one()
    )
    return {"unread_count": count}


@router.post("/notifications/{notification_id}/read")
def mark_notification_read(notification_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    n = db.get(Notification, notification_id)
    if n is None:
        raise SurfaceShiftError("Notification not found.", code="notification_not_found", status_code=status.HTTP_404_NOT_FOUND)
    if not n.is_read:
        n.is_read = True
        n.read_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(n)
    return _serialize(n)


@router.post("/notifications/read-all")
def mark_all_read(db: Session = Depends(get_db)) -> dict[str, int]:
    now = datetime.now(timezone.utc)
    unread = db.execute(select(Notification).where(Notification.is_read.is_(False))).scalars().all()
    for n in unread:
        n.is_read = True
        n.read_at = now
    if unread:
        db.commit()
    return {"marked_read": len(unread)}


@router.get("/notifications/preferences")
def list_preferences(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    stored = {p.event_type: p for p in db.execute(select(AlertPreference)).scalars().all()}
    return [
        {
            "event_type": etype,
            "enabled": stored[etype].enabled if etype in stored else True,
            "min_severity": stored[etype].min_severity if etype in stored else "info",
        }
        for etype in ALERT_EVENT_TYPES
    ]


@router.put("/notifications/preferences")
def update_preference(payload: PreferenceUpdate, db: Session = Depends(get_db)) -> dict[str, Any]:
    if payload.event_type not in ALERT_EVENT_TYPES:
        raise SurfaceShiftError(
            f"Unsupported event_type '{payload.event_type}'.",
            code="invalid_event_type",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )
    pref = db.execute(
        select(AlertPreference).where(AlertPreference.event_type == payload.event_type)
    ).scalar_one_or_none()
    if pref is None:
        pref = AlertPreference(
            event_type=payload.event_type,
            enabled=payload.enabled,
            min_severity=payload.min_severity,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(pref)
    else:
        pref.enabled = payload.enabled
        pref.min_severity = payload.min_severity
        pref.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"event_type": pref.event_type, "enabled": pref.enabled, "min_severity": pref.min_severity}
