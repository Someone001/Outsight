"""Read-only immutable audit log query and export endpoints.

No mutation or deletion endpoints are intentionally exposed.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.api.routes.dashboard import _csv_safe
from surfaceshift.db.base import get_db
from surfaceshift.db.models import AuditEvent

router = APIRouter(tags=["audit"])


def _safe_json(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _serialize(ev: AuditEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "event_type": ev.event_type,
        "actor": ev.actor,
        "object_type": ev.object_type,
        "object_id": ev.object_id,
        "result": ev.result,
        "summary": ev.summary,
        "metadata": _safe_json(ev.metadata_json),
        "created_at": ev.created_at.isoformat(),
    }


def _query_events(
    db: Session,
    *,
    event_type: str | None,
    result: str | None,
    object_type: str | None,
    q: str | None,
) -> list[dict[str, Any]]:
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(250)
    if event_type and event_type != "all":
        stmt = stmt.where(AuditEvent.event_type == event_type)
    if result and result != "all":
        stmt = stmt.where(AuditEvent.result == result)
    if object_type and object_type != "all":
        stmt = stmt.where(AuditEvent.object_type == object_type)
    rows = db.execute(stmt).scalars().all()
    items = [_serialize(r) for r in rows]
    if q and q.strip():
        needle = q.strip().lower()
        items = [
            it
            for it in items
            if needle in it["summary"].lower()
            or needle in it["event_type"].lower()
            or needle in (it["object_id"] or "").lower()
        ]
    return items


@router.get("/audit")
def list_audit_events(
    event_type: str | None = Query(default=None),
    result: str | None = Query(default=None),
    object_type: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return _query_events(db, event_type=event_type, result=result, object_type=object_type, q=q)


@router.get("/audit/export")
def export_audit_events(
    export_format: str = Query(default="json", alias="format", pattern="^(json|csv)$"),
    event_type: str | None = Query(default=None),
    result: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> Response:
    items = _query_events(db, event_type=event_type, result=result, object_type=None, q=None)
    if export_format == "json":
        return Response(
            content=json.dumps(items, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="outsight-audit.json"'},
        )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "created_at", "event_type", "actor", "object_type", "object_id", "result", "summary"])
    for it in items:
        writer.writerow(
            [
                it["id"],
                _csv_safe(it["created_at"]),
                _csv_safe(it["event_type"]),
                _csv_safe(it["actor"]),
                _csv_safe(it["object_type"] or ""),
                _csv_safe(it["object_id"] or ""),
                _csv_safe(it["result"]),
                _csv_safe(it["summary"]),
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="outsight-audit.csv"'},
    )
