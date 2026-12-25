"""Finding lifecycle management and evidence-backed risk overview endpoints."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.db.base import get_db
from surfaceshift.db.models import Asset, Evidence, Finding, FindingEvent
from surfaceshift.exceptions import SurfaceShiftError

router = APIRouter(tags=["findings"])

FindingStatus = Literal[
    "open",
    "acknowledged",
    "in_progress",
    "resolved",
    "accepted_risk",
    "false_positive",
]
ObservationState = Literal[
    "observed",
    "confirmed_resolved",
    "no_longer_observed",
    "assessment_failed",
    "insufficient_evidence",
]

_CLOSED_STATUSES = frozenset({"resolved", "accepted_risk", "false_positive"})
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_STATUSES = ("open", "acknowledged", "in_progress", "resolved", "accepted_risk", "false_positive")


class FindingUpdate(BaseModel):
    status: FindingStatus | None = None
    observation_state: ObservationState | None = None
    resolution_note: str | None = None


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _serialize_finding(db: Session, f: Finding, *, include_events: bool = False) -> dict[str, Any]:
    asset = db.get(Asset, f.asset_id)
    evidence_rows = db.execute(
        select(Evidence).where(Evidence.finding_id == f.id).order_by(Evidence.id.asc())
    ).scalars().all()
    data: dict[str, Any] = {
        "id": f.id,
        "domain_id": f.domain_id,
        "asset_id": f.asset_id,
        "asset_hostname": asset.hostname if asset else "unknown",
        "rule_id": f.rule_id,
        "category": f.category,
        "severity": f.severity,
        "confidence": f.confidence,
        "status": f.status,
        "observation_state": f.observation_state,
        "title": f.title,
        "summary": f.summary,
        "potential_impact": f.potential_impact,
        "remediation": f.remediation,
        "resolution_note": f.resolution_note,
        "first_detected_at": f.first_detected_at.isoformat(),
        "last_detected_at": f.last_detected_at.isoformat(),
        "resolved_at": f.resolved_at.isoformat() if f.resolved_at else None,
        "evidence": [
            {
                "id": ev.id,
                "evidence_type": ev.evidence_type,
                "source": ev.source,
                "payload": _safe_json(ev.payload_json, {}),
                "observed_at": ev.observed_at.isoformat(),
            }
            for ev in evidence_rows
        ],
    }
    if include_events:
        events = db.execute(
            select(FindingEvent).where(FindingEvent.finding_id == f.id).order_by(FindingEvent.id.asc())
        ).scalars().all()
        data["events"] = [
            {
                "id": e.id,
                "event_type": e.event_type,
                "previous_status": e.previous_status,
                "new_status": e.new_status,
                "description": e.description,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ]
    return data


@router.get("/findings/overview")
def get_findings_overview(
    domain_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return real counts without invented numerical risk scores."""
    stmt = select(Finding)
    if domain_id is not None:
        stmt = stmt.where(Finding.domain_id == domain_id)
    findings = db.execute(stmt).scalars().all()

    by_severity = {sev: 0 for sev in _SEVERITIES}
    by_status = {st: 0 for st in _STATUSES}
    asset_counts: Counter[int] = Counter()
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    new_7d = 0

    for f in findings:
        if f.severity in by_severity:
            by_severity[f.severity] += 1
        if f.status in by_status:
            by_status[f.status] += 1
        if f.status not in _CLOSED_STATUSES:
            asset_counts[f.asset_id] += 1
        if _to_utc(f.first_detected_at) >= cutoff:
            new_7d += 1

    top_assets: list[dict[str, Any]] = []
    for asset_id, count in asset_counts.most_common(5):
        asset = db.get(Asset, asset_id)
        top_assets.append(
            {
                "asset_id": asset_id,
                "hostname": asset.hostname if asset else "unknown",
                "unresolved_findings": count,
            }
        )

    return {
        "total_findings": len(findings),
        "by_severity": by_severity,
        "by_status": by_status,
        "new_findings_7d": new_7d,
        "resolved_findings": by_status["resolved"],
        "accepted_risks": by_status["accepted_risk"],
        "most_affected_assets": top_assets,
    }


@router.get("/findings/{finding_id}")
def get_finding_detail(finding_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    f = db.get(Finding, finding_id)
    if f is None:
        raise SurfaceShiftError("Finding not found.", code="finding_not_found", status_code=status.HTTP_404_NOT_FOUND)
    return _serialize_finding(db, f, include_events=True)


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: int, payload: FindingUpdate, db: Session = Depends(get_db)) -> dict[str, Any]:
    f = db.get(Finding, finding_id)
    if f is None:
        raise SurfaceShiftError("Finding not found.", code="finding_not_found", status_code=status.HTTP_404_NOT_FOUND)

    now = datetime.now(timezone.utc)
    changes: list[str] = []
    prev_status = f.status

    if payload.status is not None and payload.status != f.status:
        f.status = payload.status
        if payload.status in _CLOSED_STATUSES:
            f.resolved_at = now
        else:
            f.resolved_at = None
        if payload.status == "resolved" and payload.observation_state is None:
            f.observation_state = "confirmed_resolved"
        changes.append(f"Status changed from '{prev_status}' to '{payload.status}'.")

    if payload.observation_state is not None and payload.observation_state != f.observation_state:
        old_obs = f.observation_state
        f.observation_state = payload.observation_state
        changes.append(f"Observation state changed from '{old_obs}' to '{payload.observation_state}'.")

    if payload.resolution_note is not None:
        f.resolution_note = payload.resolution_note.strip() or None
        changes.append("Resolution note updated.")

    if changes:
        db.add(
            FindingEvent(
                finding_id=f.id,
                event_type="lifecycle_updated",
                previous_status=prev_status,
                new_status=f.status,
                description=" ".join(changes),
                created_at=now,
            )
        )
        db.commit()
        db.refresh(f)

    return _serialize_finding(db, f, include_events=True)
