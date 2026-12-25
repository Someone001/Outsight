"""Investigation management API endpoints (extends rule-based investigation engine)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.db.base import get_db
from surfaceshift.db.models import (
    Asset,
    Domain,
    Finding,
    Investigation,
    InvestigationAsset,
    InvestigationEvent,
    InvestigationFinding,
    InvestigationNote,
)
from surfaceshift.exceptions import SurfaceShiftError

router = APIRouter(tags=["investigations"])

InvestigationStatus = Literal["open", "investigating", "resolved", "dismissed"]
SeverityLevel = Literal["info", "low", "medium", "high"]
ConfidenceLevel = Literal["low", "medium", "high"]

_UNRESOLVED_STATUSES = ("open", "investigating")


class InvestigationCreate(BaseModel):
    domain_id: int
    title: str = Field(min_length=1, max_length=255)
    summary: str = Field(min_length=1)
    rule_id: str | None = None
    severity: SeverityLevel = "info"
    confidence: ConfidenceLevel = "medium"
    asset_ids: list[int] = Field(default_factory=list)
    finding_ids: list[int] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)


class InvestigationUpdate(BaseModel):
    status: InvestigationStatus | None = None
    severity: SeverityLevel | None = None
    confidence: ConfidenceLevel | None = None
    resolution_note: str | None = None


class NoteCreate(BaseModel):
    author: str = Field(default="local-analyst", min_length=1, max_length=120)
    body: str = Field(min_length=1)


class LinkItemsRequest(BaseModel):
    asset_ids: list[int] = Field(default_factory=list)
    finding_ids: list[int] = Field(default_factory=list)


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _build_dedup_key(
    domain_id: int,
    rule_id: str | None,
    asset_ids: list[int],
    finding_ids: list[int],
) -> str | None:
    if not rule_id and not finding_ids:
        return None
    canonical = json.dumps(
        {
            "domain_id": domain_id,
            "rule_id": rule_id or "",
            "asset_ids": sorted(set(asset_ids)),
            "finding_ids": sorted(set(finding_ids)),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:40]


def _serialize_investigation(db: Session, inv: Investigation, *, include_details: bool = False) -> dict[str, Any]:
    dom = db.get(Domain, inv.domain_id)
    asset_ids = [link.asset_id for link in inv.asset_links]
    assets = (
        db.execute(select(Asset).where(Asset.id.in_(asset_ids))).scalars().all()
        if asset_ids
        else []
    )
    finding_ids = [link.finding_id for link in inv.finding_links]
    findings = (
        db.execute(select(Finding).where(Finding.id.in_(finding_ids))).scalars().all()
        if finding_ids
        else []
    )

    data: dict[str, Any] = {
        "id": inv.id,
        "domain_id": inv.domain_id,
        "root_domain": dom.root_domain if dom else "unknown",
        "title": inv.title,
        "summary": inv.summary,
        "rule_id": inv.rule_id,
        "status": inv.status,
        "severity": inv.severity,
        "confidence": inv.confidence,
        "resolution_note": inv.resolution_note,
        "asset_count": len(assets),
        "finding_count": len(findings),
        "affected_hostnames": sorted(a.hostname for a in assets),
        "created_at": inv.created_at.isoformat(),
        "updated_at": inv.updated_at.isoformat(),
        "resolved_at": inv.resolved_at.isoformat() if inv.resolved_at else None,
    }
    if include_details:
        data["evidence"] = _safe_json(inv.evidence_json, {})
        data["assets"] = [
            {
                "id": a.id,
                "hostname": a.hostname,
                "source": a.source,
                "lifecycle_state": a.lifecycle_state,
                "authorization_state": a.authorization_state,
            }
            for a in sorted(assets, key=lambda x: x.hostname)
        ]
        data["findings"] = [
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "status": f.status,
                "title": f.title,
                "first_detected_at": f.first_detected_at.isoformat(),
                "last_detected_at": f.last_detected_at.isoformat(),
            }
            for f in sorted(findings, key=lambda x: x.id)
        ]
        data["notes"] = [
            {
                "id": n.id,
                "author": n.author,
                "body": n.body,
                "created_at": n.created_at.isoformat(),
            }
            for n in sorted(inv.notes, key=lambda x: x.id)
        ]
        data["events"] = [
            {
                "id": e.id,
                "event_type": e.event_type,
                "description": e.description,
                "metadata": _safe_json(e.metadata_json, {}),
                "created_at": e.created_at.isoformat(),
            }
            for e in sorted(inv.events, key=lambda x: x.id)
        ]
    return data


@router.get("/investigations")
def list_investigations(
    domain_id: int | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(Investigation).order_by(Investigation.updated_at.desc(), Investigation.id.desc())
    if domain_id is not None:
        stmt = stmt.where(Investigation.domain_id == domain_id)
    if status_filter and status_filter != "all":
        stmt = stmt.where(Investigation.status == status_filter)
    if severity and severity != "all":
        stmt = stmt.where(Investigation.severity == severity)

    rows = db.execute(stmt).scalars().all()
    items = [_serialize_investigation(db, inv, include_details=False) for inv in rows]
    if q and q.strip():
        needle = q.strip().lower()
        items = [
            item
            for item in items
            if needle in item["title"].lower()
            or needle in item["summary"].lower()
            or any(needle in h.lower() for h in item["affected_hostnames"])
        ]
    return items


@router.get("/investigations/{investigation_id}")
def get_investigation(investigation_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise SurfaceShiftError("Investigation not found.", code="investigation_not_found", status_code=status.HTTP_404_NOT_FOUND)
    return _serialize_investigation(db, inv, include_details=True)


@router.post("/investigations", status_code=status.HTTP_201_CREATED)
def create_investigation(payload: InvestigationCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    domain = db.get(Domain, payload.domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    unique_asset_ids = sorted(set(payload.asset_ids))
    unique_finding_ids = sorted(set(payload.finding_ids))

    # Validate linked assets & findings belong to the same domain
    for aid in unique_asset_ids:
        asset = db.get(Asset, aid)
        if asset is None or asset.domain_id != domain.id:
            raise SurfaceShiftError(
                f"Asset {aid} not found in domain '{domain.root_domain}'.",
                code="invalid_asset",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
    for fid in unique_finding_ids:
        finding = db.get(Finding, fid)
        if finding is None or finding.domain_id != domain.id:
            raise SurfaceShiftError(
                f"Finding {fid} not found in domain '{domain.root_domain}'.",
                code="invalid_finding",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        if finding.asset_id not in unique_asset_ids:
            unique_asset_ids.append(finding.asset_id)

    unique_asset_ids = sorted(set(unique_asset_ids))
    dedup_key = _build_dedup_key(domain.id, payload.rule_id, unique_asset_ids, unique_finding_ids)
    if dedup_key is not None:
        dup = db.execute(
            select(Investigation).where(
                Investigation.dedup_key == dedup_key,
                Investigation.status.in_(_UNRESOLVED_STATUSES),
            )
        ).scalar_one_or_none()
        if dup is not None:
            raise SurfaceShiftError(
                f"An unresolved investigation (#{dup.id}) already exists for this underlying issue.",
                code="duplicate_investigation",
                status_code=status.HTTP_409_CONFLICT,
                details={"existing_investigation_id": dup.id},
            )

    now = datetime.now(timezone.utc)
    inv = Investigation(
        domain_id=domain.id,
        dedup_key=dedup_key,
        title=payload.title.strip(),
        summary=payload.summary.strip(),
        rule_id=payload.rule_id,
        status="open",
        severity=payload.severity,
        confidence=payload.confidence,
        evidence_json=json.dumps(payload.evidence, default=str),
        created_at=now,
        updated_at=now,
    )
    db.add(inv)
    db.flush()

    for aid in unique_asset_ids:
        db.add(InvestigationAsset(investigation_id=inv.id, asset_id=aid, linked_at=now))
    for fid in unique_finding_ids:
        db.add(InvestigationFinding(investigation_id=inv.id, finding_id=fid, linked_at=now))

    db.add(
        InvestigationEvent(
            investigation_id=inv.id,
            event_type="created",
            description=f"Investigation created (severity={inv.severity}, confidence={inv.confidence}).",
            metadata_json=json.dumps({"asset_ids": unique_asset_ids, "finding_ids": unique_finding_ids}),
            created_at=now,
        )
    )
    db.commit()
    db.refresh(inv)
    return _serialize_investigation(db, inv, include_details=True)


@router.patch("/investigations/{investigation_id}")
def update_investigation(
    investigation_id: int,
    payload: InvestigationUpdate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise SurfaceShiftError("Investigation not found.", code="investigation_not_found", status_code=status.HTTP_404_NOT_FOUND)

    now = datetime.now(timezone.utc)
    changes: list[str] = []

    if payload.status is not None and payload.status != inv.status:
        old_status = inv.status
        inv.status = payload.status
        if payload.status in ("resolved", "dismissed"):
            inv.resolved_at = now
        elif payload.status in _UNRESOLVED_STATUSES:
            inv.resolved_at = None
        changes.append(f"Status changed from '{old_status}' to '{payload.status}'.")

    if payload.severity is not None and payload.severity != inv.severity:
        old_sev = inv.severity
        inv.severity = payload.severity
        changes.append(f"Severity changed from '{old_sev}' to '{payload.severity}'.")

    if payload.confidence is not None and payload.confidence != inv.confidence:
        old_conf = inv.confidence
        inv.confidence = payload.confidence
        changes.append(f"Confidence changed from '{old_conf}' to '{payload.confidence}'.")

    if payload.resolution_note is not None:
        inv.resolution_note = payload.resolution_note.strip() or None
        changes.append("Resolution explanation updated.")

    if changes:
        inv.updated_at = now
        event_type = (
            payload.status
            if payload.status in ("resolved", "dismissed")
            else "status_changed"
        )
        db.add(
            InvestigationEvent(
                investigation_id=inv.id,
                event_type=event_type,
                description=" ".join(changes),
                metadata_json=json.dumps({"resolution_note": inv.resolution_note}),
                created_at=now,
            )
        )
        db.commit()
        db.refresh(inv)

    return _serialize_investigation(db, inv, include_details=True)


@router.post("/investigations/{investigation_id}/notes", status_code=status.HTTP_201_CREATED)
def add_investigation_note(
    investigation_id: int,
    payload: NoteCreate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise SurfaceShiftError("Investigation not found.", code="investigation_not_found", status_code=status.HTTP_404_NOT_FOUND)

    now = datetime.now(timezone.utc)
    note = InvestigationNote(
        investigation_id=inv.id,
        author=payload.author.strip(),
        body=payload.body.strip(),
        created_at=now,
    )
    db.add(note)
    inv.updated_at = now
    db.add(
        InvestigationEvent(
            investigation_id=inv.id,
            event_type="note_added",
            description=f"Analyst note added by {note.author}.",
            metadata_json=json.dumps({}),
            created_at=now,
        )
    )
    db.commit()
    db.refresh(inv)
    return _serialize_investigation(db, inv, include_details=True)


@router.post("/investigations/{investigation_id}/link")
def link_investigation_items(
    investigation_id: int,
    payload: LinkItemsRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise SurfaceShiftError("Investigation not found.", code="investigation_not_found", status_code=status.HTTP_404_NOT_FOUND)

    now = datetime.now(timezone.utc)
    existing_assets = {l.asset_id for l in inv.asset_links}
    existing_findings = {l.finding_id for l in inv.finding_links}
    linked_assets: list[int] = []
    linked_findings: list[int] = []

    for aid in sorted(set(payload.asset_ids)):
        if aid in existing_assets:
            continue
        asset = db.get(Asset, aid)
        if asset is None or asset.domain_id != inv.domain_id:
            raise SurfaceShiftError(f"Asset {aid} not found in investigation domain.", code="invalid_asset", status_code=status.HTTP_400_BAD_REQUEST)
        db.add(InvestigationAsset(investigation_id=inv.id, asset_id=aid, linked_at=now))
        linked_assets.append(aid)

    for fid in sorted(set(payload.finding_ids)):
        if fid in existing_findings:
            continue
        finding = db.get(Finding, fid)
        if finding is None or finding.domain_id != inv.domain_id:
            raise SurfaceShiftError(f"Finding {fid} not found in investigation domain.", code="invalid_finding", status_code=status.HTTP_400_BAD_REQUEST)
        db.add(InvestigationFinding(investigation_id=inv.id, finding_id=fid, linked_at=now))
        linked_findings.append(fid)

    if linked_assets or linked_findings:
        inv.updated_at = now
        db.add(
            InvestigationEvent(
                investigation_id=inv.id,
                event_type="items_linked",
                description=f"Linked {len(linked_assets)} asset(s) and {len(linked_findings)} finding(s).",
                metadata_json=json.dumps({"asset_ids": linked_assets, "finding_ids": linked_findings}),
                created_at=now,
            )
        )
        db.commit()
        db.refresh(inv)

    return _serialize_investigation(db, inv, include_details=True)
