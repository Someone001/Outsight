"""Historical snapshot listing, detail, comparison, and drift query endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.db.base import get_db
from surfaceshift.db.models import Domain, Snapshot
from surfaceshift.engine.drift_engine import DriftComparisonResult, compare_snapshots
from surfaceshift.exceptions import SurfaceShiftError
from surfaceshift.schemas.snapshots import (
    AssetHistoryEntry,
    DriftComparisonResponse,
    DriftEventResponse,
    SnapshotDetail,
    SnapshotSummary,
)

router = APIRouter(tags=["snapshots"])


def _safe_json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _to_summary(snap: Snapshot) -> SnapshotSummary:
    return SnapshotSummary(
        id=snap.id,
        scan_run_id=snap.scan_run_id,
        domain_id=snap.domain_id,
        snapshot_hash=snap.snapshot_hash,
        asset_count=snap.asset_count,
        tool_version=snap.tool_version,
        discovery_source_status=snap.discovery_source_status,
        is_complete=snap.is_complete,
        scan_started_at=snap.scan_started_at,
        scan_finished_at=snap.scan_finished_at,
        created_at=snap.created_at,
    )


def _run_comparison(db: Session, base: Snapshot, target: Snapshot) -> DriftComparisonResult:
    if base.domain_id != target.domain_id:
        raise SurfaceShiftError(
            "Snapshots must belong to the same domain to be compared.",
            code="domain_mismatch",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    earlier_snaps = db.execute(
        select(Snapshot)
        .where(Snapshot.domain_id == base.domain_id, Snapshot.id < base.id)
        .order_by(Snapshot.id.asc())
    ).scalars().all()
    prior_seen: set[str] = set()
    for snap in earlier_snaps:
        payload = _safe_json_loads(snap.snapshot_payload_json, {})
        if isinstance(payload, dict):
            prior_seen.update(payload.keys())

    return compare_snapshots(
        base_snapshot_id=base.id,
        target_snapshot_id=target.id,
        base_scan_id=base.scan_run_id,
        target_scan_id=target.scan_run_id,
        base_is_complete=base.is_complete,
        target_is_complete=target.is_complete,
        base_discovery_status=base.discovery_source_status,
        target_discovery_status=target.discovery_source_status,
        base_assets=_safe_json_loads(base.snapshot_payload_json, {}),
        target_assets=_safe_json_loads(target.snapshot_payload_json, {}),
        prior_seen_hostnames=prior_seen,
    )


def _to_comparison_response(res: DriftComparisonResult) -> DriftComparisonResponse:
    return DriftComparisonResponse(
        base_snapshot_id=res.base_snapshot_id,
        target_snapshot_id=res.target_snapshot_id,
        base_scan_id=res.base_scan_id,
        target_scan_id=res.target_scan_id,
        comparable_for_removals=res.comparable_for_removals,
        warnings=res.warnings,
        compared_at=res.compared_at,
        events=[
            DriftEventResponse(
                hostname=e.hostname,
                event_type=e.event_type,
                category=e.category,
                observation_state=e.observation_state,
                conclusive=e.conclusive,
                previous_value=e.previous_value,
                current_value=e.current_value,
                base_snapshot_id=e.base_snapshot_id,
                target_snapshot_id=e.target_snapshot_id,
                base_scan_id=e.base_scan_id,
                target_scan_id=e.target_scan_id,
                explanation=e.explanation,
                detected_at=e.detected_at,
            )
            for e in res.events
        ],
    )


def _latest_two_snapshots(db: Session, domain_id: int) -> tuple[Snapshot, Snapshot] | None:
    snaps = db.execute(
        select(Snapshot)
        .where(Snapshot.domain_id == domain_id)
        .order_by(Snapshot.id.desc())
        .limit(2)
    ).scalars().all()
    if len(snaps) < 2:
        return None
    return snaps[1], snaps[0]


@router.get("/domains/{domain_id}/snapshots", response_model=list[SnapshotSummary])
def list_snapshots(domain_id: int, db: Session = Depends(get_db)) -> list[SnapshotSummary]:
    if db.get(Domain, domain_id) is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
    snaps = db.execute(
        select(Snapshot).where(Snapshot.domain_id == domain_id).order_by(Snapshot.id.desc())
    ).scalars().all()
    return [_to_summary(s) for s in snaps]


@router.get("/snapshots/compare", response_model=DriftComparisonResponse)
def compare_snapshots_endpoint(
    base_id: int = Query(..., description="Older snapshot ID"),
    target_id: int = Query(..., description="Newer snapshot ID"),
    db: Session = Depends(get_db),
) -> DriftComparisonResponse:
    base = db.get(Snapshot, base_id)
    target = db.get(Snapshot, target_id)
    if base is None or target is None:
        raise SurfaceShiftError("One or both snapshots were not found.", code="snapshot_not_found", status_code=status.HTTP_404_NOT_FOUND)
    return _to_comparison_response(_run_comparison(db, base, target))


@router.get("/snapshots/{snapshot_id}", response_model=SnapshotDetail)
def get_snapshot_detail(snapshot_id: int, db: Session = Depends(get_db)) -> SnapshotDetail:
    snap = db.get(Snapshot, snapshot_id)
    if snap is None:
        raise SurfaceShiftError("Snapshot not found.", code="snapshot_not_found", status_code=status.HTTP_404_NOT_FOUND)
    summary = _to_summary(snap)
    return SnapshotDetail(
        **summary.model_dump(),
        config=_safe_json_loads(snap.config_json, {}),
        errors=_safe_json_loads(snap.errors_json, []),
        assets=_safe_json_loads(snap.snapshot_payload_json, {}),
    )


@router.get("/domains/{domain_id}/drift/new", response_model=list[DriftEventResponse])
def list_new_assets(domain_id: int, db: Session = Depends(get_db)) -> list[DriftEventResponse]:
    pair = _latest_two_snapshots(db, domain_id)
    if pair is None:
        return []
    resp = _to_comparison_response(_run_comparison(db, pair[0], pair[1]))
    return [e for e in resp.events if e.event_type in ("asset_added", "asset_reappeared")]


@router.get("/domains/{domain_id}/drift/changed", response_model=list[DriftEventResponse])
def list_changed_assets(domain_id: int, db: Session = Depends(get_db)) -> list[DriftEventResponse]:
    pair = _latest_two_snapshots(db, domain_id)
    if pair is None:
        return []
    resp = _to_comparison_response(_run_comparison(db, pair[0], pair[1]))
    return [e for e in resp.events if e.category in ("dns", "http", "tls")]


@router.get("/domains/{domain_id}/drift/removed", response_model=list[DriftEventResponse])
def list_removed_candidates(domain_id: int, db: Session = Depends(get_db)) -> list[DriftEventResponse]:
    pair = _latest_two_snapshots(db, domain_id)
    if pair is None:
        return []
    resp = _to_comparison_response(_run_comparison(db, pair[0], pair[1]))
    return [e for e in resp.events if e.event_type in ("asset_removed_candidate", "asset_not_observed_incomplete")]


@router.get("/domains/{domain_id}/assets/{hostname}/history", response_model=list[AssetHistoryEntry])
def get_asset_history(domain_id: int, hostname: str, db: Session = Depends(get_db)) -> list[AssetHistoryEntry]:
    if db.get(Domain, domain_id) is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
    target_host = hostname.strip().lower().rstrip(".")
    snaps = db.execute(
        select(Snapshot).where(Snapshot.domain_id == domain_id).order_by(Snapshot.id.asc())
    ).scalars().all()
    history: list[AssetHistoryEntry] = []
    for snap in snaps:
        assets = _safe_json_loads(snap.snapshot_payload_json, {})
        entry = assets.get(target_host) if isinstance(assets, dict) else None
        if entry is None:
            history.append(
                AssetHistoryEntry(
                    snapshot_id=snap.id,
                    scan_run_id=snap.scan_run_id,
                    observed_at=snap.created_at,
                    observation_state="not_observed" if snap.is_complete and snap.discovery_source_status == "ok" else "unknown",
                    dns={},
                    http={},
                    tls=None,
                )
            )
        else:
            history.append(
                AssetHistoryEntry(
                    snapshot_id=snap.id,
                    scan_run_id=snap.scan_run_id,
                    observed_at=snap.created_at,
                    observation_state=entry.get("observation_state", "present"),
                    dns=entry.get("dns", {}),
                    http=entry.get("http", {}),
                    tls=entry.get("tls"),
                )
            )
    return history
