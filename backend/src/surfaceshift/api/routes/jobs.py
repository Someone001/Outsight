"""Background job queue management endpoints."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.db.base import get_db
from surfaceshift.db.models import Asset, BackgroundJob, Domain
from surfaceshift.engine.job_worker import (
    ACTIVE_JOB_TYPES,
    ALL_JOB_TYPES,
    UNFINISHED_STATUSES,
    build_job_dedup_key,
)
from surfaceshift.exceptions import SurfaceShiftError

router = APIRouter(tags=["jobs"])


class JobCreateRequest(BaseModel):
    domain_id: int
    job_type: str
    asset_id: int | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    max_attempts: int = Field(default=3, ge=1, le=5)


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _serialize_job(db: Session, job: BackgroundJob) -> dict[str, Any]:
    dom = db.get(Domain, job.domain_id)
    asset = db.get(Asset, job.asset_id) if job.asset_id else None
    return {
        "id": job.id,
        "domain_id": job.domain_id,
        "root_domain": dom.root_domain if dom else "unknown",
        "asset_id": job.asset_id,
        "hostname": asset.hostname if asset else None,
        "job_type": job.job_type,
        "status": job.status,
        "progress_current": job.progress_current,
        "progress_total": job.progress_total,
        "attempts": job.attempts,
        "max_attempts": job.max_attempts,
        "cancel_requested": job.cancel_requested,
        "error_summary": job.error_summary,
        "result": _safe_json(job.result_json, None),
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
        "next_run_at": job.next_run_at.isoformat(),
        "created_at": job.created_at.isoformat(),
    }


@router.post("/jobs", status_code=status.HTTP_201_CREATED)
def enqueue_job(payload: JobCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    if payload.job_type not in ALL_JOB_TYPES:
        raise SurfaceShiftError(
            f"Unsupported job_type '{payload.job_type}'.",
            code="invalid_job_type",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )

    domain = db.get(Domain, payload.domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    if payload.job_type in ACTIVE_JOB_TYPES and not domain.is_active_scan_allowed:
        raise SurfaceShiftError(
            "Domain ownership must be verified via DNS TXT before queueing active assessments.",
            code="ownership_not_verified",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    if payload.asset_id is not None:
        asset = db.get(Asset, payload.asset_id)
        if asset is None or asset.domain_id != domain.id:
            raise SurfaceShiftError("Asset not found in domain.", code="invalid_asset", status_code=status.HTTP_400_BAD_REQUEST)

    dedup_key = build_job_dedup_key(payload.job_type, domain.id, payload.asset_id)
    dup = db.execute(
        select(BackgroundJob).where(
            BackgroundJob.dedup_key == dedup_key,
            BackgroundJob.status.in_(UNFINISHED_STATUSES),
        )
    ).scalar_one_or_none()
    if dup is not None:
        raise SurfaceShiftError(
            f"An active job (#{dup.id}) is already queued or running for this target.",
            code="duplicate_job",
            status_code=status.HTTP_409_CONFLICT,
            details={"existing_job_id": dup.id},
        )

    now = datetime.now(timezone.utc)
    job = BackgroundJob(
        domain_id=domain.id,
        asset_id=payload.asset_id,
        job_type=payload.job_type,
        status="queued",
        dedup_key=dedup_key,
        payload_json=json.dumps(payload.payload),
        max_attempts=payload.max_attempts,
        next_run_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return _serialize_job(db, job)


@router.get("/jobs")
def list_jobs(
    domain_id: int | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    job_type: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(BackgroundJob).order_by(BackgroundJob.id.desc()).limit(100)
    if domain_id is not None:
        stmt = stmt.where(BackgroundJob.domain_id == domain_id)
    if status_filter and status_filter != "all":
        stmt = stmt.where(BackgroundJob.status == status_filter)
    if job_type and job_type != "all":
        stmt = stmt.where(BackgroundJob.job_type == job_type)
    rows = db.execute(stmt).scalars().all()
    return [_serialize_job(db, j) for j in rows]


@router.get("/jobs/{job_id}")
def get_job(job_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    job = db.get(BackgroundJob, job_id)
    if job is None:
        raise SurfaceShiftError("Job not found.", code="job_not_found", status_code=status.HTTP_404_NOT_FOUND)
    return _serialize_job(db, job)


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    job = db.get(BackgroundJob, job_id)
    if job is None:
        raise SurfaceShiftError("Job not found.", code="job_not_found", status_code=status.HTTP_404_NOT_FOUND)

    now = datetime.now(timezone.utc)
    if job.status == "queued":
        job.cancel_requested = True
        job.status = "cancelled"
        job.finished_at = now
        job.updated_at = now
        db.commit()
    elif job.status == "running":
        job.cancel_requested = True
        job.updated_at = now
        db.commit()

    db.refresh(job)
    return _serialize_job(db, job)


@router.post("/jobs/{job_id}/retry")
def retry_job(job_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    job = db.get(BackgroundJob, job_id)
    if job is None:
        raise SurfaceShiftError("Job not found.", code="job_not_found", status_code=status.HTTP_404_NOT_FOUND)
    if job.status not in ("failed", "partial", "cancelled"):
        raise SurfaceShiftError(
            f"Cannot retry job in status '{job.status}'.",
            code="invalid_job_state",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    now = datetime.now(timezone.utc)
    job.status = "queued"
    job.cancel_requested = False
    job.attempts = 0
    job.error_summary = None
    job.started_at = None
    job.finished_at = None
    job.next_run_at = now
    job.updated_at = now
    db.commit()
    db.refresh(job)
    return _serialize_job(db, job)
