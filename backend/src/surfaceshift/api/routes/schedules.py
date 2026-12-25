"""Scheduled monitoring management API endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.db.base import get_db
from surfaceshift.db.models import BackgroundJob, Domain, MonitoringSchedule
from surfaceshift.engine.scheduler import (
    ACTIVE_SCHEDULE_TYPES,
    ALL_SCHEDULE_TYPES,
    dispatch_due_schedules,
    resolve_interval_minutes,
)
from surfaceshift.exceptions import SurfaceShiftError

router = APIRouter(tags=["schedules"])

CadenceType = Literal["every_6h", "every_12h", "daily", "weekly", "custom"]


class ScheduleCreate(BaseModel):
    domain_id: int
    schedule_type: str
    cadence: CadenceType
    custom_interval_minutes: int | None = Field(default=None, ge=15, le=43200)


class ScheduleUpdate(BaseModel):
    cadence: CadenceType | None = None
    custom_interval_minutes: int | None = Field(default=None, ge=15, le=43200)


def _serialize(db: Session, sched: MonitoringSchedule) -> dict[str, Any]:
    dom = db.get(Domain, sched.domain_id)
    last_success = sched.last_success_at
    if sched.last_job_id is not None:
        job = db.get(BackgroundJob, sched.last_job_id)
        if job is not None and job.status == "completed" and job.finished_at is not None:
            last_success = job.finished_at
    return {
        "id": sched.id,
        "domain_id": sched.domain_id,
        "root_domain": dom.root_domain if dom else "unknown",
        "domain_verified": dom.is_active_scan_allowed if dom else False,
        "schedule_type": sched.schedule_type,
        "cadence": sched.cadence,
        "interval_minutes": sched.interval_minutes,
        "enabled": sched.enabled,
        "next_run_at": sched.next_run_at.isoformat(),
        "last_run_at": sched.last_run_at.isoformat() if sched.last_run_at else None,
        "last_success_at": last_success.isoformat() if last_success else None,
        "last_job_id": sched.last_job_id,
        "created_at": sched.created_at.isoformat(),
        "updated_at": sched.updated_at.isoformat(),
    }


@router.get("/schedules")
def list_schedules(domain_id: int | None = Query(default=None), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    stmt = select(MonitoringSchedule).order_by(MonitoringSchedule.id.desc())
    if domain_id is not None:
        stmt = stmt.where(MonitoringSchedule.domain_id == domain_id)
    rows = db.execute(stmt).scalars().all()
    return [_serialize(db, s) for s in rows]


@router.post("/schedules", status_code=status.HTTP_201_CREATED)
def create_schedule(payload: ScheduleCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    if payload.schedule_type not in ALL_SCHEDULE_TYPES:
        raise SurfaceShiftError(
            f"Unsupported schedule_type '{payload.schedule_type}'.",
            code="invalid_schedule_type",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )

    domain = db.get(Domain, payload.domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    if payload.schedule_type in ACTIVE_SCHEDULE_TYPES and not domain.is_active_scan_allowed:
        raise SurfaceShiftError(
            "Domain ownership must be verified via DNS TXT before scheduling active assessments.",
            code="ownership_not_verified",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        interval = resolve_interval_minutes(payload.cadence, payload.custom_interval_minutes)
    except ValueError as exc:
        raise SurfaceShiftError(str(exc), code="invalid_cadence", status_code=status.HTTP_422_UNPROCESSABLE_ENTITY) from exc

    now = datetime.now(timezone.utc)
    sched = MonitoringSchedule(
        domain_id=domain.id,
        schedule_type=payload.schedule_type,
        cadence=payload.cadence,
        interval_minutes=interval,
        enabled=True,
        next_run_at=now + timedelta(minutes=interval),
        created_at=now,
        updated_at=now,
    )
    db.add(sched)
    db.commit()
    db.refresh(sched)
    return _serialize(db, sched)


@router.patch("/schedules/{schedule_id}")
def update_schedule(schedule_id: int, payload: ScheduleUpdate, db: Session = Depends(get_db)) -> dict[str, Any]:
    sched = db.get(MonitoringSchedule, schedule_id)
    if sched is None:
        raise SurfaceShiftError("Schedule not found.", code="schedule_not_found", status_code=status.HTTP_404_NOT_FOUND)

    if payload.cadence is not None:
        try:
            interval = resolve_interval_minutes(payload.cadence, payload.custom_interval_minutes)
        except ValueError as exc:
            raise SurfaceShiftError(str(exc), code="invalid_cadence", status_code=status.HTTP_422_UNPROCESSABLE_ENTITY) from exc
        now = datetime.now(timezone.utc)
        sched.cadence = payload.cadence
        sched.interval_minutes = interval
        sched.next_run_at = now + timedelta(minutes=interval)
        sched.updated_at = now
        db.commit()
        db.refresh(sched)
    return _serialize(db, sched)


@router.post("/schedules/{schedule_id}/pause")
def pause_schedule(schedule_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    sched = db.get(MonitoringSchedule, schedule_id)
    if sched is None:
        raise SurfaceShiftError("Schedule not found.", code="schedule_not_found", status_code=status.HTTP_404_NOT_FOUND)
    sched.enabled = False
    sched.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(sched)
    return _serialize(db, sched)


@router.post("/schedules/{schedule_id}/resume")
def resume_schedule(schedule_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    sched = db.get(MonitoringSchedule, schedule_id)
    if sched is None:
        raise SurfaceShiftError("Schedule not found.", code="schedule_not_found", status_code=status.HTTP_404_NOT_FOUND)
    domain = db.get(Domain, sched.domain_id)
    if sched.schedule_type in ACTIVE_SCHEDULE_TYPES and (domain is None or not domain.is_active_scan_allowed):
        raise SurfaceShiftError(
            "Cannot resume active monitoring schedule for an unverified domain.",
            code="ownership_not_verified",
            status_code=status.HTTP_403_FORBIDDEN,
        )
    now = datetime.now(timezone.utc)
    sched.enabled = True
    next_run = sched.next_run_at
    if next_run.tzinfo is None:
        next_run = next_run.replace(tzinfo=timezone.utc)
    if next_run <= now:
        sched.next_run_at = now + timedelta(minutes=sched.interval_minutes)
    sched.updated_at = now
    db.commit()
    db.refresh(sched)
    return _serialize(db, sched)


@router.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: int, db: Session = Depends(get_db)) -> dict[str, object]:
    sched = db.get(MonitoringSchedule, schedule_id)
    if sched is None:
        raise SurfaceShiftError("Schedule not found.", code="schedule_not_found", status_code=status.HTTP_404_NOT_FOUND)
    db.delete(sched)
    db.commit()
    return {"deleted": True, "schedule_id": schedule_id}


@router.get("/schedules/{schedule_id}/history")
def schedule_history(schedule_id: int, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    sched = db.get(MonitoringSchedule, schedule_id)
    if sched is None:
        raise SurfaceShiftError("Schedule not found.", code="schedule_not_found", status_code=status.HTTP_404_NOT_FOUND)
    jobs = db.execute(
        select(BackgroundJob)
        .where(BackgroundJob.domain_id == sched.domain_id)
        .order_by(BackgroundJob.id.desc())
        .limit(50)
    ).scalars().all()
    return [
        {
            "job_id": j.id,
            "job_type": j.job_type,
            "status": j.status,
            "error_summary": j.error_summary,
            "started_at": j.started_at.isoformat() if j.started_at else None,
            "finished_at": j.finished_at.isoformat() if j.finished_at else None,
            "created_at": j.created_at.isoformat(),
        }
        for j in jobs
    ]


@router.post("/schedules/dispatch")
def trigger_dispatch(db: Session = Depends(get_db)) -> dict[str, int]:
    count = dispatch_due_schedules(db)
    return {"dispatched_count": count}
