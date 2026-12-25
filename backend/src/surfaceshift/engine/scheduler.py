"""Local UTC schedule dispatcher backed by the SQLite BackgroundJob queue."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.db.models import BackgroundJob, Domain, MonitoringSchedule
from surfaceshift.engine.job_worker import UNFINISHED_STATUSES, build_job_dedup_key

logger = logging.getLogger("surfaceshift.scheduler")

CADENCE_MINUTES: dict[str, int] = {
    "every_6h": 360,
    "every_12h": 720,
    "daily": 1440,
    "weekly": 10080,
}

ACTIVE_SCHEDULE_TYPES = frozenset({"http_assessment", "tls_monitoring"})
ALL_SCHEDULE_TYPES = frozenset(
    {
        "dns_discovery",
        "ct_discovery",
        "http_assessment",
        "tls_monitoring",
        "drift_comparison",
    }
)

_SCHEDULE_TO_JOB_TYPE: dict[str, tuple[str, dict[str, object]]] = {
    "dns_discovery": ("domain_discovery", {"resolve_dns": True, "mode": "dns_only"}),
    "ct_discovery": ("domain_discovery", {"resolve_dns": False, "mode": "ct_only"}),
    "http_assessment": ("bulk_asset_assessment", {"mode": "http"}),
    "tls_monitoring": ("bulk_asset_assessment", {"mode": "tls"}),
    "drift_comparison": ("drift_comparison", {}),
}


def resolve_interval_minutes(cadence: str, custom_minutes: int | None) -> int:
    if cadence == "custom":
        if custom_minutes is None or custom_minutes < 15:
            raise ValueError("Custom interval must be at least 15 minutes.")
        return custom_minutes
    if cadence not in CADENCE_MINUTES:
        raise ValueError(f"Unsupported cadence '{cadence}'.")
    return CADENCE_MINUTES[cadence]


def dispatch_due_schedules(db: Session, *, now: datetime | None = None) -> int:
    """Enqueue due schedules once each, preventing overlaps and unverified active scans."""
    ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    due_rows = db.execute(
        select(MonitoringSchedule)
        .where(MonitoringSchedule.enabled.is_(True), MonitoringSchedule.next_run_at <= ts)
        .order_by(MonitoringSchedule.next_run_at.asc(), MonitoringSchedule.id.asc())
    ).scalars().all()

    dispatched = 0
    for sched in due_rows:
        domain = db.get(Domain, sched.domain_id)
        if domain is None:
            continue

        # Never dispatch active assessments if domain ownership is not verified.
        if sched.schedule_type in ACTIVE_SCHEDULE_TYPES and not domain.is_active_scan_allowed:
            logger.warning(
                "Skipping active schedule for unverified domain",
                extra={"schedule_id": sched.id, "domain_id": domain.id},
            )
            sched.next_run_at = ts + timedelta(minutes=sched.interval_minutes)
            sched.updated_at = ts
            continue

        job_type, base_payload = _SCHEDULE_TO_JOB_TYPE[sched.schedule_type]
        dedup_key = build_job_dedup_key(job_type, domain.id, None)
        existing = db.execute(
            select(BackgroundJob).where(
                BackgroundJob.dedup_key == dedup_key,
                BackgroundJob.status.in_(UNFINISHED_STATUSES),
            )
        ).scalar_one_or_none()
        if existing is not None:
            # Overlap protection: advance next_run_at without creating duplicate catch-up jobs.
            sched.next_run_at = ts + timedelta(minutes=sched.interval_minutes)
            sched.updated_at = ts
            continue

        payload = dict(base_payload)
        payload["schedule_id"] = sched.id
        job = BackgroundJob(
            domain_id=domain.id,
            asset_id=None,
            job_type=job_type,
            status="queued",
            dedup_key=dedup_key,
            payload_json=json.dumps(payload),
            next_run_at=ts,
            created_at=ts,
            updated_at=ts,
        )
        db.add(job)
        db.flush()

        sched.last_run_at = ts
        sched.last_job_id = job.id
        sched.next_run_at = ts + timedelta(minutes=sched.interval_minutes)
        sched.updated_at = ts
        dispatched += 1

    if due_rows:
        db.commit()
    return dispatched
