"""Lightweight SQLite-backed background job queue and worker engine.

Enforces:
- Per-domain concurrency limit = 1 (prevents overlapping scans on the same domain)
- Configurable global concurrency cap
- Duplicate-job prevention (via dedup_key across queued/running jobs)
- Bounded retries with exponential backoff
- Cooperative cancellation and recovery of interrupted jobs on startup
- Mandatory revalidation of domain ownership & scope IMMEDIATELY before active execution
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from surfaceshift.config import Settings
from surfaceshift.db.models import Asset, BackgroundJob, Domain, Snapshot
from surfaceshift.engine.discovery.crtsh import CrtShCollector
from surfaceshift.engine.discovery_orchestrator import DiscoveryOrchestrator
from surfaceshift.engine.dns_service import DnsService
from surfaceshift.engine.drift_engine import compare_snapshots
from surfaceshift.engine.http_assessor import HttpAssessor
from surfaceshift.engine.tls_inspector import TlsInspector
from surfaceshift.security.rate_limiter import RateLimiter
from surfaceshift.security.scope import is_in_scope

logger = logging.getLogger("surfaceshift.jobs")

ACTIVE_JOB_TYPES = frozenset({"http_assessment", "tls_assessment", "bulk_asset_assessment"})
ALL_JOB_TYPES = frozenset(
    {
        "domain_discovery",
        "http_assessment",
        "tls_assessment",
        "bulk_asset_assessment",
        "scheduled_monitoring",
        "drift_comparison",
    }
)
UNFINISHED_STATUSES = ("queued", "running")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def build_job_dedup_key(job_type: str, domain_id: int, asset_id: int | None) -> str:
    raw = f"{job_type}:{domain_id}:{asset_id or ''}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:40]


def recover_interrupted_jobs(db: Session, *, base_backoff_seconds: float = 5.0) -> int:
    """Recover jobs left in 'running' state after a worker crash or restart."""
    now = _utcnow()
    stuck = db.execute(select(BackgroundJob).where(BackgroundJob.status == "running")).scalars().all()
    recovered = 0
    for job in stuck:
        job.locked_by = None
        job.locked_at = None
        if job.cancel_requested:
            job.status = "cancelled"
            job.error_summary = "Cancelled during worker restart."
            job.finished_at = now
        elif job.attempts < job.max_attempts:
            delay = base_backoff_seconds * (2 ** max(0, job.attempts - 1))
            job.status = "queued"
            job.next_run_at = now + timedelta(seconds=delay)
            job.error_summary = f"Recovered after interruption; retry scheduled (attempt {job.attempts}/{job.max_attempts})."
        else:
            job.status = "failed"
            job.error_summary = "Job interrupted and max retry attempts exhausted."
            job.finished_at = now
        job.updated_at = now
        recovered += 1
    if recovered:
        db.commit()
    return recovered


def claim_next_job(
    db: Session,
    *,
    worker_id: str,
    global_concurrency: int = 2,
    now: datetime | None = None,
) -> BackgroundJob | None:
    """Claim the next eligible queued job enforcing global and per-domain concurrency."""
    ts = now or _utcnow()

    running_count = int(
        db.execute(select(func.count(BackgroundJob.id)).where(BackgroundJob.status == "running")).scalar_one()
    )
    if running_count >= global_concurrency:
        return None

    busy_domains = set(
        db.execute(select(BackgroundJob.domain_id).where(BackgroundJob.status == "running")).scalars().all()
    )

    candidates = db.execute(
        select(BackgroundJob)
        .where(BackgroundJob.status == "queued", BackgroundJob.next_run_at <= ts)
        .order_by(BackgroundJob.next_run_at.asc(), BackgroundJob.id.asc())
        .limit(25)
    ).scalars().all()

    for job in candidates:
        if job.domain_id in busy_domains:
            continue
        if job.cancel_requested:
            job.status = "cancelled"
            job.finished_at = ts
            job.updated_at = ts
            db.commit()
            continue
        job.status = "running"
        job.locked_by = worker_id
        job.locked_at = ts
        job.started_at = job.started_at or ts
        job.attempts += 1
        job.updated_at = ts
        db.commit()
        db.refresh(job)
        return job

    return None


def _finish_job(
    db: Session,
    job: BackgroundJob,
    *,
    status_value: str,
    result: dict[str, Any] | None = None,
    error_summary: str | None = None,
) -> None:
    now = _utcnow()
    job.status = status_value
    job.result_json = json.dumps(result, default=str) if result is not None else job.result_json
    job.error_summary = error_summary
    job.locked_by = None
    job.locked_at = None
    job.finished_at = now
    job.updated_at = now
    db.commit()


def _retry_or_fail(
    db: Session,
    job: BackgroundJob,
    error_msg: str,
    *,
    retryable: bool = True,
    base_backoff_seconds: float = 5.0,
) -> None:
    now = _utcnow()
    if retryable and not job.cancel_requested and job.attempts < job.max_attempts:
        delay = base_backoff_seconds * (2 ** max(0, job.attempts - 1))
        job.status = "queued"
        job.next_run_at = now + timedelta(seconds=delay)
        job.error_summary = f"{error_msg} (retrying in {int(delay)}s, attempt {job.attempts}/{job.max_attempts})"
        job.locked_by = None
        job.locked_at = None
        job.updated_at = now
        db.commit()
    else:
        _finish_job(
            db,
            job,
            status_value="cancelled" if job.cancel_requested else "failed",
            error_summary=error_msg,
        )


def execute_job(
    db: Session,
    job: BackgroundJob,
    settings: Settings,
    *,
    http_assessor: HttpAssessor | None = None,
    tls_inspector: TlsInspector | None = None,
    ct_collector: CrtShCollector | None = None,
    dns_service: DnsService | None = None,
    base_backoff_seconds: float = 5.0,
) -> BackgroundJob:
    """Execute a claimed job with strict security revalidation right before active probing."""
    from surfaceshift.api.routes.assessment import _assess_single_asset

    if job.cancel_requested:
        _finish_job(db, job, status_value="cancelled", error_summary="Cancelled before execution.")
        return job

    domain = db.get(Domain, job.domain_id)
    if domain is None:
        _finish_job(db, job, status_value="failed", error_summary="Domain no longer exists.")
        return job

    # CRITICAL: Revalidate active scan authorisation IMMEDIATELY before execution.
    if job.job_type in ACTIVE_JOB_TYPES and not domain.is_active_scan_allowed:
        _finish_job(
            db,
            job,
            status_value="failed",
            error_summary="Execution blocked: domain ownership is not verified (ownership_not_verified).",
        )
        return job

    payload = _safe_json(job.payload_json, {})
    if not isinstance(payload, dict):
        _finish_job(db, job, status_value="failed", error_summary="Malformed job payload: expected JSON object.")
        return job
    try:
        http_port = int(payload.get("http_port", 80))
        https_port = int(payload.get("https_port", 443))
        if not (1 <= http_port <= 65535 and 1 <= https_port <= 65535):
            raise ValueError("Ports must be between 1 and 65535.")
    except (TypeError, ValueError) as exc:
        _finish_job(db, job, status_value="failed", error_summary=f"Invalid job port configuration: {exc}")
        return job
    limiter = RateLimiter(settings.discovery_rate_limit_seconds)

    try:
        if job.job_type == "domain_discovery" or job.job_type == "scheduled_monitoring":
            ct = ct_collector or CrtShCollector(
                url_template=settings.ct_source_url,
                timeout_seconds=settings.ct_timeout_seconds,
                max_response_bytes=settings.ct_max_response_bytes,
                max_retries=settings.ct_max_retries,
                retry_backoff_seconds=settings.ct_retry_backoff_seconds,
            )
            dns_svc = dns_service or DnsService(
                timeout_seconds=settings.dns_timeout_seconds,
                lifetime_seconds=settings.dns_lifetime_seconds,
                nameservers=settings.dns_nameservers_list or None,
                rate_limiter=limiter,
            )
            orchestrator = DiscoveryOrchestrator(ct_collector=ct, dns_service=dns_svc)
            report = orchestrator.run(domain.root_domain, resolve_dns=bool(payload.get("resolve_dns", True)))
            job.progress_current = 1
            job.progress_total = 1
            status_val = "completed" if report.status == "completed" else ("partial" if report.status == "partial" else "failed")
            _finish_job(
                db,
                job,
                status_value=status_val,
                result={
                    "root_domain": domain.root_domain,
                    "discovered_count": len(report.assets),
                    "ct_succeeded": report.ct_result.succeeded,
                    "out_of_scope_count": len(report.out_of_scope),
                },
                error_summary=report.ct_result.error_message,
            )
            return job

        if job.job_type in ("http_assessment", "tls_assessment"):
            asset = db.get(Asset, job.asset_id) if job.asset_id else None
            if asset is None or asset.domain_id != domain.id:
                _finish_job(db, job, status_value="failed", error_summary="Target asset not found in domain.")
                return job
            if not is_in_scope(asset.hostname, domain.root_domain):
                _finish_job(
                    db,
                    job,
                    status_value="failed",
                    error_summary=f"Execution blocked: asset '{asset.hostname}' is out of scope.",
                )
                return job

            assessor = http_assessor or HttpAssessor(timeout_seconds=min(settings.dns_lifetime_seconds, 10.0))
            inspector = tls_inspector or TlsInspector(timeout_seconds=min(settings.dns_lifetime_seconds, 10.0))
            res = _assess_single_asset(
                db,
                domain=domain,
                asset=asset,
                http_assessor=assessor,
                tls_inspector=inspector,
                http_port=http_port,
                https_port=https_port,
                rate_limiter=limiter,
            )
            job.progress_current = 1
            job.progress_total = 1
            _finish_job(
                db,
                job,
                status_value=str(res["status"]),
                result={"scan_run_id": res["scan_run_id"], "snapshot_id": res["snapshot_id"], "hostname": asset.hostname},
                error_summary="; ".join(res["errors"]) if res["errors"] else None,
            )
            return job

        if job.job_type == "bulk_asset_assessment":
            assets = db.execute(
                select(Asset).where(Asset.domain_id == domain.id).order_by(Asset.hostname.asc()).limit(25)
            ).scalars().all()
            eligible = [a for a in assets if is_in_scope(a.hostname, domain.root_domain)]
            job.progress_total = max(len(eligible), 1)
            job.progress_current = 0
            db.commit()

            assessor = http_assessor or HttpAssessor(timeout_seconds=min(settings.dns_lifetime_seconds, 10.0))
            inspector = tls_inspector or TlsInspector(timeout_seconds=min(settings.dns_lifetime_seconds, 10.0))
            done = 0
            failures = 0
            for asset in eligible:
                db.refresh(job)
                if job.cancel_requested:
                    _finish_job(
                        db,
                        job,
                        status_value="cancelled",
                        result={"completed_assets": done, "failed_assets": failures},
                        error_summary="Cancelled mid-run.",
                    )
                    return job
                db.refresh(domain)
                if not domain.is_active_scan_allowed:
                    _finish_job(
                        db,
                        job,
                        status_value="failed",
                        result={"completed_assets": done, "failed_assets": failures},
                        error_summary="Execution aborted: domain ownership verification revoked mid-run.",
                    )
                    return job
                res = _assess_single_asset(
                    db,
                    domain=domain,
                    asset=asset,
                    http_assessor=assessor,
                    tls_inspector=inspector,
                    http_port=http_port,
                    https_port=https_port,
                    rate_limiter=limiter,
                )
                done += 1
                if res["status"] != "completed":
                    failures += 1
                job.progress_current = done
                job.updated_at = _utcnow()
                db.commit()

            final_status = "completed" if failures == 0 else ("partial" if done > failures else "failed")
            _finish_job(
                db,
                job,
                status_value=final_status,
                result={"completed_assets": done, "failed_assets": failures},
            )
            return job

        if job.job_type == "drift_comparison":
            snaps = db.execute(
                select(Snapshot).where(Snapshot.domain_id == domain.id).order_by(Snapshot.id.desc()).limit(2)
            ).scalars().all()
            if len(snaps) < 2:
                _finish_job(db, job, status_value="completed", result={"events": 0, "note": "Fewer than 2 snapshots available."})
                return job
            target, base = snaps[0], snaps[1]
            diff = compare_snapshots(
                base_snapshot_id=base.id,
                target_snapshot_id=target.id,
                base_scan_id=base.scan_run_id,
                target_scan_id=target.scan_run_id,
                base_is_complete=base.is_complete,
                target_is_complete=target.is_complete,
                base_discovery_status=base.discovery_source_status,
                target_discovery_status=target.discovery_source_status,
                base_assets=_safe_json(base.snapshot_payload_json, {}),
                target_assets=_safe_json(target.snapshot_payload_json, {}),
            )
            job.progress_current = 1
            job.progress_total = 1
            _finish_job(
                db,
                job,
                status_value="completed",
                result={"event_count": len(diff.events), "comparable_for_removals": diff.comparable_for_removals},
            )
            return job

        _finish_job(db, job, status_value="failed", error_summary=f"Unsupported job type: '{job.job_type}'.")
        return job

    except Exception as exc:
        logger.exception("Job execution error", extra={"job_id": job.id, "job_type": job.job_type})
        _retry_or_fail(db, job, f"{type(exc).__name__}: {exc}", retryable=True, base_backoff_seconds=base_backoff_seconds)
        return job
