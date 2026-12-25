"""Health-check endpoints distinguishing empty DB from failed DB connection."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from surfaceshift import __version__
from surfaceshift.config import Settings, get_settings
from surfaceshift.db.base import get_db
from surfaceshift.schemas.health import DatabaseCounts, DatabaseHealth, HealthResponse

logger = logging.getLogger("surfaceshift.health")
router = APIRouter(prefix="/health", tags=["health"])

_CORE_TABLES = ("projects", "domains", "assets", "scan_runs", "snapshots", "findings")


def inspect_database_health(db: Session) -> DatabaseHealth:
    """Check SQLite reachability, schema presence, and record counts."""
    try:
        db.execute(text("SELECT 1"))
        inspector = inspect(db.get_bind())
        existing_tables = set(inspector.get_table_names())
        missing = [table for table in _CORE_TABLES if table not in existing_tables]
        if missing:
            return DatabaseHealth(
                reachable=True,
                state="schema_missing",
                message=f"Database is reachable but migrations have not been applied (missing: {', '.join(missing)}).",
                counts=None,
            )

        counts = DatabaseCounts(
            projects=int(db.execute(text("SELECT COUNT(*) FROM projects")).scalar_one()),
            domains=int(db.execute(text("SELECT COUNT(*) FROM domains")).scalar_one()),
            assets=int(db.execute(text("SELECT COUNT(*) FROM assets")).scalar_one()),
            scan_runs=int(db.execute(text("SELECT COUNT(*) FROM scan_runs")).scalar_one()),
            snapshots=int(db.execute(text("SELECT COUNT(*) FROM snapshots")).scalar_one()),
            findings=int(db.execute(text("SELECT COUNT(*) FROM findings")).scalar_one()),
        )
        total = (
            counts.projects
            + counts.domains
            + counts.assets
            + counts.scan_runs
            + counts.snapshots
            + counts.findings
        )
        if total == 0:
            return DatabaseHealth(
                reachable=True,
                state="empty",
                message="Database connected successfully. No assessments have been performed yet.",
                counts=counts,
            )
        return DatabaseHealth(
            reachable=True,
            state="populated",
            message="Database connected successfully.",
            counts=counts,
        )
    except SQLAlchemyError as exc:
        logger.error("Database health check failed", extra={"error_type": type(exc).__name__})
        return DatabaseHealth(
            reachable=False,
            state="unavailable",
            message="Failed to connect to the local SQLite database.",
            counts=None,
        )


@router.get("", response_model=HealthResponse, summary="Application and database health")
def get_health(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> HealthResponse:
    db_health = inspect_database_health(db)
    overall = "ok" if db_health.reachable and db_health.state != "schema_missing" else "degraded"
    return HealthResponse(
        service=settings.app_name,
        version=__version__,
        environment=settings.env,
        status=overall,
        database=db_health,
    )


@router.get("/db", response_model=DatabaseHealth, summary="Database connectivity health")
def get_db_health(
    response: Response,
    db: Session = Depends(get_db),
) -> DatabaseHealth:
    db_health = inspect_database_health(db)
    if not db_health.reachable or db_health.state == "schema_missing":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return db_health
