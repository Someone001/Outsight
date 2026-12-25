"""FastAPI application factory for SurfaceShift."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from surfaceshift import __version__
from surfaceshift.api.routes.assessment import router as assessment_router
from surfaceshift.api.routes.audit import router as audit_router
from surfaceshift.api.routes.backup import router as backup_router
from surfaceshift.api.routes.dashboard import router as dashboard_router
from surfaceshift.api.routes.domains import router as domains_router
from surfaceshift.api.routes.findings import router as findings_router
from surfaceshift.api.routes.health import router as health_router
from surfaceshift.api.routes.investigations import router as investigations_router
from surfaceshift.api.routes.jobs import router as jobs_router
from surfaceshift.api.routes.notifications import router as notifications_router
from surfaceshift.api.routes.schedules import router as schedules_router
from surfaceshift.api.routes.scope import router as scope_router
from surfaceshift.api.routes.snapshots import router as snapshots_router
from surfaceshift.config import Settings, get_settings
from surfaceshift.db.base import init_db_runtime
from surfaceshift.exceptions import register_exception_handlers
from surfaceshift.logging_config import configure_logging

logger = logging.getLogger("surfaceshift.app")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the SurfaceShift FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(level=cfg.log_level, log_format=cfg.log_format)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        init_db_runtime(cfg)
        logger.info(
            "SurfaceShift API started",
            extra={"environment": cfg.env, "version": __version__},
        )
        yield
        logger.info("SurfaceShift API shutting down")

    app = FastAPI(
        title=cfg.app_name,
        version=__version__,
        description="Local-first External Attack Surface Monitoring and Infrastructure Drift Detection API (Phase 0 Foundation).",
        lifespan=lifespan,
    )

    # Local-development-only CORS (wildcards and non-local origins rejected by Settings)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    register_exception_handlers(app)

    @app.middleware("http")
    async def add_security_headers(request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    app.include_router(health_router, prefix="/api/v1")
    app.include_router(domains_router, prefix="/api/v1")
    app.include_router(snapshots_router, prefix="/api/v1")
    app.include_router(dashboard_router, prefix="/api/v1")
    app.include_router(findings_router, prefix="/api/v1")
    app.include_router(assessment_router, prefix="/api/v1")
    app.include_router(investigations_router, prefix="/api/v1")
    app.include_router(jobs_router, prefix="/api/v1")
    app.include_router(schedules_router, prefix="/api/v1")
    app.include_router(notifications_router, prefix="/api/v1")
    app.include_router(backup_router, prefix="/api/v1")
    app.include_router(scope_router, prefix="/api/v1")
    app.include_router(audit_router, prefix="/api/v1")

    return app


app = create_app()
