"""Health-check response schemas."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class DatabaseCounts(BaseModel):
    projects: int
    domains: int
    assets: int
    scan_runs: int
    snapshots: int
    findings: int


class DatabaseHealth(BaseModel):
    reachable: bool
    state: Literal["empty", "populated", "schema_missing", "unavailable"]
    message: str
    counts: DatabaseCounts | None = None


class HealthResponse(BaseModel):
    service: str
    version: str
    environment: str
    status: Literal["ok", "degraded"]
    database: DatabaseHealth
