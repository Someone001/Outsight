"""Pydantic schemas for historical snapshots and exposure drift comparisons."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel


class SnapshotSummary(BaseModel):
    id: int
    scan_run_id: int
    domain_id: int
    snapshot_hash: str
    asset_count: int
    tool_version: str
    discovery_source_status: str
    is_complete: bool
    scan_started_at: datetime | None
    scan_finished_at: datetime | None
    created_at: datetime


class SnapshotDetail(SnapshotSummary):
    config: dict[str, Any]
    errors: list[str]
    assets: dict[str, dict[str, Any]]


class DriftEventResponse(BaseModel):
    hostname: str
    event_type: str
    category: str
    observation_state: str
    conclusive: bool
    previous_value: Any
    current_value: Any
    base_snapshot_id: int
    target_snapshot_id: int
    base_scan_id: int
    target_scan_id: int
    explanation: str
    detected_at: datetime


class DriftComparisonResponse(BaseModel):
    base_snapshot_id: int
    target_snapshot_id: int
    base_scan_id: int
    target_scan_id: int
    comparable_for_removals: bool
    warnings: list[str]
    events: list[DriftEventResponse]
    compared_at: datetime


class AssetHistoryEntry(BaseModel):
    snapshot_id: int
    scan_run_id: int
    observed_at: datetime
    observation_state: str
    dns: dict[str, list[str]]
    http: dict[str, Any]
    tls: dict[str, Any] | None
