"""Pydantic schemas for projects, domains, ownership verification, and discovery."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = None


class ProjectResponse(BaseModel):
    id: int
    name: str
    description: str | None
    created_at: datetime


class DomainCreate(BaseModel):
    project_id: int
    root_domain: str = Field(min_length=1, max_length=255)
    scope_notes: str | None = None


class OwnershipChallengeResponse(BaseModel):
    method: str
    record_name: str
    challenge_token: str
    status: str
    verified_at: datetime | None
    last_checked_at: datetime | None
    failure_reason: str | None


class DomainResponse(BaseModel):
    id: int
    project_id: int
    root_domain: str
    scope_notes: str | None
    is_active_scan_allowed: bool
    created_at: datetime
    verification: OwnershipChallengeResponse | None = None


class DnsRecordSummary(BaseModel):
    record_type: str
    value: str
    ttl: int | None
    resolution_status: str
    error_detail: str | None
    resolved_at: datetime


class AssetSummary(BaseModel):
    id: int | None = None
    hostname: str
    source: str
    authorization_state: str
    lifecycle_state: str
    first_seen_at: datetime
    last_seen_at: datetime
    dns_records: list[DnsRecordSummary] = Field(default_factory=list)


class DiscoveryRunRequest(BaseModel):
    resolve_dns: bool = True


class DiscoveryRunResponse(BaseModel):
    scan_run_id: int
    snapshot_id: int
    root_domain: str
    status: Literal["completed", "partial", "failed"]
    ct_source_succeeded: bool
    ct_source_error: str | None
    discovered_count: int
    dns_validated_count: int
    unresolved_count: int
    failed_lookup_count: int
    out_of_scope_count: int
    notes: list[str]
    assets: list[AssetSummary]
    out_of_scope_hostnames: list[str]
