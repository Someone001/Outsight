"""Projects, domains, DNS TXT ownership verification, and passive discovery endpoints."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.config import Settings, get_settings
from surfaceshift.db.base import get_db
from surfaceshift.db.models import (
    Asset,
    DnsRecord,
    Domain,
    OwnershipVerification,
    Project,
    ScanRun,
    Snapshot,
)
from surfaceshift.engine.discovery.crtsh import CrtShCollector
from surfaceshift.engine.audit import record_audit_event
from surfaceshift.engine.discovery_orchestrator import DiscoveryOrchestrator
from surfaceshift.engine.dns_service import DnsService
from surfaceshift.exceptions import SurfaceShiftError
from surfaceshift.schemas.discovery import (
    AssetSummary,
    DiscoveryRunRequest,
    DiscoveryRunResponse,
    DnsRecordSummary,
    DomainCreate,
    DomainResponse,
    OwnershipChallengeResponse,
    ProjectCreate,
    ProjectResponse,
)
from surfaceshift.security.ownership import (
    build_verification_record_name,
    generate_verification_token,
    verify_dns_txt_ownership,
)
from surfaceshift.security.rate_limiter import RateLimiter
from surfaceshift.security.scope import InvalidDomainError, normalize_root_domain

router = APIRouter(tags=["discovery"])


def get_dns_service(settings: Settings = Depends(get_settings)) -> DnsService:
    return DnsService(
        timeout_seconds=settings.dns_timeout_seconds,
        lifetime_seconds=settings.dns_lifetime_seconds,
        nameservers=settings.dns_nameservers_list or None,
        rate_limiter=RateLimiter(settings.discovery_rate_limit_seconds),
    )


def get_ct_collector(settings: Settings = Depends(get_settings)) -> CrtShCollector:
    return CrtShCollector(
        url_template=settings.ct_source_url,
        timeout_seconds=settings.ct_timeout_seconds,
        max_response_bytes=settings.ct_max_response_bytes,
        max_retries=settings.ct_max_retries,
        retry_backoff_seconds=settings.ct_retry_backoff_seconds,
    )


def _domain_to_response(domain: Domain, latest_ver: OwnershipVerification | None) -> DomainResponse:
    ver_resp = (
        OwnershipChallengeResponse(
            method=latest_ver.method,
            record_name=latest_ver.record_name,
            challenge_token=latest_ver.challenge_token,
            status=latest_ver.status,
            verified_at=latest_ver.verified_at,
            last_checked_at=latest_ver.last_checked_at,
            failure_reason=latest_ver.failure_reason,
        )
        if latest_ver is not None
        else None
    )
    return DomainResponse(
        id=domain.id,
        project_id=domain.project_id,
        root_domain=domain.root_domain,
        scope_notes=domain.scope_notes,
        is_active_scan_allowed=domain.is_active_scan_allowed,
        created_at=domain.created_at,
        verification=ver_resp,
    )


def _latest_verification(db: Session, domain_id: int) -> OwnershipVerification | None:
    return db.execute(
        select(OwnershipVerification)
        .where(OwnershipVerification.domain_id == domain_id)
        .order_by(OwnershipVerification.id.desc())
        .limit(1)
    ).scalar_one_or_none()


@router.post("/projects", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
def create_project(payload: ProjectCreate, db: Session = Depends(get_db)) -> ProjectResponse:
    existing = db.execute(select(Project).where(Project.name == payload.name.strip())).scalar_one_or_none()
    if existing:
        raise SurfaceShiftError(
            f"Project '{payload.name.strip()}' already exists.",
            code="project_exists",
            status_code=status.HTTP_409_CONFLICT,
        )
    project = Project(name=payload.name.strip(), description=payload.description)
    db.add(project)
    db.commit()
    db.refresh(project)
    return ProjectResponse(
        id=project.id,
        name=project.name,
        description=project.description,
        created_at=project.created_at,
    )


@router.get("/projects", response_model=list[ProjectResponse])
def list_projects(db: Session = Depends(get_db)) -> list[ProjectResponse]:
    rows = db.execute(select(Project).order_by(Project.id.asc())).scalars().all()
    return [
        ProjectResponse(
            id=row.id,
            name=row.name,
            description=row.description,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.post("/domains", response_model=DomainResponse, status_code=status.HTTP_201_CREATED)
def register_domain(payload: DomainCreate, db: Session = Depends(get_db)) -> DomainResponse:
    project = db.get(Project, payload.project_id)
    if project is None:
        raise SurfaceShiftError(
            f"Project {payload.project_id} not found.",
            code="project_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    try:
        norm_root = normalize_root_domain(payload.root_domain)
    except InvalidDomainError as exc:
        raise SurfaceShiftError(
            str(exc),
            code="invalid_domain",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        ) from exc

    existing = db.execute(
        select(Domain).where(
            Domain.project_id == payload.project_id,
            Domain.root_domain == norm_root,
        )
    ).scalar_one_or_none()
    if existing:
        raise SurfaceShiftError(
            f"Domain '{norm_root}' is already registered in this project.",
            code="domain_exists",
            status_code=status.HTTP_409_CONFLICT,
        )

    domain = Domain(
        project_id=payload.project_id,
        root_domain=norm_root,
        scope_notes=payload.scope_notes,
        is_active_scan_allowed=False,
    )
    db.add(domain)
    db.flush()

    verification = OwnershipVerification(
        domain_id=domain.id,
        method="dns_txt",
        record_name=build_verification_record_name(norm_root),
        challenge_token=generate_verification_token(),
        status="pending",
    )
    db.add(verification)
    db.commit()
    db.refresh(domain)
    db.refresh(verification)
    return _domain_to_response(domain, verification)


@router.get("/domains", response_model=list[DomainResponse])
def list_domains(db: Session = Depends(get_db)) -> list[DomainResponse]:
    domains = db.execute(select(Domain).order_by(Domain.id.asc())).scalars().all()
    return [_domain_to_response(d, _latest_verification(db, d.id)) for d in domains]


@router.get("/domains/{domain_id}", response_model=DomainResponse)
def get_domain(domain_id: int, db: Session = Depends(get_db)) -> DomainResponse:
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
    return _domain_to_response(domain, _latest_verification(db, domain.id))


@router.post("/domains/{domain_id}/verify", response_model=DomainResponse)
def verify_domain_ownership(
    domain_id: int,
    db: Session = Depends(get_db),
    dns_service: DnsService = Depends(get_dns_service),
) -> DomainResponse:
    """Perform a live DNS TXT lookup to verify ownership. Cannot be bypassed via request body."""
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    verification = _latest_verification(db, domain.id)
    if verification is None:
        raise SurfaceShiftError(
            "No verification challenge found for this domain.",
            code="challenge_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    result = verify_dns_txt_ownership(domain.root_domain, verification.challenge_token, dns_service)
    verification.last_checked_at = result.checked_at
    if result.verified:
        verification.status = "verified"
        verification.verified_at = result.checked_at
        verification.failure_reason = None
        domain.is_active_scan_allowed = True
    else:
        verification.status = "failed"
        verification.failure_reason = result.failure_reason
        domain.is_active_scan_allowed = False

    db.commit()
    db.refresh(domain)
    db.refresh(verification)
    return _domain_to_response(domain, verification)


@router.post("/domains/{domain_id}/verification/regenerate", response_model=DomainResponse)
def regenerate_verification_token(domain_id: int, db: Session = Depends(get_db)) -> DomainResponse:
    """Revoke any previous verification token and issue a fresh cryptographic challenge.

    Preserves the domain, assets, scans, snapshots, observations, and findings.
    Immediately disables active assessments (`is_active_scan_allowed = False`).
    """
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    existing_verifications = db.execute(
        select(OwnershipVerification).where(OwnershipVerification.domain_id == domain.id)
    ).scalars().all()
    for ver in existing_verifications:
        if ver.status != "revoked":
            ver.status = "revoked"
            ver.failure_reason = "Superseded by a newly regenerated verification token."

    new_verification = OwnershipVerification(
        domain_id=domain.id,
        method="dns_txt",
        record_name=build_verification_record_name(domain.root_domain),
        challenge_token=generate_verification_token(),
        status="pending",
    )
    domain.is_active_scan_allowed = False
    db.add(new_verification)
    from surfaceshift.engine.notifications import emit_notification
    emit_notification(
        db,
        event_key=f"ownership_revoked:{domain.id}:{new_verification.id}",
        event_type="ownership_revoked",
        severity="high",
        title=f"Ownership verification reset for {domain.root_domain}",
        message="Previous DNS TXT token was revoked. Active assessments are disabled until re-verification.",
        domain_id=domain.id,
        target_link="/scans",
    )
    db.commit()
    db.refresh(domain)
    db.refresh(new_verification)
    return _domain_to_response(domain, new_verification)


@router.delete("/domains/{domain_id}")
def delete_domain(
    domain_id: int,
    confirm_domain: str = Query(..., description="Exact root domain name to confirm permanent deletion"),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Transactionally delete a domain and all associated records without affecting other domains."""
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    try:
        norm_confirm = normalize_root_domain(confirm_domain)
    except InvalidDomainError as exc:
        raise SurfaceShiftError(
            "Confirmation value must match the exact registered domain name.",
            code="confirmation_mismatch",
            status_code=status.HTTP_400_BAD_REQUEST,
        ) from exc

    if norm_confirm != domain.root_domain:
        raise SurfaceShiftError(
            f"Confirmation mismatch: expected '{domain.root_domain}'.",
            code="confirmation_mismatch",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    root_domain = domain.root_domain
    record_audit_event(
        db,
        event_type="domain_deleted",
        object_type="domain",
        object_id=root_domain,
        result="success",
        summary=f"Deleted domain '{root_domain}' and associated records.",
    )
    db.delete(domain)
    db.commit()
    return {"deleted": True, "domain_id": domain_id, "root_domain": root_domain}


@router.post("/domains/{domain_id}/discover", response_model=DiscoveryRunResponse)
def run_passive_discovery(
    domain_id: int,
    payload: DiscoveryRunRequest,
    db: Session = Depends(get_db),
    ct_collector: CrtShCollector = Depends(get_ct_collector),
    dns_service: DnsService = Depends(get_dns_service),
) -> DiscoveryRunResponse:
    """Run passive CT discovery + optional DNS validation. Never auto-authorises active scans."""
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    now = datetime.now(timezone.utc)
    scan_run = ScanRun(
        domain_id=domain.id,
        trigger_type="manual",
        scan_mode="passive_only",
        status="running",
        config_json=json.dumps({"resolve_dns": payload.resolve_dns, "ct_source": ct_collector.source_name}),
        started_at=now,
    )
    db.add(scan_run)
    db.flush()

    orchestrator = DiscoveryOrchestrator(ct_collector=ct_collector, dns_service=dns_service)
    report = orchestrator.run(domain.root_domain, resolve_dns=payload.resolve_dns)

    assets_payload: dict[str, dict] = {}
    for item in report.assets:
        dns_map: dict[str, list[str]] = {}
        dns_statuses: dict[str, str] = {}
        for r in item.dns_results:
            dns_statuses[r.record_type] = r.status
            if r.status == "ok" and r.values:
                dns_map[r.record_type] = list(r.values)
        assets_payload[item.hostname] = {
            "source": item.source,
            "observation_state": "present" if item.classification == "dns_validated" else (
                "assessment_failed" if item.classification == "failed_lookup" else "unknown"
            ),
            "classification": item.classification,
            "dns": dns_map,
            "dns_statuses": dns_statuses,
            "http": {},
            "tls": None,
        }

    discovery_source_status = "ok" if report.ct_result.succeeded else "failed"
    is_complete = bool(report.ct_result.succeeded and report.status == "completed")
    errors_list = [report.ct_result.error_message] if report.ct_result.error_message else []

    canonical_hostnames = json.dumps(assets_payload, sort_keys=True, separators=(",", ":"))
    snapshot_hash = hashlib.sha256(canonical_hostnames.encode("utf-8")).hexdigest()
    snapshot = Snapshot(
        scan_run_id=scan_run.id,
        domain_id=domain.id,
        snapshot_hash=snapshot_hash,
        asset_count=len(report.assets),
        tool_version="0.1.0",
        scan_started_at=report.started_at,
        scan_finished_at=report.finished_at,
        discovery_source_status=discovery_source_status,
        is_complete=is_complete,
        config_json=json.dumps({"resolve_dns": payload.resolve_dns, "ct_source": ct_collector.source_name}),
        errors_json=json.dumps(errors_list),
        snapshot_payload_json=canonical_hostnames,
    )
    db.add(snapshot)
    db.flush()

    asset_summaries: list[AssetSummary] = []
    dns_validated_count = 0
    unresolved_count = 0
    failed_lookup_count = 0

    for item in report.assets:
        existing_asset = db.execute(
            select(Asset).where(
                Asset.domain_id == domain.id,
                Asset.hostname == item.hostname,
            )
        ).scalar_one_or_none()

        if existing_asset is None:
            asset = Asset(
                domain_id=domain.id,
                hostname=item.hostname,
                asset_type="root_domain" if item.hostname == domain.root_domain else "subdomain",
                source=item.source,
                authorization_state="candidate",  # Never auto-authorised
                lifecycle_state=item.classification,
                first_seen_at=item.discovered_at,
                last_seen_at=item.discovered_at,
            )
            db.add(asset)
            db.flush()
        else:
            asset = existing_asset
            asset.last_seen_at = item.discovered_at
            asset.lifecycle_state = item.classification

        if item.classification == "dns_validated":
            dns_validated_count += 1
        elif item.classification == "unresolved_candidate":
            unresolved_count += 1
        elif item.classification == "failed_lookup":
            failed_lookup_count += 1

        dns_summaries: list[DnsRecordSummary] = []
        for dns_res in item.dns_results:
            if dns_res.status == "ok" and dns_res.values:
                for val in dns_res.values:
                    rec = DnsRecord(
                        snapshot_id=snapshot.id,
                        asset_id=asset.id,
                        record_type=dns_res.record_type,
                        value=val,
                        ttl=dns_res.ttl,
                        resolution_status=dns_res.status,
                        error_detail=None,
                        resolved_at=dns_res.resolved_at,
                    )
                    db.add(rec)
                    dns_summaries.append(
                        DnsRecordSummary(
                            record_type=rec.record_type,
                            value=rec.value,
                            ttl=rec.ttl,
                            resolution_status=rec.resolution_status,
                            error_detail=rec.error_detail,
                            resolved_at=rec.resolved_at,
                        )
                    )
            else:
                rec = DnsRecord(
                    snapshot_id=snapshot.id,
                    asset_id=asset.id,
                    record_type=dns_res.record_type,
                    value="",
                    ttl=dns_res.ttl,
                    resolution_status=dns_res.status,
                    error_detail=dns_res.error_detail,
                    resolved_at=dns_res.resolved_at,
                )
                db.add(rec)
                dns_summaries.append(
                    DnsRecordSummary(
                        record_type=rec.record_type,
                        value=rec.value,
                        ttl=rec.ttl,
                        resolution_status=rec.resolution_status,
                        error_detail=rec.error_detail,
                        resolved_at=rec.resolved_at,
                    )
                )

        asset_summaries.append(
            AssetSummary(
                id=asset.id,
                hostname=asset.hostname,
                source=asset.source,
                authorization_state=asset.authorization_state,
                lifecycle_state=asset.lifecycle_state,
                first_seen_at=asset.first_seen_at,
                last_seen_at=asset.last_seen_at,
                dns_records=dns_summaries,
            )
        )

    scan_run.status = report.status
    scan_run.finished_at = report.finished_at
    scan_run.error_summary = report.ct_result.error_message
    db.commit()

    return DiscoveryRunResponse(
        scan_run_id=scan_run.id,
        snapshot_id=snapshot.id,
        root_domain=domain.root_domain,
        status=report.status,
        ct_source_succeeded=report.ct_result.succeeded,
        ct_source_error=report.ct_result.error_message,
        discovered_count=len(report.assets),
        dns_validated_count=dns_validated_count,
        unresolved_count=unresolved_count,
        failed_lookup_count=failed_lookup_count,
        out_of_scope_count=len(report.out_of_scope),
        notes=report.notes,
        assets=asset_summaries,
        out_of_scope_hostnames=[item.hostname for item in report.out_of_scope],
    )


@router.get("/domains/{domain_id}/assets", response_model=list[AssetSummary])
def list_domain_assets(domain_id: int, db: Session = Depends(get_db)) -> list[AssetSummary]:
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    assets = db.execute(
        select(Asset).where(Asset.domain_id == domain.id).order_by(Asset.hostname.asc())
    ).scalars().all()
    results: list[AssetSummary] = []
    for asset in assets:
        latest_recs = db.execute(
            select(DnsRecord)
            .where(DnsRecord.asset_id == asset.id)
            .order_by(DnsRecord.id.desc())
            .limit(20)
        ).scalars().all()
        results.append(
            AssetSummary(
                id=asset.id,
                hostname=asset.hostname,
                source=asset.source,
                authorization_state=asset.authorization_state,
                lifecycle_state=asset.lifecycle_state,
                first_seen_at=asset.first_seen_at,
                last_seen_at=asset.last_seen_at,
                dns_records=[
                    DnsRecordSummary(
                        record_type=r.record_type,
                        value=r.value,
                        ttl=r.ttl,
                        resolution_status=r.resolution_status,
                        error_detail=r.error_detail,
                        resolved_at=r.resolved_at,
                    )
                    for r in latest_recs
                ],
            )
        )
    return results
