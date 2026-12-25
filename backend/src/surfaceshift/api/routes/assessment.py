"""Active HTTP, HTTPS, and TLS exposure assessment endpoints.

Strictly gated on:
1. Verified root domain ownership (`domain.is_active_scan_allowed == True`).
2. Label-boundary scope validation (`is_in_scope(asset.hostname, domain.root_domain)`).
3. SSRF/DNS-rebinding/redirect protection inside existing `HttpAssessor` and `TlsInspector`.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.config import Settings, get_settings
from surfaceshift.db.base import get_db
from surfaceshift.db.models import (
    Asset,
    Domain,
    Evidence,
    Finding,
    FindingEvent,
    HttpObservation,
    ScanRun,
    ScopeRule,
    Snapshot,
    TlsObservation,
)
from surfaceshift.engine.finding_rules import FindingRecord, evaluate_http_findings, evaluate_tls_findings
from surfaceshift.engine.http_assessor import HttpAssessmentResult, HttpAssessor
from surfaceshift.engine.tls_inspector import TlsInspectionResult, TlsInspector
from surfaceshift.exceptions import SurfaceShiftError
from surfaceshift.security.rate_limiter import RateLimiter
from surfaceshift.security.scope import is_in_scope
from surfaceshift.security.scope_policy import evaluate_asset_scope

router = APIRouter(tags=["assessment"])

_MAX_ASSETS_PER_DOMAIN_ASSESS = 25


class AssessRequest(BaseModel):
    http_port: int = Field(default=80, ge=1, le=65535)
    https_port: int = Field(default=443, ge=1, le=65535)


def get_http_assessor(settings: Settings = Depends(get_settings)) -> HttpAssessor:
    return HttpAssessor(
        timeout_seconds=min(settings.dns_lifetime_seconds, 10.0),
        max_redirects=5,
        max_response_bytes=1024 * 1024,
    )


def get_tls_inspector(settings: Settings = Depends(get_settings)) -> TlsInspector:
    return TlsInspector(
        timeout_seconds=min(settings.dns_lifetime_seconds, 10.0),
    )


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _serialize_http_obs(obs: HttpObservation) -> dict[str, Any]:
    return {
        "id": obs.id,
        "snapshot_id": obs.snapshot_id,
        "scheme": obs.scheme,
        "port": obs.port,
        "target_ip": obs.target_ip,
        "outcome": obs.outcome,
        "status_code": obs.status_code,
        "final_url": obs.final_url,
        "response_time_ms": obs.response_time_ms,
        "redirect_chain": _safe_json(obs.redirect_chain_json, []),
        "headers": _safe_json(obs.headers_json, {}),
        "security_headers": _safe_json(obs.security_headers_json, {}),
        "error_detail": obs.error_detail,
        "observed_at": obs.observed_at.isoformat(),
    }


def _serialize_tls_obs(obs: TlsObservation) -> dict[str, Any]:
    return {
        "id": obs.id,
        "snapshot_id": obs.snapshot_id,
        "port": obs.port,
        "target_ip": obs.target_ip,
        "outcome": obs.outcome,
        "validation_passed": obs.validation_passed,
        "hostname_verified": obs.hostname_verified,
        "tls_version": obs.tls_version,
        "subject": obs.subject,
        "issuer": obs.issuer,
        "not_before": obs.not_before.isoformat() if obs.not_before else None,
        "not_after": obs.not_after.isoformat() if obs.not_after else None,
        "remaining_days": obs.remaining_days,
        "subject_alternative_names": _safe_json(obs.san_json, []),
        "sha256_fingerprint": obs.sha256_fingerprint,
        "is_self_signed": obs.is_self_signed,
        "error_detail": obs.error_detail,
        "observed_at": obs.observed_at.isoformat(),
    }


def _persist_finding(
    db: Session,
    *,
    domain_id: int,
    asset_id: int,
    snapshot_id: int,
    rec: FindingRecord,
    source: str,
) -> None:
    existing = db.execute(
        select(Finding).where(
            Finding.domain_id == domain_id,
            Finding.asset_id == asset_id,
            Finding.rule_id == rec.finding_type,
        )
    ).scalar_one_or_none()
    if existing is None:
        finding = Finding(
            domain_id=domain_id,
            asset_id=asset_id,
            snapshot_id=snapshot_id,
            rule_id=rec.finding_type,
            category=rec.category,
            severity=rec.severity,
            confidence=rec.confidence,
            status="open",
            observation_state=rec.observation_status,
            title=rec.title,
            summary=rec.explanation,
            potential_impact=rec.explanation,
            remediation=rec.recommendation,
            first_detected_at=rec.first_observed,
            last_detected_at=rec.last_observed,
        )
        db.add(finding)
        db.flush()
        db.add(
            FindingEvent(
                finding_id=finding.id,
                event_type="detected",
                previous_status=None,
                new_status="open",
                description=f"Finding detected via {source} (severity={rec.severity}, confidence={rec.confidence}).",
                created_at=rec.last_observed,
            )
        )
    else:
        finding = existing
        finding.snapshot_id = snapshot_id
        finding.last_detected_at = rec.last_observed
        finding.observation_state = rec.observation_status
        finding.confidence = rec.confidence
        db.add(
            FindingEvent(
                finding_id=finding.id,
                event_type="reobserved",
                previous_status=finding.status,
                new_status=finding.status,
                description=f"Re-observed via {source}.",
                created_at=rec.last_observed,
            )
        )

    db.add(
        Evidence(
            finding_id=finding.id,
            evidence_type=rec.category,
            source=source,
            payload_json=json.dumps(rec.evidence, default=str),
            observed_at=rec.last_observed,
        )
    )


def _assess_single_asset(
    db: Session,
    *,
    domain: Domain,
    asset: Asset,
    http_assessor: HttpAssessor,
    tls_inspector: TlsInspector,
    http_port: int,
    https_port: int,
    rate_limiter: RateLimiter,
) -> dict[str, Any]:
    if not domain.is_active_scan_allowed:
        raise SurfaceShiftError(
            "Domain ownership must be verified via DNS TXT before active assessment is permitted.",
            code="ownership_not_verified",
            status_code=status.HTTP_403_FORBIDDEN,
        )
    if not is_in_scope(asset.hostname, domain.root_domain):
        raise SurfaceShiftError(
            f"Asset '{asset.hostname}' is outside verified scope '{domain.root_domain}'.",
            code="out_of_scope",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    scope_rules = db.execute(select(ScopeRule).where(ScopeRule.domain_id == domain.id)).scalars().all()
    decision = evaluate_asset_scope(
        hostname=asset.hostname,
        root_domain=domain.root_domain,
        domain_verified=domain.is_active_scan_allowed,
        rules=[{"rule_type": r.rule_type, "pattern": r.pattern} for r in scope_rules],
    )
    if not decision.eligible:
        raise SurfaceShiftError(
            decision.reason,
            code="scope_excluded" if decision.decision == "excluded" else decision.decision,
            status_code=status.HTTP_403_FORBIDDEN,
        )

    started_at = datetime.now(timezone.utc)
    scan_run = ScanRun(
        domain_id=domain.id,
        trigger_type="manual",
        scan_mode="active_assessment",
        status="running",
        config_json=json.dumps({"asset": asset.hostname, "http_port": http_port, "https_port": https_port}),
        started_at=started_at,
    )
    db.add(scan_run)
    db.flush()

    rate_limiter.wait()
    http_res: HttpAssessmentResult = http_assessor.assess(
        asset.hostname, domain.root_domain, scheme="http", port=http_port
    )
    rate_limiter.wait()
    https_res: HttpAssessmentResult = http_assessor.assess(
        asset.hostname, domain.root_domain, scheme="https", port=https_port
    )
    rate_limiter.wait()
    tls_res: TlsInspectionResult = tls_inspector.inspect(
        asset.hostname, domain.root_domain, port=https_port
    )

    # Build immutable snapshot preserving prior asset DNS state (marked incomplete for removals
    # because a single-asset active assessment does not perform full CT discovery).
    prior_snap = db.execute(
        select(Snapshot)
        .where(Snapshot.domain_id == domain.id)
        .order_by(Snapshot.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    base_assets: dict[str, dict[str, Any]] = {}
    if prior_snap is not None:
        loaded = _safe_json(prior_snap.snapshot_payload_json, {})
        if isinstance(loaded, dict):
            base_assets = {k: dict(v) for k, v in loaded.items() if isinstance(v, dict)}

    asset_entry = dict(base_assets.get(asset.hostname, {"dns": {}, "dns_statuses": {}}))
    asset_entry["http"] = {
        "http": {
            "outcome": http_res.outcome,
            "status_code": http_res.status_code,
            "final_url": http_res.final_url,
            "response_time_ms": http_res.response_time_ms,
            "error_detail": http_res.error_detail,
        },
        "https": {
            "outcome": https_res.outcome,
            "status_code": https_res.status_code,
            "final_url": https_res.final_url,
            "response_time_ms": https_res.response_time_ms,
            "error_detail": https_res.error_detail,
        },
    }
    asset_entry["tls"] = {
        "outcome": tls_res.outcome,
        "validation_passed": tls_res.validation_passed,
        "hostname_verified": tls_res.hostname_verified,
        "tls_version": tls_res.tls_version,
        "subject": tls_res.subject,
        "issuer": tls_res.issuer,
        "not_after": tls_res.not_after.isoformat() if tls_res.not_after else None,
        "remaining_days": tls_res.remaining_days,
        "sha256_fingerprint": tls_res.sha256_fingerprint,
        "error_detail": tls_res.error_detail,
    }
    base_assets[asset.hostname] = asset_entry

    errors: list[str] = []
    for label, res in (("HTTP", http_res), ("HTTPS", https_res), ("TLS", tls_res)):
        if res.outcome != "ok" and res.error_detail:
            errors.append(f"{label}: {res.error_detail}")

    outcomes = {http_res.outcome, https_res.outcome, tls_res.outcome}
    if outcomes == {"ok"}:
        run_status = "completed"
    elif "ok" in outcomes:
        run_status = "partial"
    else:
        run_status = "failed"

    canonical = json.dumps(base_assets, sort_keys=True, separators=(",", ":"))
    snapshot = Snapshot(
        scan_run_id=scan_run.id,
        domain_id=domain.id,
        snapshot_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        asset_count=len(base_assets),
        tool_version="0.1.0",
        scan_started_at=started_at,
        scan_finished_at=datetime.now(timezone.utc),
        discovery_source_status="not_run",
        is_complete=False,  # Active single-asset assessment never claims full discovery completeness
        config_json=json.dumps({"asset": asset.hostname, "http_port": http_port, "https_port": https_port}),
        errors_json=json.dumps(errors),
        snapshot_payload_json=canonical,
    )
    db.add(snapshot)
    db.flush()

    http_rows: list[HttpObservation] = []
    for res in (http_res, https_res):
        row = HttpObservation(
            snapshot_id=snapshot.id,
            asset_id=asset.id,
            scheme=res.scheme,
            port=res.port,
            target_ip=res.target_ip,
            outcome=res.outcome,
            status_code=res.status_code,
            final_url=res.final_url,
            response_time_ms=res.response_time_ms,
            redirect_chain_json=json.dumps([asdict(h) for h in res.redirect_chain]),
            headers_json=json.dumps(res.headers),
            security_headers_json=json.dumps(res.security_headers),
            error_detail=res.error_detail,
            observed_at=res.observed_at,
        )
        db.add(row)
        http_rows.append(row)

    tls_row = TlsObservation(
        snapshot_id=snapshot.id,
        asset_id=asset.id,
        port=tls_res.port,
        target_ip=tls_res.target_ip,
        outcome=tls_res.outcome,
        validation_passed=tls_res.validation_passed,
        hostname_verified=tls_res.hostname_verified,
        tls_version=tls_res.tls_version,
        subject=tls_res.subject,
        issuer=tls_res.issuer,
        not_before=tls_res.not_before,
        not_after=tls_res.not_after,
        remaining_days=tls_res.remaining_days,
        san_json=json.dumps(tls_res.subject_alternative_names),
        sha256_fingerprint=tls_res.sha256_fingerprint,
        is_self_signed=tls_res.is_self_signed,
        error_detail=tls_res.error_detail,
        observed_at=tls_res.observed_at,
    )
    db.add(tls_row)
    db.flush()

    findings_created = 0
    for rec in evaluate_http_findings(http_res):
        _persist_finding(db, domain_id=domain.id, asset_id=asset.id, snapshot_id=snapshot.id, rec=rec, source="http_assessor")
        findings_created += 1
    for rec in evaluate_http_findings(https_res):
        _persist_finding(db, domain_id=domain.id, asset_id=asset.id, snapshot_id=snapshot.id, rec=rec, source="http_assessor")
        findings_created += 1
    for rec in evaluate_tls_findings(tls_res):
        _persist_finding(db, domain_id=domain.id, asset_id=asset.id, snapshot_id=snapshot.id, rec=rec, source="tls_inspector")
        findings_created += 1

    scan_run.status = run_status
    scan_run.finished_at = datetime.now(timezone.utc)
    scan_run.error_summary = "; ".join(errors) if errors else None
    db.commit()

    return {
        "scan_run_id": scan_run.id,
        "snapshot_id": snapshot.id,
        "asset_id": asset.id,
        "hostname": asset.hostname,
        "status": run_status,
        "findings_evaluated": findings_created,
        "errors": errors,
        "http": _serialize_http_obs(http_rows[0]),
        "https": _serialize_http_obs(http_rows[1]),
        "tls": _serialize_tls_obs(tls_row),
    }


@router.post("/assets/{asset_id}/assess")
def assess_asset(
    asset_id: int,
    payload: AssessRequest | None = None,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    http_assessor: HttpAssessor = Depends(get_http_assessor),
    tls_inspector: TlsInspector = Depends(get_tls_inspector),
) -> dict[str, Any]:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise SurfaceShiftError("Asset not found.", code="asset_not_found", status_code=status.HTTP_404_NOT_FOUND)
    domain = db.get(Domain, asset.domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    req = payload or AssessRequest()
    return _assess_single_asset(
        db,
        domain=domain,
        asset=asset,
        http_assessor=http_assessor,
        tls_inspector=tls_inspector,
        http_port=req.http_port,
        https_port=req.https_port,
        rate_limiter=RateLimiter(settings.discovery_rate_limit_seconds),
    )


@router.post("/domains/{domain_id}/assess")
def assess_domain_assets(
    domain_id: int,
    payload: AssessRequest | None = None,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    http_assessor: HttpAssessor = Depends(get_http_assessor),
    tls_inspector: TlsInspector = Depends(get_tls_inspector),
) -> dict[str, Any]:
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
    if not domain.is_active_scan_allowed:
        raise SurfaceShiftError(
            "Domain ownership must be verified via DNS TXT before active assessment is permitted.",
            code="ownership_not_verified",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    assets = db.execute(
        select(Asset).where(Asset.domain_id == domain.id).order_by(Asset.hostname.asc()).limit(_MAX_ASSETS_PER_DOMAIN_ASSESS)
    ).scalars().all()
    eligible = [a for a in assets if is_in_scope(a.hostname, domain.root_domain)]
    req = payload or AssessRequest()
    limiter = RateLimiter(settings.discovery_rate_limit_seconds)
    results = [
        _assess_single_asset(
            db,
            domain=domain,
            asset=a,
            http_assessor=http_assessor,
            tls_inspector=tls_inspector,
            http_port=req.http_port,
            https_port=req.https_port,
            rate_limiter=limiter,
        )
        for a in eligible
    ]
    return {"domain_id": domain.id, "assessed_count": len(results), "results": results}


@router.get("/assets/{asset_id}/observations")
def get_asset_observations(asset_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise SurfaceShiftError("Asset not found.", code="asset_not_found", status_code=status.HTTP_404_NOT_FOUND)

    http_rows = db.execute(
        select(HttpObservation).where(HttpObservation.asset_id == asset.id).order_by(HttpObservation.id.desc()).limit(20)
    ).scalars().all()
    tls_rows = db.execute(
        select(TlsObservation).where(TlsObservation.asset_id == asset.id).order_by(TlsObservation.id.desc()).limit(20)
    ).scalars().all()
    return {
        "asset_id": asset.id,
        "hostname": asset.hostname,
        "http_observations": [_serialize_http_obs(r) for r in http_rows],
        "tls_observations": [_serialize_tls_obs(r) for r in tls_rows],
    }
