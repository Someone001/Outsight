"""Real database-backed endpoints for Overview, Assets, Scans, Findings, Graph, and Reports."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query, Response, status
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from surfaceshift.db.base import get_db
from surfaceshift.db.models import (
    Asset,
    DnsRecord,
    Domain,
    DriftEvent,
    Evidence,
    Finding,
    HttpObservation,
    Investigation,
    Project,
    ScanRun,
    Snapshot,
    TlsObservation,
)
from surfaceshift.engine.drift_engine import compare_snapshots
from surfaceshift.engine.investigation_engine import build_investigation_candidates
from surfaceshift.exceptions import SurfaceShiftError

router = APIRouter(tags=["dashboard"])


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _csv_safe(value: Any) -> str:
    """Neutralise spreadsheet formula injection characters in CSV exports."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


@router.get("/overview")
def get_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    registered_domains = int(db.execute(select(func.count(Domain.id))).scalar_one())
    verified_domains = int(
        db.execute(select(func.count(Domain.id)).where(Domain.is_active_scan_allowed.is_(True))).scalar_one()
    )
    total_assets = int(db.execute(select(func.count(Asset.id))).scalar_one())
    open_findings = int(
        db.execute(select(func.count(Finding.id)).where(Finding.status == "open")).scalar_one()
    )
    changes_detected = int(db.execute(select(func.count(DriftEvent.id))).scalar_one())

    latest_scan = db.execute(
        select(ScanRun)
        .where(ScanRun.status == "completed")
        .order_by(ScanRun.finished_at.desc(), ScanRun.id.desc())
        .limit(1)
    ).scalar_one_or_none()

    recent_scans = db.execute(
        select(ScanRun).order_by(ScanRun.id.desc()).limit(10)
    ).scalars().all()
    domain_map = {d.id: d.root_domain for d in db.execute(select(Domain)).scalars().all()}

    return {
        "registered_domains": registered_domains,
        "verified_domains": verified_domains,
        "total_assets": total_assets,
        "open_findings": open_findings,
        "changes_detected": changes_detected,
        "latest_completed_scan": (
            {
                "id": latest_scan.id,
                "domain_id": latest_scan.domain_id,
                "root_domain": domain_map.get(latest_scan.domain_id),
                "scan_mode": latest_scan.scan_mode,
                "status": latest_scan.status,
                "finished_at": latest_scan.finished_at.isoformat() if latest_scan.finished_at else None,
            }
            if latest_scan
            else None
        ),
        "recent_scans": [
            {
                "id": s.id,
                "domain_id": s.domain_id,
                "root_domain": domain_map.get(s.domain_id, "unknown"),
                "scan_mode": s.scan_mode,
                "status": s.status,
                "error_summary": s.error_summary,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "finished_at": s.finished_at.isoformat() if s.finished_at else None,
                "created_at": s.created_at.isoformat(),
            }
            for s in recent_scans
        ],
    }


@router.get("/assets")
def list_all_assets(
    domain_id: int | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(Asset).order_by(Asset.last_seen_at.desc(), Asset.hostname.asc())
    if domain_id is not None:
        stmt = stmt.where(Asset.domain_id == domain_id)
    if offset:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)
    assets = db.execute(stmt).scalars().all()
    if not assets:
        return []

    asset_ids = [a.id for a in assets]
    domain_rows = db.execute(select(Domain)).scalars().all()
    domain_map = {d.id: d.root_domain for d in domain_rows}
    domain_verified_map = {d.id: d.is_active_scan_allowed for d in domain_rows}

    # Batch-load related observations in 3 queries instead of 4N queries (eliminates N+1 blowup).
    dns_by_asset: dict[int, list[DnsRecord]] = {}
    for r in db.execute(
        select(DnsRecord).where(DnsRecord.asset_id.in_(asset_ids)).order_by(DnsRecord.id.desc())
    ).scalars().all():
        bucket = dns_by_asset.setdefault(r.asset_id, [])
        if len(bucket) < 30:
            bucket.append(r)

    latest_http_by_asset: dict[tuple[int, str], HttpObservation] = {}
    for o in db.execute(
        select(HttpObservation).where(HttpObservation.asset_id.in_(asset_ids)).order_by(HttpObservation.id.desc())
    ).scalars().all():
        latest_http_by_asset.setdefault((o.asset_id, o.scheme), o)

    latest_tls_by_asset: dict[int, TlsObservation] = {}
    for t in db.execute(
        select(TlsObservation).where(TlsObservation.asset_id.in_(asset_ids)).order_by(TlsObservation.id.desc())
    ).scalars().all():
        latest_tls_by_asset.setdefault(t.asset_id, t)

    results: list[dict[str, Any]] = []
    for asset in assets:
        recs = dns_by_asset.get(asset.id, [])
        ips = sorted({r.value for r in recs if r.record_type in ("A", "AAAA") and r.resolution_status == "ok" and r.value})
        dns_status = (
            "resolved"
            if any(r.resolution_status == "ok" and r.value for r in recs)
            else (
                "failed"
                if any(r.resolution_status in ("timeout", "servfail", "error", "malformed") for r in recs)
                else ("unresolved" if recs else "pending")
            )
        )
        latest_http = latest_http_by_asset.get((asset.id, "http"))
        latest_https = latest_http_by_asset.get((asset.id, "https"))
        latest_tls = latest_tls_by_asset.get(asset.id)

        is_verified = domain_verified_map.get(asset.domain_id, False)
        obs_times = [o.observed_at for o in (latest_http, latest_https, latest_tls) if o is not None]
        last_assessed_at = max(obs_times).isoformat() if obs_times else None
        assessment_errors = [
            f"{label}: {obs.error_detail}"
            for label, obs in (("HTTP", latest_http), ("HTTPS", latest_https), ("TLS", latest_tls))
            if obs is not None and obs.outcome != "ok" and obs.error_detail
        ]
        if not obs_times:
            assessment_state = "not_assessed" if is_verified else "not_authorised"
        else:
            outcomes = {o.outcome for o in (latest_http, latest_https, latest_tls) if o is not None}
            if outcomes == {"ok"}:
                assessment_state = "completed"
            elif "ok" in outcomes:
                assessment_state = "partial"
            else:
                assessment_state = "failed"

        tls_status = None
        if latest_tls is not None:
            if latest_tls.outcome != "ok":
                tls_status = latest_tls.outcome
            elif latest_tls.remaining_days is not None and latest_tls.remaining_days < 0:
                tls_status = "expired"
            elif latest_tls.remaining_days is not None and latest_tls.remaining_days <= 30:
                tls_status = "expiring_soon"
            else:
                tls_status = "valid"

        results.append(
            {
                "id": asset.id,
                "domain_id": asset.domain_id,
                "root_domain": domain_map.get(asset.domain_id, "unknown"),
                "domain_verified": is_verified,
                "hostname": asset.hostname,
                "asset_type": asset.asset_type,
                "source": asset.source,
                "authorization_state": asset.authorization_state,
                "lifecycle_state": asset.lifecycle_state,
                "dns_status": dns_status,
                "ip_addresses": ips,
                "assessment_state": assessment_state,
                "http_status": latest_http.status_code if latest_http and latest_http.outcome == "ok" else (latest_http.outcome if latest_http else None),
                "https_status": latest_https.status_code if latest_https and latest_https.outcome == "ok" else (latest_https.outcome if latest_https else None),
                "tls_status": tls_status,
                "tls_remaining_days": latest_tls.remaining_days if latest_tls else None,
                "last_assessed_at": last_assessed_at,
                "assessment_errors": assessment_errors,
                "first_seen_at": asset.first_seen_at.isoformat(),
                "last_seen_at": asset.last_seen_at.isoformat(),
                "dns_records": [
                    {
                        "record_type": r.record_type,
                        "value": r.value,
                        "ttl": r.ttl,
                        "resolution_status": r.resolution_status,
                        "error_detail": r.error_detail,
                        "resolved_at": r.resolved_at.isoformat(),
                    }
                    for r in recs
                ],
            }
        )
    return results


@router.get("/scans")
def list_all_scans(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    scans = db.execute(select(ScanRun).order_by(ScanRun.id.desc()).limit(100)).scalars().all()
    domain_map = {d.id: d.root_domain for d in db.execute(select(Domain)).scalars().all()}
    return [
        {
            "id": s.id,
            "domain_id": s.domain_id,
            "root_domain": domain_map.get(s.domain_id, "unknown"),
            "trigger_type": s.trigger_type,
            "scan_mode": s.scan_mode,
            "status": s.status,
            "error_summary": s.error_summary,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "finished_at": s.finished_at.isoformat() if s.finished_at else None,
            "created_at": s.created_at.isoformat(),
        }
        for s in scans
    ]


@router.get("/findings")
def list_all_findings(
    domain_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(Finding).order_by(Finding.last_detected_at.desc(), Finding.id.desc())
    if domain_id is not None:
        stmt = stmt.where(Finding.domain_id == domain_id)
    findings = db.execute(stmt).scalars().all()
    asset_map = {a.id: a.hostname for a in db.execute(select(Asset)).scalars().all()}

    results: list[dict[str, Any]] = []
    for f in findings:
        evidence_rows = db.execute(
            select(Evidence).where(Evidence.finding_id == f.id).order_by(Evidence.id.asc())
        ).scalars().all()
        results.append(
            {
                "id": f.id,
                "domain_id": f.domain_id,
                "asset_id": f.asset_id,
                "asset_hostname": asset_map.get(f.asset_id, "unknown"),
                "rule_id": f.rule_id,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "status": f.status,
                "observation_state": f.observation_state,
                "title": f.title,
                "summary": f.summary,
                "potential_impact": f.potential_impact,
                "remediation": f.remediation,
                "resolution_note": f.resolution_note,
                "first_detected_at": f.first_detected_at.isoformat(),
                "last_detected_at": f.last_detected_at.isoformat(),
                "resolved_at": f.resolved_at.isoformat() if f.resolved_at else None,
                "evidence": [
                    {
                        "id": ev.id,
                        "evidence_type": ev.evidence_type,
                        "source": ev.source,
                        "payload": _safe_json(ev.payload_json, {}),
                        "observed_at": ev.observed_at.isoformat(),
                    }
                    for ev in evidence_rows
                ],
            }
        )
    return results


@router.get("/graph")
def get_infrastructure_graph(
    domain_id: int | None = Query(default=None),
    limit: int = Query(default=250, ge=10, le=1000),
    base_snapshot_id: int | None = Query(default=None),
    target_snapshot_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Build an evidence-backed relationship graph strictly from stored DNS records.

    Never invents relationships. Supports historical snapshot comparison highlighting
    and enforces a node cap (`limit`) to prevent frontend freezes.
    """
    domain_stmt = select(Domain)
    if domain_id is not None:
        domain_stmt = domain_stmt.where(Domain.id == domain_id)
    domains = db.execute(domain_stmt).scalars().all()

    base_hosts: set[str] = set()
    base_edges: set[tuple[str, str, str]] = set()
    compare_mode = base_snapshot_id is not None and target_snapshot_id is not None
    if base_snapshot_id is not None:
        base_snap = db.get(Snapshot, base_snapshot_id)
        if base_snap is not None:
            b_assets = _safe_json(base_snap.snapshot_payload_json, {})
            if isinstance(b_assets, dict):
                base_hosts = set(b_assets.keys())
                for h, entry in b_assets.items():
                    dns_map = (entry or {}).get("dns", {}) if isinstance(entry, dict) else {}
                    for rtype, vals in dns_map.items():
                        for v in vals or []:
                            base_edges.add((f"asset:{h}", str(v), rtype.lower()))

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    truncated = False

    def add_node(node_id: str, label: str, node_type: str, metadata: dict[str, Any] | None = None) -> bool:
        nonlocal truncated
        if node_id in nodes:
            return True
        if len(nodes) >= limit:
            truncated = True
            return False
        nodes[node_id] = {
            "id": node_id,
            "label": label,
            "type": node_type,
            "metadata": metadata or {},
        }
        return True

    def add_edge(
        source: str,
        target: str,
        rel_type: str,
        *,
        evidence: dict[str, Any] | None = None,
        drift_state: str = "unchanged",
    ) -> None:
        key = (source, target, rel_type)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append(
                {
                    "id": f"{source}->{rel_type}->{target}",
                    "source": source,
                    "target": target,
                    "type": rel_type,
                    "drift_state": drift_state,
                    "evidence": evidence or {},
                }
            )

    for dom in domains:
        dom_id = f"domain:{dom.root_domain}"
        if not add_node(dom_id, dom.root_domain, "domain", {"verified": dom.is_active_scan_allowed, "drift_state": "unchanged"}):
            break

        assets = db.execute(select(Asset).where(Asset.domain_id == dom.id)).scalars().all()
        root_suffix = f".{dom.root_domain.lower()}"
        for asset in assets:
            asset_id = f"asset:{asset.hostname}"
            is_new = compare_mode and asset.hostname not in base_hosts
            node_type = "domain" if asset.hostname == dom.root_domain else "subdomain"
            if asset.hostname != dom.root_domain:
                if not add_node(
                    asset_id,
                    asset.hostname,
                    node_type,
                    {
                        "source": asset.source,
                        "lifecycle_state": asset.lifecycle_state,
                        "authorization_state": asset.authorization_state,
                        "first_seen_at": asset.first_seen_at.isoformat(),
                        "last_seen_at": asset.last_seen_at.isoformat(),
                        "drift_state": "new" if is_new else "unchanged",
                    },
                ):
                    break
                add_edge(
                    dom_id,
                    asset_id,
                    "subdomain_of",
                    evidence={"source": asset.source, "observed_at": asset.first_seen_at.isoformat()},
                    drift_state="added" if is_new else "unchanged",
                )
            else:
                asset_id = dom_id

            recs = db.execute(
                select(DnsRecord).where(DnsRecord.asset_id == asset.id, DnsRecord.resolution_status == "ok")
            ).scalars().all()
            for r in recs:
                if not r.value:
                    continue
                ev = {
                    "record_type": r.record_type,
                    "value": r.value,
                    "ttl": r.ttl,
                    "resolved_at": r.resolved_at.isoformat(),
                }
                is_added_edge = compare_mode and (f"asset:{asset.hostname}", r.value, r.record_type.lower()) not in base_edges
                edge_state = "added" if is_added_edge else "unchanged"

                if r.record_type == "A":
                    target_id = f"ipv4:{r.value}"
                    if add_node(target_id, r.value, "ipv4", {"record_type": "A", "drift_state": "new" if is_added_edge else "unchanged"}):
                        add_edge(asset_id, target_id, "resolves_a", evidence=ev, drift_state=edge_state)
                elif r.record_type == "AAAA":
                    target_id = f"ipv6:{r.value}"
                    if add_node(target_id, r.value, "ipv6", {"record_type": "AAAA", "drift_state": "new" if is_added_edge else "unchanged"}):
                        add_edge(asset_id, target_id, "resolves_aaaa", evidence=ev, drift_state=edge_state)
                elif r.record_type in ("CNAME", "MX", "NS"):
                    val_host = r.value.split()[-1].lower().rstrip(".")
                    is_external = val_host != dom.root_domain.lower() and not val_host.endswith(root_suffix)
                    t_type = "external_service" if (is_external and r.record_type == "CNAME") else r.record_type.lower()
                    target_id = f"dns:{r.record_type}:{r.value}"
                    if add_node(
                        target_id,
                        r.value,
                        t_type,
                        {"record_type": r.record_type, "external": is_external, "drift_state": "new" if is_added_edge else "unchanged"},
                    ):
                        add_edge(asset_id, target_id, r.record_type.lower(), evidence=ev, drift_state=edge_state)

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "truncated": truncated,
        "limit": limit,
        "compare_mode": compare_mode,
    }


def _collect_domain_investigations(db: Session, dom: Domain) -> list[dict[str, Any]]:
    snaps = db.execute(
        select(Snapshot).where(Snapshot.domain_id == dom.id).order_by(Snapshot.id.asc())
    ).scalars().all()
    snap_dicts = [
        {
            "id": s.id,
            "scan_run_id": s.scan_run_id,
            "created_at": s.created_at,
            "is_complete": s.is_complete,
            "discovery_source_status": s.discovery_source_status,
            "assets": _safe_json(s.snapshot_payload_json, {}),
        }
        for s in snaps
    ]
    return [
        {
            "rule_id": c.rule_id,
            "asset_hostname": c.asset_hostname,
            "observed_condition": c.observed_condition,
            "supporting_evidence": c.supporting_evidence,
            "first_observed": c.first_observed.isoformat(),
            "last_observed": c.last_observed.isoformat(),
            "observation_count": c.observation_count,
            "confidence": c.confidence,
            "suggested_investigation": c.suggested_investigation,
        }
        for c in build_investigation_candidates(root_domain=dom.root_domain, snapshots=snap_dicts)
    ]


@router.get("/domains/{domain_id}/investigations")
def list_domain_investigations(domain_id: int, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    dom = db.get(Domain, domain_id)
    if dom is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
    return _collect_domain_investigations(db, dom)


def _parse_iso_bound(raw: str | None) -> datetime | None:
    if not raw or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise SurfaceShiftError(
            f"Invalid ISO date/timestamp: '{raw}'.",
            code="invalid_date",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        ) from exc


@router.get("/reports/export")
def export_report(
    report_format: str = Query(alias="format", pattern="^(json|csv|pdf)$"),
    domain_id: int | None = Query(default=None),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    base_snapshot_id: int | None = Query(default=None),
    target_snapshot_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> Response:
    """Export real stored records as professional JSON, CSV, or PDF reports."""
    dt_from = _parse_iso_bound(date_from)
    dt_to = _parse_iso_bound(date_to)

    domain_stmt = select(Domain)
    asset_stmt = select(Asset).order_by(Asset.hostname.asc())
    snap_stmt = select(Snapshot).order_by(Snapshot.id.desc())
    finding_stmt = select(Finding).order_by(Finding.id.desc())
    inv_stmt = select(Investigation).order_by(Investigation.id.desc())
    http_stmt = select(HttpObservation).order_by(HttpObservation.id.desc())
    tls_stmt = select(TlsObservation).order_by(TlsObservation.id.desc())
    dns_stmt = select(DnsRecord).order_by(DnsRecord.id.desc())

    if domain_id is not None:
        if db.get(Domain, domain_id) is None:
            raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
        domain_stmt = domain_stmt.where(Domain.id == domain_id)
        asset_stmt = asset_stmt.where(Asset.domain_id == domain_id)
        snap_stmt = snap_stmt.where(Snapshot.domain_id == domain_id)
        finding_stmt = finding_stmt.where(Finding.domain_id == domain_id)
        inv_stmt = inv_stmt.where(Investigation.domain_id == domain_id)

    if dt_from is not None:
        snap_stmt = snap_stmt.where(Snapshot.created_at >= dt_from)
        finding_stmt = finding_stmt.where(Finding.last_detected_at >= dt_from)
        http_stmt = http_stmt.where(HttpObservation.observed_at >= dt_from)
        tls_stmt = tls_stmt.where(TlsObservation.observed_at >= dt_from)
    if dt_to is not None:
        snap_stmt = snap_stmt.where(Snapshot.created_at <= dt_to)
        finding_stmt = finding_stmt.where(Finding.last_detected_at <= dt_to)
        http_stmt = http_stmt.where(HttpObservation.observed_at <= dt_to)
        tls_stmt = tls_stmt.where(TlsObservation.observed_at <= dt_to)

    domains = db.execute(domain_stmt).scalars().all()
    assets = db.execute(asset_stmt).scalars().all()
    asset_ids = {a.id for a in assets}
    asset_map = {a.id: a.hostname for a in assets}
    snapshots = db.execute(snap_stmt).scalars().all()
    findings = db.execute(finding_stmt).scalars().all()
    tracked_investigations = db.execute(inv_stmt).scalars().all()
    projects = db.execute(select(Project)).scalars().all()

    http_obs = [o for o in db.execute(http_stmt.limit(200)).scalars().all() if domain_id is None or o.asset_id in asset_ids]
    tls_obs = [o for o in db.execute(tls_stmt.limit(200)).scalars().all() if domain_id is None or o.asset_id in asset_ids]
    dns_rows = [r for r in db.execute(dns_stmt.limit(300)).scalars().all() if domain_id is None or r.asset_id in asset_ids]

    generated_at = datetime.now(timezone.utc).isoformat()

    warnings: list[str] = []
    if not snapshots:
        warnings.append("No assessment snapshots exist for the selected scope and date range.")
    for s in snapshots:
        if not s.is_complete or s.discovery_source_status != "ok":
            warnings.append(
                f"Snapshot #{s.id} (scan #{s.scan_run_id}) was incomplete or had discovery status '{s.discovery_source_status}'."
            )

    limitations = [
        "Certificate Transparency logs may not contain every subdomain.",
        "Single DNS or HTTP timeouts do not prove a service is absent.",
        "Investigation candidates are not confirmed vulnerabilities or takeover proofs.",
        "Only checks actually executed and recorded in SQLite are represented in this report.",
        "All observations reflect point-in-time records stored locally.",
    ]

    investigations: list[dict[str, Any]] = []
    drift_observations: list[dict[str, Any]] = []

    if base_snapshot_id is not None and target_snapshot_id is not None:
        b = db.get(Snapshot, base_snapshot_id)
        t = db.get(Snapshot, target_snapshot_id)
        if b is not None and t is not None and b.domain_id == t.domain_id:
            cmp = compare_snapshots(
                base_snapshot_id=b.id,
                target_snapshot_id=t.id,
                base_scan_id=b.scan_run_id,
                target_scan_id=t.scan_run_id,
                base_is_complete=b.is_complete,
                target_is_complete=t.is_complete,
                base_discovery_status=b.discovery_source_status,
                target_discovery_status=t.discovery_source_status,
                base_assets=_safe_json(b.snapshot_payload_json, {}),
                target_assets=_safe_json(t.snapshot_payload_json, {}),
            )
            for ev in cmp.events:
                drift_observations.append(
                    {
                        "hostname": ev.hostname,
                        "event_type": ev.event_type,
                        "conclusive": ev.conclusive,
                        "explanation": ev.explanation,
                    }
                )
    else:
        for d in domains:
            investigations.extend(_collect_domain_investigations(db, d))
            dom_snaps = [s for s in sorted(snapshots, key=lambda x: x.id) if s.domain_id == d.id]
            if len(dom_snaps) >= 2:
                b, t = dom_snaps[-2], dom_snaps[-1]
                cmp = compare_snapshots(
                    base_snapshot_id=b.id,
                    target_snapshot_id=t.id,
                    base_scan_id=b.scan_run_id,
                    target_scan_id=t.scan_run_id,
                    base_is_complete=b.is_complete,
                    target_is_complete=t.is_complete,
                    base_discovery_status=b.discovery_source_status,
                    target_discovery_status=t.discovery_source_status,
                    base_assets=_safe_json(b.snapshot_payload_json, {}),
                    target_assets=_safe_json(t.snapshot_payload_json, {}),
                )
                for ev in cmp.events:
                    drift_observations.append(
                        {
                            "hostname": ev.hostname,
                            "event_type": ev.event_type,
                            "conclusive": ev.conclusive,
                            "explanation": ev.explanation,
                        }
                    )

    if report_format == "json":
        payload = {
            "report": "OUTSIGHT Security Exposure Report",
            "generated_at": generated_at,
            "date_range": {"from": date_from, "to": date_to},
            "executive_summary": {
                "projects": len(projects),
                "domains": len(domains),
                "verified_domains": sum(1 for d in domains if d.is_active_scan_allowed),
                "unverified_domains": sum(1 for d in domains if not d.is_active_scan_allowed),
                "assets": len(assets),
                "snapshots": len(snapshots),
                "http_observations": len(http_obs),
                "tls_observations": len(tls_obs),
                "findings": len(findings),
                "tracked_investigations": len(tracked_investigations),
                "investigation_candidates": len(investigations),
                "drift_observations": len(drift_observations),
            },
            "summary": {
                "projects": len(projects),
                "domains": len(domains),
                "assets": len(assets),
                "snapshots": len(snapshots),
                "findings": len(findings),
                "drift_observations": len(drift_observations),
                "investigation_candidates": len(investigations),
            },
            "warnings": warnings,
            "limitations": limitations,
            "domains": [
                {"id": d.id, "root_domain": d.root_domain, "verified": d.is_active_scan_allowed}
                for d in domains
            ],
            "assets": [
                {
                    "id": a.id,
                    "hostname": a.hostname,
                    "source": a.source,
                    "authorization_state": a.authorization_state,
                    "lifecycle_state": a.lifecycle_state,
                    "first_seen_at": a.first_seen_at.isoformat(),
                    "last_seen_at": a.last_seen_at.isoformat(),
                }
                for a in assets
            ],
            "dns_infrastructure": [
                {
                    "hostname": asset_map.get(r.asset_id, "unknown"),
                    "record_type": r.record_type,
                    "value": r.value,
                    "resolution_status": r.resolution_status,
                    "resolved_at": r.resolved_at.isoformat(),
                }
                for r in dns_rows[:150]
            ],
            "http_assessments": [
                {
                    "hostname": asset_map.get(o.asset_id, "unknown"),
                    "scheme": o.scheme,
                    "outcome": o.outcome,
                    "status_code": o.status_code,
                    "response_time_ms": o.response_time_ms,
                    "final_url": o.final_url,
                    "observed_at": o.observed_at.isoformat(),
                }
                for o in http_obs[:100]
            ],
            "tls_observations": [
                {
                    "hostname": asset_map.get(o.asset_id, "unknown"),
                    "outcome": o.outcome,
                    "validation_passed": o.validation_passed,
                    "hostname_verified": o.hostname_verified,
                    "tls_version": o.tls_version,
                    "issuer": o.issuer,
                    "remaining_days": o.remaining_days,
                    "not_after": o.not_after.isoformat() if o.not_after else None,
                    "observed_at": o.observed_at.isoformat(),
                }
                for o in tls_obs[:100]
            ],
            "findings": [
                {
                    "id": f.id,
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "status": f.status,
                    "observation_state": f.observation_state,
                    "title": f.title,
                    "summary": f.summary,
                    "first_detected_at": f.first_detected_at.isoformat(),
                    "last_detected_at": f.last_detected_at.isoformat(),
                }
                for f in findings
            ],
            "investigation_status": [
                {
                    "id": i.id,
                    "title": i.title,
                    "status": i.status,
                    "severity": i.severity,
                    "confidence": i.confidence,
                    "updated_at": i.updated_at.isoformat(),
                }
                for i in tracked_investigations
            ],
            "drift_observations": drift_observations,
            "investigation_candidates": investigations,
        }
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="outsight-report.json"'},
        )

    if report_format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["hostname", "asset_type", "source", "authorization_state", "lifecycle_state", "last_seen_at"])
        for a in assets:
            writer.writerow(
                [
                    _csv_safe(a.hostname),
                    _csv_safe(a.asset_type),
                    _csv_safe(a.source),
                    _csv_safe(a.authorization_state),
                    _csv_safe(a.lifecycle_state),
                    _csv_safe(a.last_seen_at.isoformat()),
                ]
            )
        writer.writerow([])
        writer.writerow(["finding_id", "rule_id", "severity", "status", "title", "last_detected_at"])
        for f in findings:
            writer.writerow(
                [
                    f.id,
                    _csv_safe(f.rule_id),
                    _csv_safe(f.severity),
                    _csv_safe(f.status),
                    _csv_safe(f.title),
                    _csv_safe(f.last_detected_at.isoformat()),
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="outsight-report.csv"'},
        )

    # Professional ReportLab PDF covering all 11 sections
    pdf_buf = io.BytesIO()
    c = canvas.Canvas(pdf_buf, pagesize=letter)
    y = 755

    def _line(text_val: str, font: str = "Helvetica", size: int = 8, indent: int = 55) -> None:
        nonlocal y
        c.setFont(font, size)
        c.drawString(indent, y, text_val[:112])
        y -= 12 if size <= 9 else 16
        if y < 55:
            c.showPage()
            y = 755

    _line("OUTSIGHT — External Attack Surface Security Report", "Helvetica-Bold", 15, 50)
    _line(f"Generated: {generated_at}  |  Date filter: {date_from or 'All'} to {date_to or 'Now'}", "Helvetica", 8, 50)
    y -= 6

    _line("1. Executive Summary", "Helvetica-Bold", 11, 50)
    _line(
        f"Domains: {len(domains)} (Verified: {sum(1 for d in domains if d.is_active_scan_allowed)}, "
        f"Unverified: {sum(1 for d in domains if not d.is_active_scan_allowed)})  |  Assets: {len(assets)}  |  "
        f"Snapshots: {len(snapshots)}  |  Findings: {len(findings)}"
    )
    y -= 4

    _line("2. Domain Overview", "Helvetica-Bold", 11, 50)
    if not domains:
        _line("No domains registered.")
    else:
        for d in domains:
            _line(f"{d.root_domain} — Ownership: {'verified' if d.is_active_scan_allowed else 'unverified'}")
    y -= 4

    _line("3. Asset Inventory", "Helvetica-Bold", 11, 50)
    if not assets:
        _line("No assets discovered.")
    else:
        for a in assets[:35]:
            _line(f"{a.hostname} | {a.lifecycle_state} | {a.source} | {a.authorization_state}")
    y -= 4

    _line("4. DNS Infrastructure", "Helvetica-Bold", 11, 50)
    _line(f"Recorded DNS observations in range: {len(dns_rows)}")
    for r in dns_rows[:20]:
        _line(f"{asset_map.get(r.asset_id, '?')} {r.record_type} -> {r.value or r.resolution_status}")
    y -= 4

    _line("5. HTTP/HTTPS Assessment Results", "Helvetica-Bold", 11, 50)
    if not http_obs:
        _line("No HTTP/HTTPS assessments recorded (untested assets are not reported as offline or secure).")
    else:
        for o in http_obs[:20]:
            _line(f"{asset_map.get(o.asset_id, '?')} {o.scheme.upper()} | {o.outcome} | status={o.status_code} | {o.observed_at.isoformat()}")
    y -= 4

    _line("6. TLS Certificate Observations", "Helvetica-Bold", 11, 50)
    if not tls_obs:
        _line("No TLS inspections recorded.")
    else:
        for o in tls_obs[:20]:
            _line(f"{asset_map.get(o.asset_id, '?')} | valid={o.validation_passed} | {o.tls_version or '-'} | rem={o.remaining_days}d")
    y -= 4

    _line("7. Security Findings", "Helvetica-Bold", 11, 50)
    if not findings:
        _line("No findings recorded.")
    else:
        for f in findings[:25]:
            _line(f"[{f.severity.upper()}/{f.confidence}] {f.title} ({f.status}, {f.observation_state})")
    y -= 4

    _line("8. Investigation Status", "Helvetica-Bold", 11, 50)
    _line(f"Tracked investigations: {len(tracked_investigations)}  |  Rule-based candidates: {len(investigations)}")
    for i in tracked_investigations[:15]:
        _line(f"#{i.id} [{i.status}] {i.title} (severity={i.severity}, confidence={i.confidence})")
    y -= 4

    _line("9. Infrastructure Changes (Drift)", "Helvetica-Bold", 11, 50)
    if not drift_observations:
        _line("No drift observations available.")
    else:
        for d_ev in drift_observations[:20]:
            _line(f"{d_ev['hostname']} | {d_ev['event_type']} | conclusive={d_ev['conclusive']}")
    y -= 4

    _line("10. Evidence & Warnings", "Helvetica-Bold", 11, 50)
    if not warnings:
        _line("No completeness warnings.")
    else:
        for w in warnings[:10]:
            _line(f"- {w}")
    y -= 4

    _line("11. Assessment Limitations", "Helvetica-Bold", 11, 50)
    for lim in limitations:
        _line(f"- {lim}")

    c.save()
    return Response(
        content=pdf_buf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="outsight-report.pdf"'},
    )
