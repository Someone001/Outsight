"""Explicit assessment scope management API endpoints."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.db.base import get_db
from surfaceshift.db.models import Domain, ScopeEvent, ScopeRule
from surfaceshift.exceptions import SurfaceShiftError
from surfaceshift.security.scope import InvalidDomainError, is_in_scope, normalize_hostname
from surfaceshift.security.scope_policy import evaluate_asset_scope

router = APIRouter(tags=["scope"])

RuleType = Literal["include_host", "exclude_host", "exclude_cidr"]
ALLOWED_ASSESSMENT_TYPES = frozenset({"http", "https", "tls"})


class ScopeRuleCreate(BaseModel):
    rule_type: RuleType
    pattern: str = Field(min_length=1, max_length=255)
    note: str | None = None
    actor: str = Field(default="local-user", min_length=1, max_length=120)


class PermittedAssessmentsUpdate(BaseModel):
    assessment_types: list[Literal["http", "https", "tls"]]
    actor: str = Field(default="local-user", min_length=1, max_length=120)


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _rule_dict(r: ScopeRule) -> dict[str, Any]:
    return {
        "id": r.id,
        "domain_id": r.domain_id,
        "rule_type": r.rule_type,
        "pattern": r.pattern,
        "note": r.note,
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat(),
    }


@router.get("/domains/{domain_id}/scope")
def get_domain_scope(domain_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    dom = db.get(Domain, domain_id)
    if dom is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
    rules = db.execute(select(ScopeRule).where(ScopeRule.domain_id == dom.id).order_by(ScopeRule.id.asc())).scalars().all()
    events = db.execute(select(ScopeEvent).where(ScopeEvent.domain_id == dom.id).order_by(ScopeEvent.id.desc()).limit(50)).scalars().all()
    return {
        "domain_id": dom.id,
        "root_domain": dom.root_domain,
        "is_active_scan_allowed": dom.is_active_scan_allowed,
        "permitted_assessments": _safe_json(dom.permitted_assessments_json, ["http", "https", "tls"]),
        "rules": [_rule_dict(r) for r in rules],
        "history": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "actor": e.actor,
                "description": e.description,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ],
    }


@router.post("/domains/{domain_id}/scope/rules", status_code=status.HTTP_201_CREATED)
def add_scope_rule(domain_id: int, payload: ScopeRuleCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    dom = db.get(Domain, domain_id)
    if dom is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)

    raw_pat = payload.pattern.strip()
    if payload.rule_type == "exclude_cidr":
        try:
            norm_pat = str(ipaddress.ip_network(raw_pat, strict=False))
        except ValueError as exc:
            raise SurfaceShiftError(f"Invalid IP/CIDR '{raw_pat}'.", code="invalid_cidr", status_code=status.HTTP_422_UNPROCESSABLE_ENTITY) from exc
    else:
        try:
            norm_host = normalize_hostname(raw_pat, allow_wildcard=True)
        except InvalidDomainError as exc:
            raise SurfaceShiftError(str(exc), code="invalid_hostname", status_code=status.HTTP_422_UNPROCESSABLE_ENTITY) from exc
        if not is_in_scope(norm_host, dom.root_domain):
            raise SurfaceShiftError(
                f"Rule pattern '{norm_host}' is outside domain boundary '{dom.root_domain}'.",
                code="out_of_scope",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        norm_pat = f"*.{norm_host}" if raw_pat.startswith("*.") else norm_host

    now = datetime.now(timezone.utc)
    rule = ScopeRule(
        domain_id=dom.id,
        rule_type=payload.rule_type,
        pattern=norm_pat,
        note=payload.note,
        created_by=payload.actor.strip(),
        created_at=now,
    )
    db.add(rule)
    db.add(
        ScopeEvent(
            domain_id=dom.id,
            event_type="rule_added",
            actor=rule.created_by,
            description=f"Added {rule.rule_type} rule: {rule.pattern}",
            created_at=now,
        )
    )
    db.commit()
    db.refresh(rule)
    return _rule_dict(rule)


@router.delete("/domains/{domain_id}/scope/rules/{rule_id}")
def delete_scope_rule(
    domain_id: int,
    rule_id: int,
    actor: str = Query(default="local-user"),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    rule = db.get(ScopeRule, rule_id)
    if rule is None or rule.domain_id != domain_id:
        raise SurfaceShiftError("Scope rule not found.", code="scope_rule_not_found", status_code=status.HTTP_404_NOT_FOUND)
    desc = f"Removed {rule.rule_type} rule: {rule.pattern}"
    db.delete(rule)
    db.add(
        ScopeEvent(
            domain_id=domain_id,
            event_type="rule_removed",
            actor=actor.strip() or "local-user",
            description=desc,
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    return {"deleted": True, "rule_id": rule_id}


@router.put("/domains/{domain_id}/scope/permissions")
def update_permitted_assessments(
    domain_id: int,
    payload: PermittedAssessmentsUpdate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    dom = db.get(Domain, domain_id)
    if dom is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
    unique_types = sorted({t for t in payload.assessment_types if t in ALLOWED_ASSESSMENT_TYPES})
    dom.permitted_assessments_json = json.dumps(unique_types)
    db.add(
        ScopeEvent(
            domain_id=dom.id,
            event_type="permissions_updated",
            actor=payload.actor.strip(),
            description=f"Updated permitted assessments to: {unique_types or 'none'}",
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    return {"domain_id": dom.id, "permitted_assessments": unique_types}


@router.get("/domains/{domain_id}/scope/evaluate")
def evaluate_scope_endpoint(
    domain_id: int,
    hostname: str = Query(...),
    ip: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    dom = db.get(Domain, domain_id)
    if dom is None:
        raise SurfaceShiftError("Domain not found.", code="domain_not_found", status_code=status.HTTP_404_NOT_FOUND)
    rules = db.execute(select(ScopeRule).where(ScopeRule.domain_id == dom.id)).scalars().all()
    decision = evaluate_asset_scope(
        hostname=hostname,
        root_domain=dom.root_domain,
        domain_verified=dom.is_active_scan_allowed,
        rules=[_rule_dict(r) for r in rules],
        resolved_ips=[ip] if ip else None,
    )
    return {"hostname": hostname, "eligible": decision.eligible, "decision": decision.decision, "reason": decision.reason}
