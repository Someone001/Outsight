"""Deterministic historical snapshot comparison and exposure drift engine.

CRITICAL ACCURACY RULES:
- Incomplete scans or failed discovery sources NEVER produce conclusive removal claims.
- DNS timeouts / SERVFAIL are treated as 'assessment_failed' / 'unknown', never removal.
- Temporary HTTP failures are marked inconclusive, never forgotten infrastructure.
- All explanations use deterministic templates grounded strictly in stored observations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

ObservationState = Literal["present", "not_observed", "unknown", "assessment_failed"]

_DNS_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")


@dataclass(frozen=True)
class DriftEventItem:
    hostname: str
    event_type: str
    category: str  # asset | dns | http | tls
    observation_state: ObservationState
    conclusive: bool
    previous_value: Any
    current_value: Any
    base_snapshot_id: int
    target_snapshot_id: int
    base_scan_id: int
    target_scan_id: int
    explanation: str
    detected_at: datetime


@dataclass
class DriftComparisonResult:
    base_snapshot_id: int
    target_snapshot_id: int
    base_scan_id: int
    target_scan_id: int
    comparable_for_removals: bool
    warnings: list[str] = field(default_factory=list)
    events: list[DriftEventItem] = field(default_factory=list)
    compared_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _norm_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted({str(item) for item in value if item is not None and str(item) != ""})


def _make_event(
    *,
    hostname: str,
    event_type: str,
    category: str,
    observation_state: ObservationState,
    conclusive: bool,
    previous_value: Any,
    current_value: Any,
    base_snapshot_id: int,
    target_snapshot_id: int,
    base_scan_id: int,
    target_scan_id: int,
    explanation: str,
    detected_at: datetime,
) -> DriftEventItem:
    return DriftEventItem(
        hostname=hostname,
        event_type=event_type,
        category=category,
        observation_state=observation_state,
        conclusive=conclusive,
        previous_value=previous_value,
        current_value=current_value,
        base_snapshot_id=base_snapshot_id,
        target_snapshot_id=target_snapshot_id,
        base_scan_id=base_scan_id,
        target_scan_id=target_scan_id,
        explanation=explanation,
        detected_at=detected_at,
    )


def _compare_dns(
    hostname: str,
    base_asset: dict[str, Any],
    target_asset: dict[str, Any],
    *,
    ctx: dict[str, Any],
) -> list[DriftEventItem]:
    events: list[DriftEventItem] = []
    base_dns = base_asset.get("dns", {}) or {}
    target_dns = target_asset.get("dns", {}) or {}
    base_statuses = base_asset.get("dns_statuses", {}) or {}
    target_statuses = target_asset.get("dns_statuses", {}) or {}

    for rtype in _DNS_TYPES:
        t_status = target_statuses.get(rtype, "ok")
        b_status = base_statuses.get(rtype, "ok")
        if t_status in ("timeout", "servfail", "error", "malformed"):
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type=f"dns_{rtype.lower()}_lookup_failed",
                    category="dns",
                    observation_state="assessment_failed",
                    conclusive=False,
                    previous_value=_norm_list(base_dns.get(rtype)),
                    current_value={"status": t_status},
                    explanation=(
                        f"DNS {rtype} lookup for {hostname} failed with status '{t_status}' "
                        f"in scan {ctx['target_scan_id']}. No removal claim is made."
                    ),
                    **ctx,
                )
            )
            continue

        if b_status in ("timeout", "servfail", "error", "malformed"):
            continue

        prev_vals = _norm_list(base_dns.get(rtype))
        curr_vals = _norm_list(target_dns.get(rtype))
        if prev_vals != curr_vals:
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type=f"dns_{rtype.lower()}_changed",
                    category="dns",
                    observation_state="present" if curr_vals else "not_observed",
                    conclusive=True,
                    previous_value=prev_vals,
                    current_value=curr_vals,
                    explanation=(
                        f"DNS {rtype} records for {hostname} changed from {prev_vals or 'none'} "
                        f"in scan {ctx['base_scan_id']} to {curr_vals or 'none'} in scan {ctx['target_scan_id']}."
                    ),
                    **ctx,
                )
            )
    return events


def _compare_http(
    hostname: str,
    base_asset: dict[str, Any],
    target_asset: dict[str, Any],
    *,
    ctx: dict[str, Any],
) -> list[DriftEventItem]:
    events: list[DriftEventItem] = []
    base_http = base_asset.get("http", {}) or {}
    target_http = target_asset.get("http", {}) or {}

    for scheme in sorted(set(base_http.keys()) | set(target_http.keys())):
        b = base_http.get(scheme)
        t = target_http.get(scheme)
        if b is None and t is None:
            continue

        b_outcome = (b or {}).get("outcome", "not_observed")
        t_outcome = (t or {}).get("outcome", "not_observed")
        b_ok = b_outcome == "ok"
        t_ok = t_outcome == "ok"

        if not b_ok and t_ok:
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type="http_became_reachable",
                    category="http",
                    observation_state="present",
                    conclusive=True,
                    previous_value={"scheme": scheme, "outcome": b_outcome},
                    current_value={"scheme": scheme, "outcome": t_outcome, "status_code": (t or {}).get("status_code")},
                    explanation=(
                        f"{scheme.upper()} on {hostname} became reachable (status {(t or {}).get('status_code')}) "
                        f"in scan {ctx['target_scan_id']}; previously '{b_outcome}' in scan {ctx['base_scan_id']}."
                    ),
                    **ctx,
                )
            )
            continue

        if b_ok and not t_ok:
            is_temp_failure = t_outcome in ("timeout", "connection_error", "dns_error")
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type="http_became_unavailable",
                    category="http",
                    observation_state="assessment_failed" if is_temp_failure else "not_observed",
                    conclusive=not is_temp_failure,
                    previous_value={"scheme": scheme, "outcome": b_outcome, "status_code": (b or {}).get("status_code")},
                    current_value={"scheme": scheme, "outcome": t_outcome},
                    explanation=(
                        f"{scheme.upper()} on {hostname} changed from reachable in scan {ctx['base_scan_id']} "
                        f"to '{t_outcome}' in scan {ctx['target_scan_id']}."
                        + (" Treated as inconclusive due to transient/network error." if is_temp_failure else "")
                    ),
                    **ctx,
                )
            )
            continue

        if b_ok and t_ok:
            b_status = (b or {}).get("status_code")
            t_status = (t or {}).get("status_code")
            if b_status != t_status:
                events.append(
                    _make_event(
                        hostname=hostname,
                        event_type="http_status_changed",
                        category="http",
                        observation_state="present",
                        conclusive=True,
                        previous_value={"scheme": scheme, "status_code": b_status},
                        current_value={"scheme": scheme, "status_code": t_status},
                        explanation=(
                            f"{scheme.upper()} status code for {hostname} changed from {b_status} "
                            f"(scan {ctx['base_scan_id']}) to {t_status} (scan {ctx['target_scan_id']})."
                        ),
                        **ctx,
                    )
                )

            b_redir = (b or {}).get("final_url")
            t_redir = (t or {}).get("final_url")
            if b_redir != t_redir:
                events.append(
                    _make_event(
                        hostname=hostname,
                        event_type="http_redirect_changed",
                        category="http",
                        observation_state="present",
                        conclusive=True,
                        previous_value={"scheme": scheme, "final_url": b_redir},
                        current_value={"scheme": scheme, "final_url": t_redir},
                        explanation=(
                            f"{scheme.upper()} final destination for {hostname} changed from '{b_redir}' "
                            f"to '{t_redir}' between scans {ctx['base_scan_id']} and {ctx['target_scan_id']}."
                        ),
                        **ctx,
                    )
                )

    return events


def _compare_tls(
    hostname: str,
    base_asset: dict[str, Any],
    target_asset: dict[str, Any],
    *,
    ctx: dict[str, Any],
) -> list[DriftEventItem]:
    events: list[DriftEventItem] = []
    b = base_asset.get("tls")
    t = target_asset.get("tls")
    if not isinstance(b, dict) or not isinstance(t, dict):
        return events

    if t.get("outcome") in ("timeout", "connection_error", "dns_error"):
        return events

    checks: tuple[tuple[str, str, str], ...] = (
        ("sha256_fingerprint", "tls_certificate_changed", "TLS certificate fingerprint"),
        ("issuer", "tls_issuer_changed", "TLS certificate issuer"),
        ("not_after", "tls_expiry_changed", "TLS certificate expiry date"),
        ("validation_passed", "tls_validation_changed", "TLS certificate validation status"),
    )
    for field_name, event_type, label in checks:
        prev_val = b.get(field_name)
        curr_val = t.get(field_name)
        if prev_val != curr_val:
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type=event_type,
                    category="tls",
                    observation_state="present",
                    conclusive=True,
                    previous_value=prev_val,
                    current_value=curr_val,
                    explanation=(
                        f"{label} for {hostname} changed from '{prev_val}' (scan {ctx['base_scan_id']}) "
                        f"to '{curr_val}' (scan {ctx['target_scan_id']})."
                    ),
                    **ctx,
                )
            )
    return events


def compare_snapshots(
    *,
    base_snapshot_id: int,
    target_snapshot_id: int,
    base_scan_id: int,
    target_scan_id: int,
    base_is_complete: bool,
    target_is_complete: bool,
    base_discovery_status: str,
    target_discovery_status: str,
    base_assets: dict[str, dict[str, Any]],
    target_assets: dict[str, dict[str, Any]],
    prior_seen_hostnames: set[str] | None = None,
) -> DriftComparisonResult:
    """Compare two immutable snapshot dicts and return deterministic drift events."""
    now = datetime.now(timezone.utc)
    warnings: list[str] = []
    comparable_for_removals = (
        base_is_complete
        and target_is_complete
        and base_discovery_status == "ok"
        and target_discovery_status == "ok"
    )
    if not comparable_for_removals:
        warnings.append(
            "One or both snapshots are incomplete or had a failed/partial discovery source; "
            "missing assets are NOT reported as conclusive removals."
        )

    ctx = {
        "base_snapshot_id": base_snapshot_id,
        "target_snapshot_id": target_snapshot_id,
        "base_scan_id": base_scan_id,
        "target_scan_id": target_scan_id,
        "detected_at": now,
    }
    prior = prior_seen_hostnames or set()
    events: list[DriftEventItem] = []

    base_hosts = set(base_assets.keys())
    target_hosts = set(target_assets.keys())

    # New or reappearing assets
    for hostname in sorted(target_hosts - base_hosts):
        if hostname in prior:
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type="asset_reappeared",
                    category="asset",
                    observation_state="present",
                    conclusive=True,
                    previous_value="not_observed",
                    current_value="present",
                    explanation=(
                        f"Asset {hostname} reappeared in scan {target_scan_id} after being absent "
                        f"in scan {base_scan_id} (previously observed in earlier history)."
                    ),
                    **ctx,
                )
            )
        else:
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type="asset_added",
                    category="asset",
                    observation_state="present",
                    conclusive=True,
                    previous_value=None,
                    current_value="present",
                    explanation=(
                        f"Asset {hostname} was newly observed in scan {target_scan_id}; "
                        f"it was not present in scan {base_scan_id}."
                    ),
                    **ctx,
                )
            )

    # Removed asset candidates (ONLY conclusive when comparable & complete)
    for hostname in sorted(base_hosts - target_hosts):
        if comparable_for_removals:
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type="asset_removed_candidate",
                    category="asset",
                    observation_state="not_observed",
                    conclusive=True,
                    previous_value="present",
                    current_value="not_observed",
                    explanation=(
                        f"Asset {hostname} was present in complete scan {base_scan_id} and not observed "
                        f"in complete scan {target_scan_id}. Candidate for removal review."
                    ),
                    **ctx,
                )
            )
        else:
            events.append(
                _make_event(
                    hostname=hostname,
                    event_type="asset_not_observed_incomplete",
                    category="asset",
                    observation_state="unknown",
                    conclusive=False,
                    previous_value="present",
                    current_value="unknown",
                    explanation=(
                        f"Asset {hostname} was not observed in scan {target_scan_id}, but the scan or "
                        f"discovery source was incomplete/failed. Not classified as removed."
                    ),
                    **ctx,
                )
            )

    # Per-asset DNS, HTTP, TLS changes
    for hostname in sorted(base_hosts & target_hosts):
        b_asset = base_assets[hostname]
        t_asset = target_assets[hostname]
        events.extend(_compare_dns(hostname, b_asset, t_asset, ctx=ctx))
        events.extend(_compare_http(hostname, b_asset, t_asset, ctx=ctx))
        events.extend(_compare_tls(hostname, b_asset, t_asset, ctx=ctx))

    return DriftComparisonResult(
        base_snapshot_id=base_snapshot_id,
        target_snapshot_id=target_snapshot_id,
        base_scan_id=base_scan_id,
        target_scan_id=target_scan_id,
        comparable_for_removals=comparable_for_removals,
        warnings=warnings,
        events=events,
        compared_at=now,
    )
