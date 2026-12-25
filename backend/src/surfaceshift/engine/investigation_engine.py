"""Deterministic forgotten-infrastructure investigation engine.

All outputs are investigation candidates for manual review — never automatic
vulnerability declarations or unverified subdomain takeover claims.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from surfaceshift.engine.drift_engine import compare_snapshots

_DEV_LABEL_RE = re.compile(r"^(?:dev|development|dev[-_].+|.+[-_]dev)$")
_STAGING_LABEL_RE = re.compile(r"^(?:staging|stage|uat|preprod|qa|test|staging[-_].+|.+[-_]staging)$")


@dataclass(frozen=True)
class InvestigationCandidate:
    rule_id: str
    asset_hostname: str
    observed_condition: str
    supporting_evidence: dict[str, Any]
    first_observed: datetime
    last_observed: datetime
    observation_count: int
    confidence: str  # low | medium | high
    suggested_investigation: str


def _parse_dt(raw: Any, fallback: datetime) -> datetime:
    if isinstance(raw, datetime):
        return raw
    if isinstance(raw, str):
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return fallback
    return fallback


def build_investigation_candidates(
    *,
    root_domain: str,
    snapshots: list[dict[str, Any]],
) -> list[InvestigationCandidate]:
    """Evaluate deterministic investigation rules over ordered historical snapshots.

    Each snapshot dict expects:
      - id (int)
      - scan_run_id (int)
      - created_at (datetime | str)
      - is_complete (bool)
      - discovery_source_status (str)
      - assets (dict[hostname, payload])
    """
    ordered = sorted(snapshots, key=lambda s: int(s["id"]))
    now = datetime.now(timezone.utc)
    candidates: list[InvestigationCandidate] = []

    if not ordered:
        return candidates

    # Track per-hostname history across snapshots
    seen_times: dict[str, list[datetime]] = {}
    cname_nxdomain_history: dict[str, list[tuple[datetime, list[str]]]] = {}
    unavailable_history: dict[str, list[tuple[datetime, str, str]]] = {}
    latest_tls: dict[str, tuple[datetime, dict[str, Any]]] = {}

    for snap in ordered:
        snap_dt = _parse_dt(snap.get("created_at"), now)
        assets = snap.get("assets") or {}
        if not isinstance(assets, dict):
            continue

        for hostname, data in assets.items():
            if not isinstance(data, dict):
                continue
            seen_times.setdefault(hostname, []).append(snap_dt)

            dns = data.get("dns") or {}
            dns_statuses = data.get("dns_statuses") or {}
            cnames = dns.get("CNAME") or []
            a_status = dns_statuses.get("A")
            aaaa_status = dns_statuses.get("AAAA")
            if cnames and (a_status == "nxdomain" or aaaa_status == "nxdomain"):
                cname_nxdomain_history.setdefault(hostname, []).append((snap_dt, list(cnames)))

            http = data.get("http") or {}
            if isinstance(http, dict):
                for scheme, obs in http.items():
                    if isinstance(obs, dict) and obs.get("outcome") in ("timeout", "connection_error", "dns_error"):
                        unavailable_history.setdefault(hostname, []).append((snap_dt, scheme, str(obs.get("outcome"))))

            tls = data.get("tls")
            if isinstance(tls, dict):
                latest_tls[hostname] = (snap_dt, tls)

    # Rules 1 & 2: Dev-labelled and staging-labelled subdomains
    root_suffix = f".{root_domain.lower()}"
    for hostname, times in sorted(seen_times.items()):
        lower_host = hostname.lower()
        if not lower_host.endswith(root_suffix):
            continue
        sub_part = lower_host[: -len(root_suffix)]
        labels = sub_part.split(".")

        if any(_DEV_LABEL_RE.match(lbl) for lbl in labels):
            candidates.append(
                InvestigationCandidate(
                    rule_id="dev_labelled_subdomain",
                    asset_hostname=hostname,
                    observed_condition="Hostname contains a development-related DNS label.",
                    supporting_evidence={"matched_labels": [l for l in labels if _DEV_LABEL_RE.match(l)]},
                    first_observed=times[0],
                    last_observed=times[-1],
                    observation_count=len(times),
                    confidence="medium",
                    suggested_investigation=(
                        "Confirm whether this development environment is still needed, properly access-controlled, "
                        "and free of production data."
                    ),
                )
            )
        if any(_STAGING_LABEL_RE.match(lbl) for lbl in labels):
            candidates.append(
                InvestigationCandidate(
                    rule_id="staging_labelled_subdomain",
                    asset_hostname=hostname,
                    observed_condition="Hostname contains a staging/test-related DNS label.",
                    supporting_evidence={"matched_labels": [l for l in labels if _STAGING_LABEL_RE.match(l)]},
                    first_observed=times[0],
                    last_observed=times[-1],
                    observation_count=len(times),
                    confidence="medium",
                    suggested_investigation=(
                        "Verify whether this staging/test hostname should remain internet-facing "
                        "and confirm it is actively maintained."
                    ),
                )
            )

    # Rule 3: Repeatedly unavailable services (requires >= 2 observations)
    for hostname, items in sorted(unavailable_history.items()):
        if len(items) >= 2:
            candidates.append(
                InvestigationCandidate(
                    rule_id="repeatedly_unavailable_service",
                    asset_hostname=hostname,
                    observed_condition=f"Service was unavailable across {len(items)} recorded observations.",
                    supporting_evidence={
                        "observations": [
                            {"at": dt.isoformat(), "scheme": scheme, "outcome": outcome}
                            for dt, scheme, outcome in items[-10:]
                        ]
                    },
                    first_observed=items[0][0],
                    last_observed=items[-1][0],
                    observation_count=len(items),
                    confidence="medium",
                    suggested_investigation=(
                        "Check whether the backing service has been retired, relocated, or firewalled. "
                        "Do not assume permanent absence without owner confirmation."
                    ),
                )
            )

    # Rule 4: Potentially dangling CNAME (requires >= 2 NXDOMAIN observations; never claims takeover)
    for hostname, items in sorted(cname_nxdomain_history.items()):
        if len(items) >= 2:
            candidates.append(
                InvestigationCandidate(
                    rule_id="potentially_dangling_cname",
                    asset_hostname=hostname,
                    observed_condition=(
                        f"CNAME record observed alongside NXDOMAIN resolution across {len(items)} snapshots "
                        "(suspicious DNS configuration; not a confirmed subdomain takeover)."
                    ),
                    supporting_evidence={
                        "cname_targets": sorted({target for _, targets in items for target in targets}),
                        "nxdomain_observations": len(items),
                    },
                    first_observed=items[0][0],
                    last_observed=items[-1][0],
                    observation_count=len(items),
                    confidence="medium",
                    suggested_investigation=(
                        "Manually verify whether the CNAME target still belongs to an active resource "
                        "and remove stale DNS records if retired."
                    ),
                )
            )

    # Rule 5: Expiring or expired TLS certificates
    for hostname, (obs_dt, tls) in sorted(latest_tls.items()):
        remaining = tls.get("remaining_days")
        if isinstance(remaining, int) and remaining <= 30:
            candidates.append(
                InvestigationCandidate(
                    rule_id="expiring_tls_certificate",
                    asset_hostname=hostname,
                    observed_condition=(
                        f"TLS certificate expired ({remaining} days remaining)."
                        if remaining < 0
                        else f"TLS certificate expires in {remaining} days."
                    ),
                    supporting_evidence={
                        "remaining_days": remaining,
                        "not_after": tls.get("not_after"),
                        "issuer": tls.get("issuer"),
                    },
                    first_observed=obs_dt,
                    last_observed=obs_dt,
                    observation_count=1,
                    confidence="high",
                    suggested_investigation="Inspect automated certificate renewal configuration or renew the certificate manually.",
                )
            )

    # Rules 6 & 7: Unexpected DNS changes & newly reachable services across latest pair
    if len(ordered) >= 2:
        base, target = ordered[-2], ordered[-1]
        diff = compare_snapshots(
            base_snapshot_id=int(base["id"]),
            target_snapshot_id=int(target["id"]),
            base_scan_id=int(base["scan_run_id"]),
            target_scan_id=int(target["scan_run_id"]),
            base_is_complete=bool(base.get("is_complete", False)),
            target_is_complete=bool(target.get("is_complete", False)),
            base_discovery_status=str(base.get("discovery_source_status", "unknown")),
            target_discovery_status=str(target.get("discovery_source_status", "unknown")),
            base_assets=base.get("assets") or {},
            target_assets=target.get("assets") or {},
        )
        for ev in diff.events:
            if ev.conclusive and ev.category == "dns" and ev.event_type.endswith("_changed"):
                candidates.append(
                    InvestigationCandidate(
                        rule_id="unexpected_dns_change",
                        asset_hostname=ev.hostname,
                        observed_condition=ev.explanation,
                        supporting_evidence={
                            "event_type": ev.event_type,
                            "previous_value": ev.previous_value,
                            "current_value": ev.current_value,
                            "base_scan_id": ev.base_scan_id,
                            "target_scan_id": ev.target_scan_id,
                        },
                        first_observed=ev.detected_at,
                        last_observed=ev.detected_at,
                        observation_count=1,
                        confidence="high",
                        suggested_investigation="Confirm with infrastructure owners that this DNS change was authorised.",
                    )
                )
            elif ev.event_type == "http_became_reachable":
                candidates.append(
                    InvestigationCandidate(
                        rule_id="newly_reachable_service",
                        asset_hostname=ev.hostname,
                        observed_condition=ev.explanation,
                        supporting_evidence={
                            "previous_value": ev.previous_value,
                            "current_value": ev.current_value,
                            "base_scan_id": ev.base_scan_id,
                            "target_scan_id": ev.target_scan_id,
                        },
                        first_observed=ev.detected_at,
                        last_observed=ev.detected_at,
                        observation_count=1,
                        confidence="high",
                        suggested_investigation="Verify that the newly reachable service is intended to be publicly accessible.",
                    )
                )

    return candidates
