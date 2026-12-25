"""Coordinates passive CT discovery, scope checks, and DNS validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal

from surfaceshift.engine.discovery.crtsh import CrtShCollector, CtDiscoveryResult
from surfaceshift.engine.dns_service import DnsLookupResult, DnsService
from surfaceshift.security.scope import is_in_scope, normalize_root_domain

AssetClassification = Literal[
    "discovered_candidate",
    "dns_validated",
    "unresolved_candidate",
    "failed_lookup",
    "out_of_scope",
]

_ROOT_EXTRA_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")
_SUBDOMAIN_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "TXT")


@dataclass
class DiscoveredAssetReport:
    hostname: str
    source: str
    in_scope: bool
    classification: AssetClassification
    authorization_state: str  # always 'candidate' from passive discovery
    dns_results: list[DnsLookupResult] = field(default_factory=list)
    discovered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class DiscoveryRunReport:
    root_domain: str
    ct_result: CtDiscoveryResult
    assets: list[DiscoveredAssetReport] = field(default_factory=list)
    out_of_scope: list[DiscoveredAssetReport] = field(default_factory=list)
    status: Literal["completed", "partial", "failed"] = "completed"
    notes: list[str] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def classify_dns_results(results: list[DnsLookupResult]) -> AssetClassification:
    """Classify an asset based strictly on observed DNS lookup outcomes."""
    if not results:
        return "discovered_candidate"
    if any(r.status == "ok" and r.values for r in results):
        return "dns_validated"
    if any(r.status in ("servfail", "timeout", "malformed", "error") for r in results):
        return "failed_lookup"
    return "unresolved_candidate"


class DiscoveryOrchestrator:
    """Runs passive CT discovery followed by DNS resolution for in-scope candidates."""

    def __init__(
        self,
        *,
        ct_collector: CrtShCollector,
        dns_service: DnsService,
    ) -> None:
        self.ct_collector = ct_collector
        self.dns_service = dns_service

    def run(self, root_domain: str, *, resolve_dns: bool = True) -> DiscoveryRunReport:
        norm_root = normalize_root_domain(root_domain)
        started_at = datetime.now(timezone.utc)
        notes: list[str] = [
            "Certificate Transparency logs may not contain every subdomain; discovery results are not guaranteed exhaustive.",
            "Passive discovery never automatically authorises active scanning.",
        ]

        ct_result = self.ct_collector.discover(norm_root)
        if not ct_result.succeeded:
            notes.append(f"CT source unavailable: {ct_result.error_message}")

        # Always include root domain itself as an in-scope candidate
        candidate_map: dict[str, tuple[str, datetime]] = {
            norm_root: ("root_domain_input", started_at)
        }
        out_of_scope_reports: list[DiscoveredAssetReport] = []

        for item in ct_result.candidates:
            if is_in_scope(item.hostname, norm_root):
                candidate_map.setdefault(item.hostname, (item.source, item.discovered_at))
            else:
                out_of_scope_reports.append(
                    DiscoveredAssetReport(
                        hostname=item.hostname,
                        source=item.source,
                        in_scope=False,
                        classification="out_of_scope",
                        authorization_state="excluded",
                        discovered_at=item.discovered_at,
                    )
                )

        for item in ct_result.out_of_scope_candidates:
            out_of_scope_reports.append(
                DiscoveredAssetReport(
                    hostname=item.hostname,
                    source=item.source,
                    in_scope=False,
                    classification="out_of_scope",
                    authorization_state="excluded",
                    discovered_at=item.discovered_at,
                )
            )

        assets: list[DiscoveredAssetReport] = []
        any_dns_failure = False

        for hostname in sorted(candidate_map):
            source, discovered_at = candidate_map[hostname]
            dns_results: list[DnsLookupResult] = []
            if resolve_dns:
                rtypes = _ROOT_EXTRA_RECORD_TYPES if hostname == norm_root else _SUBDOMAIN_RECORD_TYPES
                dns_results = self.dns_service.resolve_hostname(hostname, rtypes)
                classification = classify_dns_results(dns_results)
                if classification == "failed_lookup":
                    any_dns_failure = True
            else:
                classification = "discovered_candidate"

            assets.append(
                DiscoveredAssetReport(
                    hostname=hostname,
                    source=source,
                    in_scope=True,
                    classification=classification,
                    authorization_state="candidate",
                    dns_results=dns_results,
                    discovered_at=discovered_at,
                )
            )

        if not ct_result.succeeded and not resolve_dns:
            status: Literal["completed", "partial", "failed"] = "failed"
        elif not ct_result.succeeded or any_dns_failure:
            status = "partial"
        else:
            status = "completed"

        return DiscoveryRunReport(
            root_domain=norm_root,
            ct_result=ct_result,
            assets=assets,
            out_of_scope=sorted(out_of_scope_reports, key=lambda x: x.hostname),
            status=status,
            notes=notes,
            started_at=started_at,
            finished_at=datetime.now(timezone.utc),
        )
