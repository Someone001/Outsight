"""Standalone CLI for SurfaceShift discovery and ownership verification."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from surfaceshift.config import get_settings
from surfaceshift.engine.discovery.crtsh import CrtShCollector
from surfaceshift.engine.discovery_orchestrator import DiscoveryOrchestrator
from surfaceshift.engine.dns_service import DnsService
from surfaceshift.security.ownership import (
    build_verification_record_name,
    generate_verification_token,
    verify_dns_txt_ownership,
)
from surfaceshift.security.rate_limiter import RateLimiter
from surfaceshift.security.scope import InvalidDomainError, normalize_root_domain


def _serialize_report(report: Any) -> dict[str, Any]:
    return {
        "root_domain": report.root_domain,
        "status": report.status,
        "started_at": report.started_at.isoformat(),
        "finished_at": report.finished_at.isoformat(),
        "ct_source": {
            "name": report.ct_result.source,
            "succeeded": report.ct_result.succeeded,
            "raw_record_count": report.ct_result.raw_record_count,
            "invalid_entries_count": report.ct_result.invalid_entries_count,
            "error_message": report.ct_result.error_message,
        },
        "summary": {
            "in_scope_total": len(report.assets),
            "dns_validated": sum(1 for a in report.assets if a.classification == "dns_validated"),
            "unresolved_candidate": sum(1 for a in report.assets if a.classification == "unresolved_candidate"),
            "failed_lookup": sum(1 for a in report.assets if a.classification == "failed_lookup"),
            "discovered_candidate": sum(1 for a in report.assets if a.classification == "discovered_candidate"),
            "out_of_scope": len(report.out_of_scope),
        },
        "notes": report.notes,
        "assets": [
            {
                "hostname": a.hostname,
                "source": a.source,
                "in_scope": a.in_scope,
                "classification": a.classification,
                "authorization_state": a.authorization_state,
                "discovered_at": a.discovered_at.isoformat(),
                "dns_records": [
                    {
                        "record_type": r.record_type,
                        "status": r.status,
                        "values": r.values,
                        "ttl": r.ttl,
                        "error_detail": r.error_detail,
                        "resolved_at": r.resolved_at.isoformat(),
                    }
                    for r in a.dns_results
                ],
            }
            for a in report.assets
        ],
        "out_of_scope": [
            {
                "hostname": o.hostname,
                "source": o.source,
                "classification": o.classification,
            }
            for o in report.out_of_scope
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="surfaceshift",
        description="SurfaceShift — real passive asset discovery and ownership verification CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    discover_cmd = sub.add_parser("discover", help="Run passive CT discovery and DNS resolution for a domain.")
    discover_cmd.add_argument("domain", help="Target root domain (e.g. your-domain.org)")
    discover_cmd.add_argument("--no-dns", action="store_true", help="Skip DNS resolution step")
    discover_cmd.add_argument("--ct-url", default=None, help="Override CT JSON URL template ({domain})")

    challenge_cmd = sub.add_parser("challenge", help="Generate a DNS TXT ownership verification challenge.")
    challenge_cmd.add_argument("domain", help="Target root domain")

    verify_cmd = sub.add_parser("verify", help="Verify DNS TXT ownership challenge against live DNS.")
    verify_cmd.add_argument("domain", help="Target root domain")
    verify_cmd.add_argument("token", help="Expected TXT verification token")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = get_settings()

    try:
        root_domain = normalize_root_domain(args.domain)
    except InvalidDomainError as exc:
        print(json.dumps({"error": "invalid_domain", "message": str(exc)}, indent=2), file=sys.stderr)
        return 2

    if args.command == "challenge":
        token = generate_verification_token()
        print(
            json.dumps(
                {
                    "domain": root_domain,
                    "record_name": build_verification_record_name(root_domain),
                    "record_type": "TXT",
                    "expected_value": token,
                },
                indent=2,
            )
        )
        return 0

    dns_service = DnsService(
        timeout_seconds=settings.dns_timeout_seconds,
        lifetime_seconds=settings.dns_lifetime_seconds,
        nameservers=settings.dns_nameservers_list or None,
        rate_limiter=RateLimiter(settings.discovery_rate_limit_seconds),
    )

    if args.command == "verify":
        result = verify_dns_txt_ownership(root_domain, args.token, dns_service)
        print(
            json.dumps(
                {
                    "domain": result.domain,
                    "record_name": result.record_name,
                    "verified": result.verified,
                    "status": result.status,
                    "observed_values": result.observed_values,
                    "failure_reason": result.failure_reason,
                    "checked_at": result.checked_at.isoformat(),
                },
                indent=2,
            )
        )
        return 0 if result.verified else 1

    ct_collector = CrtShCollector(
        url_template=args.ct_url or settings.ct_source_url,
        timeout_seconds=settings.ct_timeout_seconds,
        max_response_bytes=settings.ct_max_response_bytes,
        max_retries=settings.ct_max_retries,
        retry_backoff_seconds=settings.ct_retry_backoff_seconds,
    )
    orchestrator = DiscoveryOrchestrator(ct_collector=ct_collector, dns_service=dns_service)
    report = orchestrator.run(root_domain, resolve_dns=not args.no_dns)
    print(json.dumps(_serialize_report(report), indent=2))
    return 0 if report.status in ("completed", "partial") else 1


if __name__ == "__main__":
    raise SystemExit(main())
