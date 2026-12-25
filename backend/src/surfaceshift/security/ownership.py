"""DNS TXT-based domain ownership verification."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from surfaceshift.engine.dns_service import DnsService
from surfaceshift.security.scope import normalize_root_domain

VERIFICATION_RECORD_PREFIX = "_surfaceshift-verify"
TOKEN_PREFIX = "surfaceshift-verification="


def build_verification_record_name(root_domain: str) -> str:
    norm_root = normalize_root_domain(root_domain)
    return f"{VERIFICATION_RECORD_PREFIX}.{norm_root}"


def generate_verification_token() -> str:
    """Generate a cryptographically random DNS TXT verification token."""
    return f"{TOKEN_PREFIX}{secrets.token_urlsafe(32)}"


@dataclass(frozen=True)
class VerificationCheckResult:
    domain: str
    record_name: str
    expected_token: str
    verified: bool
    status: str  # verified | failed
    observed_values: list[str]
    failure_reason: str | None
    checked_at: datetime


def verify_dns_txt_ownership(
    root_domain: str,
    expected_token: str,
    dns_service: DnsService,
) -> VerificationCheckResult:
    """Verify domain ownership by performing a live DNS TXT lookup."""
    norm_root = normalize_root_domain(root_domain)
    record_name = build_verification_record_name(norm_root)
    checked_at = datetime.now(timezone.utc)

    result = dns_service.resolve_record(record_name, "TXT")
    if result.status != "ok":
        return VerificationCheckResult(
            domain=norm_root,
            record_name=record_name,
            expected_token=expected_token,
            verified=False,
            status="failed",
            observed_values=[],
            failure_reason=result.error_detail or f"TXT lookup status: {result.status}",
            checked_at=checked_at,
        )

    matched = any(value.strip() == expected_token.strip() for value in result.values)
    if matched:
        return VerificationCheckResult(
            domain=norm_root,
            record_name=record_name,
            expected_token=expected_token,
            verified=True,
            status="verified",
            observed_values=result.values,
            failure_reason=None,
            checked_at=checked_at,
        )

    return VerificationCheckResult(
        domain=norm_root,
        record_name=record_name,
        expected_token=expected_token,
        verified=False,
        status="failed",
        observed_values=result.values,
        failure_reason="Expected verification token was not found in published TXT records.",
        checked_at=checked_at,
    )
