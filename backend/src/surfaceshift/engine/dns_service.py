"""DNS resolution service backed by dnspython with explicit error classification."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal

import dns.exception
import dns.resolver

from surfaceshift.security.rate_limiter import RateLimiter

logger = logging.getLogger("surfaceshift.dns")

ResolutionStatus = Literal[
    "ok",
    "nxdomain",
    "no_answer",
    "servfail",
    "timeout",
    "malformed",
    "error",
]

DEFAULT_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")


@dataclass(frozen=True)
class DnsLookupResult:
    hostname: str
    record_type: str
    status: ResolutionStatus
    values: list[str] = field(default_factory=list)
    ttl: int | None = None
    error_detail: str | None = None
    resolved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _format_rdata(record_type: str, rdata: object) -> str:
    if record_type == "TXT" and hasattr(rdata, "strings"):
        parts = [part.decode("utf-8", errors="replace") for part in getattr(rdata, "strings")]
        return "".join(parts)
    if record_type == "MX" and hasattr(rdata, "exchange") and hasattr(rdata, "preference"):
        exchange = str(getattr(rdata, "exchange")).rstrip(".")
        return f"{getattr(rdata, 'preference')} {exchange}"
    if record_type in ("CNAME", "NS"):
        return str(rdata).rstrip(".")
    return str(rdata).strip()


class DnsService:
    """Resolves DNS records with explicit distinction between NXDOMAIN, SERVFAIL, and timeouts."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 5.0,
        lifetime_seconds: float = 10.0,
        nameservers: list[str] | None = None,
        rate_limiter: RateLimiter | None = None,
        resolver: dns.resolver.Resolver | None = None,
    ) -> None:
        self.rate_limiter = rate_limiter or RateLimiter(0.0)
        if resolver is not None:
            self._resolver = resolver
        else:
            res = dns.resolver.Resolver()
            res.timeout = timeout_seconds
            res.lifetime = lifetime_seconds
            if nameservers:
                res.nameservers = nameservers
            self._resolver = res

    def resolve_record(self, hostname: str, record_type: str) -> DnsLookupResult:
        rtype = record_type.upper()
        self.rate_limiter.wait()
        now = datetime.now(timezone.utc)

        try:
            answer = self._resolver.resolve(hostname, rtype, raise_on_no_answer=True)
            ttl = getattr(answer, "rrset", None).ttl if getattr(answer, "rrset", None) is not None else None
            values = sorted({_format_rdata(rtype, rdata) for rdata in answer})
            if not values:
                return DnsLookupResult(
                    hostname=hostname,
                    record_type=rtype,
                    status="no_answer",
                    ttl=ttl,
                    resolved_at=now,
                )
            return DnsLookupResult(
                hostname=hostname,
                record_type=rtype,
                status="ok",
                values=values,
                ttl=ttl,
                resolved_at=now,
            )
        except dns.resolver.NXDOMAIN:
            return DnsLookupResult(
                hostname=hostname,
                record_type=rtype,
                status="nxdomain",
                error_detail="Domain does not exist (NXDOMAIN).",
                resolved_at=now,
            )
        except dns.resolver.NoAnswer:
            return DnsLookupResult(
                hostname=hostname,
                record_type=rtype,
                status="no_answer",
                error_detail=f"No {rtype} records present.",
                resolved_at=now,
            )
        except dns.resolver.LifetimeTimeout:
            return DnsLookupResult(
                hostname=hostname,
                record_type=rtype,
                status="timeout",
                error_detail="DNS query timed out.",
                resolved_at=now,
            )
        except dns.resolver.NoNameservers as exc:
            detail = str(exc)
            status: ResolutionStatus = "servfail" if "SERVFAIL" in detail.upper() else "error"
            return DnsLookupResult(
                hostname=hostname,
                record_type=rtype,
                status=status,
                error_detail=detail or "All nameservers failed to answer.",
                resolved_at=now,
            )
        except dns.exception.FormError as exc:
            return DnsLookupResult(
                hostname=hostname,
                record_type=rtype,
                status="malformed",
                error_detail=f"Malformed DNS response: {exc}",
                resolved_at=now,
            )
        except dns.exception.DNSException as exc:
            return DnsLookupResult(
                hostname=hostname,
                record_type=rtype,
                status="error",
                error_detail=f"DNS lookup error: {exc}",
                resolved_at=now,
            )

    def resolve_hostname(
        self,
        hostname: str,
        record_types: tuple[str, ...] = DEFAULT_RECORD_TYPES,
    ) -> list[DnsLookupResult]:
        return [self.resolve_record(hostname, rtype) for rtype in record_types]
