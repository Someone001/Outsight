"""Real HTTP/HTTPS exposure assessment with SSRF/redirect/proxy protections."""

from __future__ import annotations

import ipaddress
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin

import httpx

from surfaceshift.security.net_guard import (
    NetworkGuardError,
    is_ip_allowed,
    resolve_and_validate,
    validate_redirect_url,
)

SECURITY_HEADERS: tuple[str, ...] = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

RELEVANT_HEADERS: tuple[str, ...] = SECURITY_HEADERS + (
    "server",
    "x-frame-options",
    "content-type",
    "location",
)


@dataclass(frozen=True)
class RedirectHop:
    from_url: str
    to_url: str
    status_code: int
    allowed: bool
    blocked_reason: str | None = None


@dataclass
class HttpAssessmentResult:
    hostname: str
    scheme: str
    port: int
    target_ip: str | None
    outcome: str  # ok | timeout | connection_error | tls_error | dns_error | blocked_ssrf | blocked_scope | too_many_redirects
    status_code: int | None = None
    final_url: str | None = None
    response_time_ms: int | None = None
    redirect_chain: list[RedirectHop] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    security_headers: dict[str, str | None] = field(default_factory=dict)
    error_detail: str | None = None
    observed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _format_ip_for_url(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
        if isinstance(addr, ipaddress.IPv6Address):
            return f"[{ip_str}]"
    except ValueError:
        pass
    return ip_str


def _format_logical_url(scheme: str, hostname: str, port: int, path: str) -> str:
    default_port = 443 if scheme == "https" else 80
    host_part = hostname if port == default_port else f"{hostname}:{port}"
    return f"{scheme}://{host_part}{path}"


def _extract_headers(raw_headers: httpx.Headers) -> tuple[dict[str, str], dict[str, str | None]]:
    relevant: dict[str, str] = {}
    for name in RELEVANT_HEADERS:
        val = raw_headers.get(name)
        if val is not None:
            relevant[name] = val
    sec = {name: raw_headers.get(name) for name in SECURITY_HEADERS}
    return relevant, sec


class HttpAssessor:
    """Assesses HTTP/HTTPS availability, redirect chains, and security headers safely."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 10.0,
        max_redirects: int = 5,
        max_response_bytes: int = 1024 * 1024,
        ca_file: str | None = None,
        resolver_fn: Callable[[str, int], list[str]] | None = None,
        ip_validator: Callable[[str], tuple[bool, str | None]] | None = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_redirects = max_redirects
        self.max_response_bytes = max_response_bytes
        self.ca_file = ca_file
        self._resolver_fn = resolver_fn
        self._ip_validator = ip_validator or is_ip_allowed

    def assess(
        self,
        hostname: str,
        root_domain: str,
        *,
        scheme: str = "https",
        port: int | None = None,
        path: str = "/",
    ) -> HttpAssessmentResult:
        now = datetime.now(timezone.utc)
        norm_scheme = scheme.lower()
        if norm_scheme not in ("http", "https"):
            return HttpAssessmentResult(
                hostname=hostname,
                scheme=norm_scheme,
                port=port or 0,
                target_ip=None,
                outcome="blocked_ssrf",
                error_detail=f"Unsupported scheme '{norm_scheme}'.",
                observed_at=now,
            )

        current_scheme = norm_scheme
        current_host = hostname
        current_port = port or (443 if current_scheme == "https" else 80)
        current_path = path if path.startswith("/") else f"/{path}"

        redirect_chain: list[RedirectHop] = []
        first_ip: str | None = None
        total_start = time.monotonic()

        verify: bool | ssl.SSLContext = True
        if self.ca_file is not None:
            verify = ssl.create_default_context(cafile=self.ca_file)

        # trust_env=False disables unsafe automatic HTTP_PROXY/HTTPS_PROXY behaviour.
        # follow_redirects=False ensures every redirect hop is revalidated.
        with httpx.Client(
            timeout=self.timeout_seconds,
            follow_redirects=False,
            trust_env=False,
            verify=verify,
        ) as client:
            for hop_index in range(self.max_redirects + 1):
                logical_url = _format_logical_url(current_scheme, current_host, current_port, current_path)
                try:
                    target = resolve_and_validate(
                        current_host,
                        root_domain,
                        current_port,
                        resolver_fn=self._resolver_fn,
                        ip_validator=self._ip_validator,
                    )
                except NetworkGuardError as exc:
                    return HttpAssessmentResult(
                        hostname=hostname,
                        scheme=norm_scheme,
                        port=port or (443 if norm_scheme == "https" else 80),
                        target_ip=first_ip,
                        outcome=exc.code,
                        final_url=logical_url,
                        redirect_chain=redirect_chain,
                        error_detail=exc.message,
                        observed_at=now,
                    )

                if first_ip is None:
                    first_ip = target.ip_address

                ip_url = f"{current_scheme}://{_format_ip_for_url(target.ip_address)}:{target.port}{current_path}"
                host_header = (
                    target.hostname
                    if target.port == (443 if current_scheme == "https" else 80)
                    else f"{target.hostname}:{target.port}"
                )
                req_headers = {
                    "Host": host_header,
                    "User-Agent": "SurfaceShift/0.1.0 (authorised-exposure-assessment)",
                    "Accept": "*/*",
                }
                extensions = {"sni_hostname": target.hostname} if current_scheme == "https" else {}

                try:
                    with client.stream("GET", ip_url, headers=req_headers, extensions=extensions) as resp:
                        # Drain bounded bytes without loading arbitrary bodies into memory
                        read_bytes = 0
                        for chunk in resp.iter_bytes():
                            read_bytes += len(chunk)
                            if read_bytes >= self.max_response_bytes:
                                break

                        relevant_headers, sec_headers = _extract_headers(resp.headers)
                        status_code = resp.status_code
                        location = resp.headers.get("location")
                except httpx.TimeoutException as exc:
                    return HttpAssessmentResult(
                        hostname=hostname,
                        scheme=norm_scheme,
                        port=port or (443 if norm_scheme == "https" else 80),
                        target_ip=first_ip,
                        outcome="timeout",
                        final_url=logical_url,
                        redirect_chain=redirect_chain,
                        error_detail=f"HTTP request timed out: {exc}",
                        observed_at=now,
                    )
                except httpx.ConnectError as exc:
                    msg = str(exc)
                    outcome = "tls_error" if ("ssl" in msg.lower() or "certificate" in msg.lower()) else "connection_error"
                    return HttpAssessmentResult(
                        hostname=hostname,
                        scheme=norm_scheme,
                        port=port or (443 if norm_scheme == "https" else 80),
                        target_ip=first_ip,
                        outcome=outcome,
                        final_url=logical_url,
                        redirect_chain=redirect_chain,
                        error_detail=msg,
                        observed_at=now,
                    )
                except httpx.HTTPError as exc:
                    return HttpAssessmentResult(
                        hostname=hostname,
                        scheme=norm_scheme,
                        port=port or (443 if norm_scheme == "https" else 80),
                        target_ip=first_ip,
                        outcome="connection_error",
                        final_url=logical_url,
                        redirect_chain=redirect_chain,
                        error_detail=str(exc),
                        observed_at=now,
                    )

                if status_code in (301, 302, 303, 307, 308) and location:
                    next_url = urljoin(logical_url, location)
                    try:
                        next_scheme, next_host, next_port, next_path = validate_redirect_url(next_url, root_domain)
                    except NetworkGuardError as exc:
                        redirect_chain.append(
                            RedirectHop(
                                from_url=logical_url,
                                to_url=next_url,
                                status_code=status_code,
                                allowed=False,
                                blocked_reason=exc.message,
                            )
                        )
                        return HttpAssessmentResult(
                            hostname=hostname,
                            scheme=norm_scheme,
                            port=port or (443 if norm_scheme == "https" else 80),
                            target_ip=first_ip,
                            outcome=exc.code,
                            status_code=status_code,
                            final_url=logical_url,
                            redirect_chain=redirect_chain,
                            headers=relevant_headers,
                            security_headers=sec_headers,
                            error_detail=exc.message,
                            observed_at=now,
                        )

                    redirect_chain.append(
                        RedirectHop(
                            from_url=logical_url,
                            to_url=next_url,
                            status_code=status_code,
                            allowed=True,
                        )
                    )
                    if hop_index >= self.max_redirects:
                        return HttpAssessmentResult(
                            hostname=hostname,
                            scheme=norm_scheme,
                            port=port or (443 if norm_scheme == "https" else 80),
                            target_ip=first_ip,
                            outcome="too_many_redirects",
                            status_code=status_code,
                            final_url=logical_url,
                            redirect_chain=redirect_chain,
                            headers=relevant_headers,
                            security_headers=sec_headers,
                            error_detail=f"Exceeded maximum redirect limit ({self.max_redirects}).",
                            observed_at=now,
                        )

                    current_scheme, current_host, current_port, current_path = (
                        next_scheme,
                        next_host,
                        next_port,
                        next_path,
                    )
                    continue

                elapsed_ms = int((time.monotonic() - total_start) * 1000)
                return HttpAssessmentResult(
                    hostname=hostname,
                    scheme=norm_scheme,
                    port=port or (443 if norm_scheme == "https" else 80),
                    target_ip=first_ip,
                    outcome="ok",
                    status_code=status_code,
                    final_url=logical_url,
                    response_time_ms=elapsed_ms,
                    redirect_chain=redirect_chain,
                    headers=relevant_headers,
                    security_headers=sec_headers,
                    observed_at=now,
                )

        return HttpAssessmentResult(
            hostname=hostname,
            scheme=norm_scheme,
            port=port or (443 if norm_scheme == "https" else 80),
            target_ip=first_ip,
            outcome="too_many_redirects",
            redirect_chain=redirect_chain,
            error_detail=f"Exceeded maximum redirect limit ({self.max_redirects}).",
            observed_at=now,
        )
