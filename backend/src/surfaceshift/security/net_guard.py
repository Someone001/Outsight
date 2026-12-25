"""SSRF, DNS rebinding, redirect, and destination IP safety guard."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from surfaceshift.security.scope import InvalidDomainError, is_in_scope, normalize_hostname

_CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class NetworkGuardError(Exception):
    """Raised when a target destination fails scope or SSRF safety checks."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code  # blocked_ssrf | blocked_scope | dns_error
        self.message = message


@dataclass(frozen=True)
class ValidatedTarget:
    hostname: str
    port: int
    ip_address: str
    all_ips: tuple[str, ...]


def is_ip_allowed(ip_str: str) -> tuple[bool, str | None]:
    """Validate that an IP address is safe to connect to (public unicast only).

    Blocks:
    - Private IPv4 and IPv6 addresses
    - Loopback addresses
    - Link-local addresses
    - Multicast, unspecified, and reserved addresses
    - Explicit cloud metadata endpoints
    - IPv4-mapped IPv6 equivalents of any blocked range
    """
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, f"Invalid IP address: '{ip_str}'."

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr in _CLOUD_METADATA_IPS:
        return False, f"Destination IP '{addr}' is a prohibited cloud metadata endpoint."
    if addr.is_loopback:
        return False, f"Destination IP '{addr}' is a prohibited loopback address."
    if addr.is_link_local:
        return False, f"Destination IP '{addr}' is a prohibited link-local address."
    if addr.is_private:
        return False, f"Destination IP '{addr}' is a prohibited private address."
    if addr.is_multicast:
        return False, f"Destination IP '{addr}' is a prohibited multicast address."
    if addr.is_unspecified:
        return False, f"Destination IP '{addr}' is a prohibited unspecified address."
    if addr.is_reserved:
        return False, f"Destination IP '{addr}' is a prohibited reserved address."
    if not addr.is_global:
        return False, f"Destination IP '{addr}' is not globally routable."

    return True, None


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname via OS resolver and return unique IP strings."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip = str(info[4][0])
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return ips


def resolve_and_validate(
    hostname: str,
    root_domain: str,
    port: int,
    *,
    resolver_fn: Callable[[str, int], list[str]] | None = None,
    ip_validator: Callable[[str], tuple[bool, str | None]] | None = None,
) -> ValidatedTarget:
    """Enforce scope boundary, resolve DNS, and validate every returned IP.

    Returning the resolved IP allows callers to pin the connection and prevent DNS rebinding.
    """
    try:
        norm_host = normalize_hostname(hostname, allow_wildcard=False)
    except InvalidDomainError as exc:
        raise NetworkGuardError("blocked_scope", f"Invalid target hostname: {exc}") from exc

    if not is_in_scope(norm_host, root_domain):
        raise NetworkGuardError(
            "blocked_scope",
            f"Target hostname '{norm_host}' is outside verified scope '{root_domain}'.",
        )

    resolver = resolver_fn or default_dns_resolver
    validator = ip_validator or is_ip_allowed

    try:
        resolved_ips = resolver(norm_host, port)
    except OSError as exc:
        raise NetworkGuardError("dns_error", f"DNS resolution failed for '{norm_host}': {exc}") from exc

    if not resolved_ips:
        raise NetworkGuardError("dns_error", f"DNS resolution returned no IP addresses for '{norm_host}'.")

    for ip_str in resolved_ips:
        allowed, reason = validator(ip_str)
        if not allowed:
            raise NetworkGuardError("blocked_ssrf", reason or f"Blocked IP '{ip_str}'.")

    return ValidatedTarget(
        hostname=norm_host,
        port=port,
        ip_address=resolved_ips[0],
        all_ips=tuple(resolved_ips),
    )


def validate_redirect_url(raw_url: str, root_domain: str) -> tuple[str, str, int, str]:
    """Validate a redirect destination URL against scheme, userinfo, and scope rules.

    Returns (scheme, normalized_host, port, path_and_query).
    """
    parsed = urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise NetworkGuardError("blocked_ssrf", f"Redirect scheme '{scheme or '(empty)'}' is not permitted.")

    if parsed.username is not None or parsed.password is not None:
        raise NetworkGuardError("blocked_ssrf", "Redirect URLs with embedded credentials are not permitted.")

    if not parsed.hostname:
        raise NetworkGuardError("blocked_scope", "Redirect URL is missing a valid hostname.")

    try:
        norm_host = normalize_hostname(parsed.hostname, allow_wildcard=False)
    except InvalidDomainError as exc:
        raise NetworkGuardError("blocked_scope", f"Redirect target is invalid or an IP literal: {exc}") from exc

    if not is_in_scope(norm_host, root_domain):
        raise NetworkGuardError(
            "blocked_scope",
            f"Redirect destination '{norm_host}' is outside verified scope '{root_domain}'.",
        )

    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, norm_host, port, path
