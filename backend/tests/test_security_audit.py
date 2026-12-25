"""Security audit regression tests (Phase 6)."""

from __future__ import annotations

import pytest

from surfaceshift.api.routes.dashboard import _csv_safe
from surfaceshift.security.net_guard import NetworkGuardError, is_ip_allowed, validate_redirect_url
from surfaceshift.security.scope import InvalidDomainError, normalize_root_domain


@pytest.mark.parametrize("raw", ["127.1", "0177.0001", "2130706433", "0x7f000001", "10.0.1"])
def test_rejects_abbreviated_or_numeric_ip_literals_as_domains(raw: str) -> None:
    with pytest.raises(InvalidDomainError):
        normalize_root_domain(raw)


def test_redirect_rejects_abbreviated_loopback_literal() -> None:
    with pytest.raises(NetworkGuardError) as exc_info:
        validate_redirect_url("http://127.1/admin", "example.com")
    assert exc_info.value.code == "blocked_scope"


def test_ipv6_zone_id_fails_closed() -> None:
    allowed, _ = is_ip_allowed("fe80::1%eth0")
    assert allowed is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("=SUM(A1:A2)", "'=SUM(A1:A2)"),
        ("+1+1", "'+1+1"),
        ("-cmd", "'-cmd"),
        ("@evil", "'@evil"),
        ("api.example.com", "api.example.com"),
    ],
)
def test_csv_safe_neutralises_formula_injection(raw: str, expected: str) -> None:
    assert _csv_safe(raw) == expected
