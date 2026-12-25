"""Unit tests for SSRF protection, DNS rebinding guard, and redirect validation."""

from __future__ import annotations

import pytest

from surfaceshift.security.net_guard import (
    NetworkGuardError,
    is_ip_allowed,
    resolve_and_validate,
    validate_redirect_url,
)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.0.0.2",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "169.254.170.2",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_blocks_prohibited_ips(ip: str) -> None:
    allowed, reason = is_ip_allowed(ip)
    assert allowed is False
    assert reason is not None


@pytest.mark.parametrize("ip", ["93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"])
def test_allows_public_unicast_ips(ip: str) -> None:
    allowed, reason = is_ip_allowed(ip)
    assert allowed is True
    assert reason is None


def test_resolve_and_validate_blocks_mixed_rebinding_response() -> None:
    def mixed_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "127.0.0.1"]

    with pytest.raises(NetworkGuardError) as exc_info:
        resolve_and_validate("api.example.com", "example.com", 443, resolver_fn=mixed_resolver)
    assert exc_info.value.code == "blocked_ssrf"


def test_resolve_and_validate_blocks_out_of_scope_host() -> None:
    with pytest.raises(NetworkGuardError) as exc_info:
        resolve_and_validate(
            "example.com.attacker.test",
            "example.com",
            443,
            resolver_fn=lambda _h, _p: ["93.184.216.34"],
        )
    assert exc_info.value.code == "blocked_scope"


@pytest.mark.parametrize(
    ("url", "expected_code"),
    [
        ("file:///etc/passwd", "blocked_ssrf"),
        ("http://user:pass@api.example.com/", "blocked_ssrf"),
        ("https://169.254.169.254/latest/meta-data/", "blocked_scope"),
        ("https://attacker-example.com/login", "blocked_scope"),
        ("https://example.com.attacker.test/", "blocked_scope"),
    ],
)
def test_validate_redirect_url_blocks_unsafe_targets(url: str, expected_code: str) -> None:
    with pytest.raises(NetworkGuardError) as exc_info:
        validate_redirect_url(url, "example.com")
    assert exc_info.value.code == expected_code


def test_validate_redirect_url_allows_in_scope_target() -> None:
    scheme, host, port, path = validate_redirect_url("https://api.example.com:8443/v1?ok=1", "example.com")
    assert (scheme, host, port, path) == ("https", "api.example.com", 8443, "/v1?ok=1")
