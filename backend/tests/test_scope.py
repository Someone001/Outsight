"""Unit tests for DNS hostname normalisation and label-boundary scope validation."""

from __future__ import annotations

import pytest

from surfaceshift.security.scope import (
    InvalidDomainError,
    is_in_scope,
    normalize_hostname,
    normalize_root_domain,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("EXAMPLE.COM.", "example.com"),
        ("  Api.Example.Com  ", "api.example.com"),
        ("sub.api.example.org", "sub.api.example.org"),
    ],
)
def test_normalize_root_domain_valid(raw: str, expected: str) -> None:
    assert normalize_root_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "https://example.com",
        "example.com/path",
        "127.0.0.1",
        "2001:db8::1",
        "*.example.com",
        "-bad.example.com",
        "bad-.example.com",
        "example..com",
        "a" * 64 + ".example.com",
        "bad host.com",
    ],
)
def test_normalize_root_domain_invalid(raw: str) -> None:
    with pytest.raises(InvalidDomainError):
        normalize_root_domain(raw)


def test_normalize_hostname_allows_leading_wildcard_when_requested() -> None:
    assert normalize_hostname("*.api.example.com", allow_wildcard=True) == "api.example.com"


@pytest.mark.parametrize(
    ("hostname", "root", "expected"),
    [
        ("api.example.com", "example.com", True),
        ("example.com", "example.com", True),
        ("a.b.example.com", "example.com", True),
        ("example.com.attacker.test", "example.com", False),
        ("attacker-example.com", "example.com", False),
        ("notexample.com", "example.com", False),
        ("example.org", "example.com", False),
    ],
)
def test_label_boundary_scope_validation(hostname: str, root: str, expected: bool) -> None:
    assert is_in_scope(hostname, root) is expected
