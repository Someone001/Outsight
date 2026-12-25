"""Strict DNS hostname normalisation and label-boundary scope validation."""

from __future__ import annotations

import ipaddress
import re

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class InvalidDomainError(ValueError):
    """Raised when a domain or hostname is syntactically invalid."""


def normalize_hostname(raw: str, *, allow_wildcard: bool = False) -> str:
    """Normalise a hostname to lowercase IDNA ASCII without trailing dot.

    Raises InvalidDomainError if the value is empty, contains schemes/paths,
    is an IP address literal, or violates DNS label syntax.
    """
    if not isinstance(raw, str):
        raise InvalidDomainError("Hostname must be a string.")

    value = raw.strip()
    if not value:
        raise InvalidDomainError("Hostname must not be empty.")

    if "://" in value or "/" in value or "@" in value or " " in value or ":" in value:
        raise InvalidDomainError(f"Invalid hostname format: '{raw}'.")

    # Strip trailing root dot if present
    value = value.rstrip(".")
    if not value:
        raise InvalidDomainError(f"Invalid hostname format: '{raw}'.")

    if value.startswith("*."):
        if not allow_wildcard:
            raise InvalidDomainError(f"Wildcard hostname is not permitted here: '{raw}'.")
        value = value[2:]
        if not value:
            raise InvalidDomainError(f"Invalid wildcard hostname: '{raw}'.")
    elif "*" in value:
        raise InvalidDomainError(f"Invalid wildcard position in hostname: '{raw}'.")

    # Reject raw IP addresses (IPv4 or IPv6)
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise InvalidDomainError(f"IP address literals are not valid domain names: '{raw}'.")

    try:
        ascii_name = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidDomainError(f"Hostname failed IDNA encoding: '{raw}'.") from exc

    if len(ascii_name) > 253:
        raise InvalidDomainError(f"Hostname exceeds 253 characters: '{raw}'.")

    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise InvalidDomainError(f"Hostname must contain at least two labels: '{raw}'.")

    for label in labels:
        if not label or len(label) > 63 or not _LABEL_RE.match(label):
            raise InvalidDomainError(f"Invalid DNS label '{label}' in hostname '{raw}'.")

    # Reject all-numeric TLDs (prevents abbreviated IPv4 literals like '127.1' or '0177.0001')
    if labels[-1].isdigit():
        raise InvalidDomainError(f"Numeric TLD is not permitted in hostname '{raw}'.")

    return ascii_name


def normalize_root_domain(raw: str) -> str:
    """Validate and normalise a root domain (wildcards not permitted)."""
    return normalize_hostname(raw, allow_wildcard=False)


def is_in_scope(hostname: str, root_domain: str) -> bool:
    """Check whether `hostname` is equal to or a proper subdomain of `root_domain`.

    Uses exact DNS label-tuple boundary comparison — never simple string suffix checks.
    Examples for root_domain='example.com':
      - 'example.com' -> True
      - 'api.example.com' -> True
      - 'example.com.attacker.test' -> False
      - 'attacker-example.com' -> False
    """
    try:
        norm_host = normalize_hostname(hostname, allow_wildcard=False)
        norm_root = normalize_root_domain(root_domain)
    except InvalidDomainError:
        return False

    host_labels = tuple(norm_host.split("."))
    root_labels = tuple(norm_root.split("."))

    if len(host_labels) < len(root_labels):
        return False

    return host_labels[-len(root_labels):] == root_labels
