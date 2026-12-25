"""Explicit assessment scope policy evaluation (includes, excludes, IPv4/IPv6 CIDRs)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from surfaceshift.security.scope import InvalidDomainError, is_in_scope, normalize_hostname


@dataclass(frozen=True)
class ScopeDecision:
    eligible: bool
    decision: str  # authorised | excluded | out_of_scope | not_eligible
    reason: str


def _matches_host_pattern(hostname: str, pattern: str) -> bool:
    """Label-boundary hostname matching supporting leading wildcard `*.` patterns."""
    try:
        norm_host = normalize_hostname(hostname, allow_wildcard=False)
    except InvalidDomainError:
        return False

    cleaned = pattern.strip().rstrip(".").lower()
    if cleaned.startswith("*."):
        base = cleaned[2:]
        try:
            norm_base = normalize_hostname(base, allow_wildcard=False)
        except InvalidDomainError:
            return False
        host_labels = tuple(norm_host.split("."))
        base_labels = tuple(norm_base.split("."))
        return len(host_labels) > len(base_labels) and host_labels[-len(base_labels):] == base_labels

    try:
        norm_pat = normalize_hostname(cleaned, allow_wildcard=False)
    except InvalidDomainError:
        return False
    return norm_host == norm_pat


def evaluate_asset_scope(
    *,
    hostname: str,
    root_domain: str,
    domain_verified: bool,
    rules: list[dict[str, Any]],
    resolved_ips: list[str] | None = None,
) -> ScopeDecision:
    """Determine whether an asset is eligible for active assessment and explain why."""
    if not is_in_scope(hostname, root_domain):
        return ScopeDecision(
            eligible=False,
            decision="out_of_scope",
            reason=f"Hostname '{hostname}' is outside root domain boundary '{root_domain}'.",
        )

    for rule in rules:
        if rule.get("rule_type") == "exclude_host" and _matches_host_pattern(hostname, str(rule.get("pattern", ""))):
            return ScopeDecision(
                eligible=False,
                decision="excluded",
                reason=f"Matched explicit host exclusion rule '{rule.get('pattern')}'.",
            )

    if resolved_ips:
        for ip_str in resolved_ips:
            try:
                addr = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            for rule in rules:
                if rule.get("rule_type") != "exclude_cidr":
                    continue
                try:
                    net = ipaddress.ip_network(str(rule.get("pattern", "")), strict=False)
                except ValueError:
                    continue
                if addr in net:
                    return ScopeDecision(
                        eligible=False,
                        decision="excluded",
                        reason=f"Resolved IP '{addr}' matched excluded CIDR rule '{net}'.",
                    )

    if not domain_verified:
        return ScopeDecision(
            eligible=False,
            decision="not_eligible",
            reason="Root domain ownership has not been verified via DNS TXT.",
        )

    return ScopeDecision(
        eligible=True,
        decision="authorised",
        reason=f"Within verified domain '{root_domain}' and not matched by any exclusion rule.",
    )
