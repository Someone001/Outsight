"""Deterministic, evidence-backed finding rules for HTTP, HTTPS, and TLS observations."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from surfaceshift.engine.http_assessor import HttpAssessmentResult
from surfaceshift.engine.tls_inspector import TlsInspectionResult


@dataclass(frozen=True)
class FindingRecord:
    finding_id: str
    asset_hostname: str
    finding_type: str
    category: str
    severity: str  # info | low | medium | high
    confidence: str  # high | medium
    observation_status: str  # observed
    first_observed: datetime
    last_observed: datetime
    title: str
    explanation: str
    recommendation: str
    evidence: dict[str, Any]


def _make_finding_id(asset_hostname: str, finding_type: str, discriminator: str = "") -> str:
    raw = f"{asset_hostname}:{finding_type}:{discriminator}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


_HEADER_METADATA: dict[str, tuple[str, str, str, str]] = {
    "strict-transport-security": (
        "missing_hsts",
        "low",
        "Strict-Transport-Security header not observed (configuration observation)",
        "HSTS instructs browsers to use HTTPS for future requests, reducing downgrade risks. "
        "This is a configuration observation, not proof of an exploitable vulnerability.",
    ),
    "content-security-policy": (
        "missing_csp",
        "info",
        "Content-Security-Policy header not observed (configuration observation)",
        "CSP restricts allowed script and resource origins to reduce the impact of XSS. "
        "This is a configuration observation, not proof of an exploitable vulnerability.",
    ),
    "x-content-type-options": (
        "missing_x_content_type_options",
        "info",
        "X-Content-Type-Options header not observed (configuration observation)",
        "Setting 'nosniff' discourages browsers from MIME-sniffing responses away from the declared content type. "
        "This is a configuration observation, not proof of an exploitable vulnerability.",
    ),
    "referrer-policy": (
        "missing_referrer_policy",
        "info",
        "Referrer-Policy header not observed (configuration observation)",
        "Referrer-Policy controls how much URL information browsers share in cross-origin requests. "
        "This is a configuration observation, not proof of an exploitable vulnerability.",
    ),
    "permissions-policy": (
        "missing_permissions_policy",
        "info",
        "Permissions-Policy header not observed (configuration observation)",
        "Permissions-Policy lets sites disable unnecessary browser features such as camera, microphone, or geolocation. "
        "This is a configuration observation, not proof of an exploitable vulnerability.",
    ),
}


def evaluate_http_findings(obs: HttpAssessmentResult) -> list[FindingRecord]:
    """Generate deterministic findings from a real HTTP/HTTPS observation."""
    findings: list[FindingRecord] = []

    if obs.outcome in ("blocked_ssrf", "blocked_scope") and obs.redirect_chain:
        last_hop = obs.redirect_chain[-1]
        findings.append(
            FindingRecord(
                finding_id=_make_finding_id(obs.hostname, "unsafe_redirect_blocked", last_hop.to_url),
                asset_hostname=obs.hostname,
                finding_type="unsafe_redirect_blocked",
                category="exposure",
                severity="medium",
                confidence="high",
                observation_status="observed",
                first_observed=obs.observed_at,
                last_observed=obs.observed_at,
                title="Redirect to prohibited or out-of-scope destination blocked",
                explanation=(
                    "The target responded with a redirect pointing outside the authorised scope "
                    "or to a prohibited network destination. SurfaceShift refused to follow it."
                ),
                recommendation=(
                    "Review the service's redirect configuration and confirm whether the destination "
                    "is intentional and properly scoped."
                ),
                evidence={
                    "from_url": last_hop.from_url,
                    "to_url": last_hop.to_url,
                    "status_code": last_hop.status_code,
                    "blocked_reason": last_hop.blocked_reason,
                },
            )
        )
        return findings

    if obs.outcome != "ok":
        return findings

    # Missing security headers are configuration observations only (never automatic exploits).
    for header_name, (finding_type, severity, title, explanation) in _HEADER_METADATA.items():
        if header_name == "strict-transport-security" and obs.scheme != "https":
            continue
        if obs.security_headers.get(header_name) is None:
            findings.append(
                FindingRecord(
                    finding_id=_make_finding_id(obs.hostname, finding_type, f"{obs.scheme}:{obs.port}"),
                    asset_hostname=obs.hostname,
                    finding_type=finding_type,
                    category="headers",
                    severity=severity,
                    confidence="high",
                    observation_status="observed",
                    first_observed=obs.observed_at,
                    last_observed=obs.observed_at,
                    title=title,
                    explanation=explanation,
                    recommendation=f"Evaluate adding an appropriate '{header_name}' response header if compatible with the application.",
                    evidence={
                        "url": obs.final_url,
                        "scheme": obs.scheme,
                        "status_code": obs.status_code,
                        "missing_header": header_name,
                        "observed_headers": obs.headers,
                    },
                )
            )

    return findings


def evaluate_tls_findings(obs: TlsInspectionResult) -> list[FindingRecord]:
    """Generate deterministic findings from a real TLS certificate inspection."""
    findings: list[FindingRecord] = []
    if obs.outcome not in ("ok", "invalid_cert"):
        return findings

    if obs.remaining_days is not None and obs.remaining_days < 0:
        findings.append(
            FindingRecord(
                finding_id=_make_finding_id(obs.hostname, "tls_certificate_expired", obs.sha256_fingerprint or ""),
                asset_hostname=obs.hostname,
                finding_type="tls_certificate_expired",
                category="tls",
                severity="high",
                confidence="high",
                observation_status="observed",
                first_observed=obs.observed_at,
                last_observed=obs.observed_at,
                title="TLS certificate has expired",
                explanation="The certificate presented by the server is past its notAfter validity timestamp.",
                recommendation="Renew and deploy a valid TLS certificate immediately.",
                evidence={
                    "subject": obs.subject,
                    "issuer": obs.issuer,
                    "not_before": obs.not_before.isoformat() if obs.not_before else None,
                    "not_after": obs.not_after.isoformat() if obs.not_after else None,
                    "remaining_days": obs.remaining_days,
                    "sha256_fingerprint": obs.sha256_fingerprint,
                },
            )
        )
    elif obs.remaining_days is not None and 0 <= obs.remaining_days <= 30:
        findings.append(
            FindingRecord(
                finding_id=_make_finding_id(obs.hostname, "tls_certificate_expiring_soon", obs.sha256_fingerprint or ""),
                asset_hostname=obs.hostname,
                finding_type="tls_certificate_expiring_soon",
                category="tls",
                severity="medium",
                confidence="high",
                observation_status="observed",
                first_observed=obs.observed_at,
                last_observed=obs.observed_at,
                title="TLS certificate expires within 30 days",
                explanation="The certificate is approaching expiration, which may cause outages or browser warnings.",
                recommendation="Verify automated certificate renewal or renew the certificate before expiry.",
                evidence={
                    "subject": obs.subject,
                    "issuer": obs.issuer,
                    "not_after": obs.not_after.isoformat() if obs.not_after else None,
                    "remaining_days": obs.remaining_days,
                    "sha256_fingerprint": obs.sha256_fingerprint,
                },
            )
        )
    elif not obs.validation_passed:
        findings.append(
            FindingRecord(
                finding_id=_make_finding_id(obs.hostname, "tls_certificate_validation_failed", obs.sha256_fingerprint or ""),
                asset_hostname=obs.hostname,
                finding_type="tls_certificate_validation_failed",
                category="tls",
                severity="medium",
                confidence="high",
                observation_status="observed",
                first_observed=obs.observed_at,
                last_observed=obs.observed_at,
                title="TLS certificate validation failed",
                explanation=obs.error_detail or "The server certificate could not be verified against the trust store or hostname.",
                recommendation="Inspect the certificate chain, trust anchor, and Subject Alternative Names (SANs).",
                evidence={
                    "subject": obs.subject,
                    "issuer": obs.issuer,
                    "hostname_verified": obs.hostname_verified,
                    "is_self_signed": obs.is_self_signed,
                    "sans": obs.subject_alternative_names,
                    "error_detail": obs.error_detail,
                },
            )
        )

    return findings
