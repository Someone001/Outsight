"""Real TLS handshake and X.509 certificate inspector."""

from __future__ import annotations

import hashlib
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from surfaceshift.security.net_guard import NetworkGuardError, is_ip_allowed, resolve_and_validate


@dataclass
class TlsInspectionResult:
    hostname: str
    port: int
    target_ip: str | None
    outcome: str  # ok | invalid_cert | timeout | connection_error | dns_error | blocked_ssrf | blocked_scope
    validation_passed: bool
    hostname_verified: bool
    tls_version: str | None = None
    subject: str | None = None
    issuer: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    remaining_days: int | None = None
    subject_alternative_names: list[str] = field(default_factory=list)
    sha256_fingerprint: str | None = None
    is_self_signed: bool | None = None
    error_detail: str | None = None
    observed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _parse_certificate(der_bytes: bytes, now: datetime) -> dict[str, object]:
    cert = x509.load_der_x509_certificate(der_bytes)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    remaining_days = (not_after - now).days

    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(name) for name in san_ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        sans = []

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": not_before,
        "not_after": not_after,
        "remaining_days": remaining_days,
        "sans": sorted(set(sans)),
        "sha256_fingerprint": hashlib.sha256(der_bytes).hexdigest(),
        "is_self_signed": cert.subject == cert.issuer,
    }


def _handshake_and_get_cert(
    target_ip: str,
    hostname: str,
    port: int,
    *,
    timeout_seconds: float,
    verify: bool,
    ca_file: str | None,
) -> tuple[bytes, str | None]:
    context = ssl.create_default_context(cafile=ca_file)
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED

    with socket.create_connection((target_ip, port), timeout=timeout_seconds) as raw_sock:
        raw_sock.settimeout(timeout_seconds)
        with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
            der_cert = tls_sock.getpeercert(binary_form=True)
            if not der_cert:
                raise ssl.SSLError("Peer did not provide an X.509 certificate.")
            return der_cert, tls_sock.version()


class TlsInspector:
    """Performs actual TLS handshakes pinned to validated IPs."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 10.0,
        ca_file: str | None = None,
        resolver_fn: Callable[[str, int], list[str]] | None = None,
        ip_validator: Callable[[str], tuple[bool, str | None]] | None = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.ca_file = ca_file
        self._resolver_fn = resolver_fn
        self._ip_validator = ip_validator or is_ip_allowed

    def inspect(self, hostname: str, root_domain: str, port: int = 443) -> TlsInspectionResult:
        now = datetime.now(timezone.utc)
        try:
            target = resolve_and_validate(
                hostname,
                root_domain,
                port,
                resolver_fn=self._resolver_fn,
                ip_validator=self._ip_validator,
            )
        except NetworkGuardError as exc:
            return TlsInspectionResult(
                hostname=hostname,
                port=port,
                target_ip=None,
                outcome=exc.code,
                validation_passed=False,
                hostname_verified=False,
                error_detail=exc.message,
                observed_at=now,
            )

        validation_passed = True
        hostname_verified = True
        validation_error: str | None = None
        der_cert: bytes | None = None
        tls_version: str | None = None

        try:
            der_cert, tls_version = _handshake_and_get_cert(
                target.ip_address,
                target.hostname,
                port,
                timeout_seconds=self.timeout_seconds,
                verify=True,
                ca_file=self.ca_file,
            )
        except ssl.SSLCertVerificationError as exc:
            validation_passed = False
            msg = str(exc)
            if "hostname" in msg.lower() or "match" in msg.lower() or "ip address" in msg.lower():
                hostname_verified = False
            validation_error = f"Certificate verification failed: {exc.verify_message or msg}"
            # Fetch real peer cert without verification strictly for diagnostic inspection
            try:
                der_cert, tls_version = _handshake_and_get_cert(
                    target.ip_address,
                    target.hostname,
                    port,
                    timeout_seconds=self.timeout_seconds,
                    verify=False,
                    ca_file=None,
                )
            except (TimeoutError, socket.timeout):
                return TlsInspectionResult(
                    hostname=target.hostname,
                    port=port,
                    target_ip=target.ip_address,
                    outcome="timeout",
                    validation_passed=False,
                    hostname_verified=hostname_verified,
                    error_detail=validation_error,
                    observed_at=now,
                )
            except (OSError, ssl.SSLError):
                return TlsInspectionResult(
                    hostname=target.hostname,
                    port=port,
                    target_ip=target.ip_address,
                    outcome="invalid_cert",
                    validation_passed=False,
                    hostname_verified=hostname_verified,
                    error_detail=validation_error,
                    observed_at=now,
                )
        except (TimeoutError, socket.timeout) as exc:
            return TlsInspectionResult(
                hostname=target.hostname,
                port=port,
                target_ip=target.ip_address,
                outcome="timeout",
                validation_passed=False,
                hostname_verified=False,
                error_detail=f"TLS handshake timed out: {exc}",
                observed_at=now,
            )
        except ssl.SSLError as exc:
            return TlsInspectionResult(
                hostname=target.hostname,
                port=port,
                target_ip=target.ip_address,
                outcome="connection_error",
                validation_passed=False,
                hostname_verified=False,
                error_detail=f"TLS handshake error: {exc}",
                observed_at=now,
            )
        except OSError as exc:
            return TlsInspectionResult(
                hostname=target.hostname,
                port=port,
                target_ip=target.ip_address,
                outcome="connection_error",
                validation_passed=False,
                hostname_verified=False,
                error_detail=f"TCP connection failed: {exc}",
                observed_at=now,
            )

        assert der_cert is not None
        parsed = _parse_certificate(der_cert, now)
        return TlsInspectionResult(
            hostname=target.hostname,
            port=port,
            target_ip=target.ip_address,
            outcome="ok" if validation_passed else "invalid_cert",
            validation_passed=validation_passed,
            hostname_verified=hostname_verified,
            tls_version=tls_version,
            subject=str(parsed["subject"]),
            issuer=str(parsed["issuer"]),
            not_before=parsed["not_before"],  # type: ignore[arg-type]
            not_after=parsed["not_after"],  # type: ignore[arg-type]
            remaining_days=int(parsed["remaining_days"]),  # type: ignore[arg-type]
            subject_alternative_names=list(parsed["sans"]),  # type: ignore[arg-type]
            sha256_fingerprint=str(parsed["sha256_fingerprint"]),
            is_self_signed=bool(parsed["is_self_signed"]),
            error_detail=validation_error,
            observed_at=now,
        )
