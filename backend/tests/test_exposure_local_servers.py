"""Integration tests for HTTP, HTTPS, TLS, redirects, timeouts, and findings using local servers."""

from __future__ import annotations

import datetime
import ipaddress
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from surfaceshift.engine.finding_rules import evaluate_http_findings, evaluate_tls_findings
from surfaceshift.engine.http_assessor import HttpAssessor
from surfaceshift.engine.tls_inspector import TlsInspector


def _allow_loopback_only_for_local_test(ip: str) -> tuple[bool, str | None]:
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return True, None
    return False, f"Blocked non-loopback IP in local test: {ip}"


def _write_test_certs(tmp_path: Path) -> dict[str, Path]:
    now = datetime.datetime.now(datetime.timezone.utc)

    # CA key & cert
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SurfaceShift Local Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "ca.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    def _issue_cert(
        name: str,
        *,
        dns_name: str,
        not_before: datetime.datetime,
        not_after: datetime.datetime,
        self_signed: bool = False,
    ) -> tuple[Path, Path]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
        issuer = subject if self_signed else ca_name
        signer = key if self_signed else ca_key
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
            .sign(signer, hashes.SHA256())
        )
        cert_path = tmp_path / f"{name}.crt"
        key_path = tmp_path / f"{name}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        return cert_path, key_path

    valid_cert, valid_key = _issue_cert(
        "valid",
        dns_name="local.test",
        not_before=now - datetime.timedelta(days=1),
        not_after=now + datetime.timedelta(days=90),
    )
    expired_cert, expired_key = _issue_cert(
        "expired",
        dns_name="local.test",
        not_before=now - datetime.timedelta(days=60),
        not_after=now - datetime.timedelta(days=5),
    )
    selfsigned_cert, selfsigned_key = _issue_cert(
        "selfsigned",
        dns_name="wrong.other.test",
        not_before=now - datetime.timedelta(days=1),
        not_after=now + datetime.timedelta(days=90),
        self_signed=True,
    )
    return {
        "ca": ca_path,
        "valid_cert": valid_cert,
        "valid_key": valid_key,
        "expired_cert": expired_cert,
        "expired_key": expired_key,
        "selfsigned_cert": selfsigned_cert,
        "selfsigned_key": selfsigned_key,
    }


@contextmanager
def _run_http_server(
    handler_cls: type[BaseHTTPRequestHandler],
    *,
    cert_path: Path | None = None,
    key_path: Path | None = None,
) -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if cert_path and key_path:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class _TestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/secure":
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.end_headers()
            self.wfile.write(b"ok")
        elif self.path == "/missing-headers":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"bare")
        elif self.path == "/server-error":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"boom")
        elif self.path == "/redirect-safe":
            self.send_response(302)
            self.send_header("Location", "/secure")
            self.end_headers()
        elif self.path == "/redirect-unsafe-ip":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        elif self.path == "/redirect-out-of-scope":
            self.send_response(302)
            self.send_header("Location", "https://attacker.example.net/phish")
            self.end_headers()
        elif self.path == "/slow":
            time.sleep(1.5)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"late")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, _format: str, *_args) -> None:
        return


def test_http_assessor_headers_redirects_errors_and_timeouts() -> None:
    with _run_http_server(_TestHandler) as port:
        assessor = HttpAssessor(
            timeout_seconds=0.5,
            resolver_fn=lambda _h, _p: ["127.0.0.1"],
            ip_validator=_allow_loopback_only_for_local_test,
        )

        # Missing headers -> configuration observations
        bare = assessor.assess("local.test", "local.test", scheme="http", port=port, path="/missing-headers")
        assert bare.outcome == "ok"
        assert bare.status_code == 200
        bare_findings = evaluate_http_findings(bare)
        assert {f.finding_type for f in bare_findings} == {
            "missing_csp",
            "missing_x_content_type_options",
            "missing_referrer_policy",
            "missing_permissions_policy",
        }
        assert all("configuration observation" in f.explanation.lower() for f in bare_findings)

        # Server 500 is NOT automatically treated as a security vulnerability
        err500 = assessor.assess("local.test", "local.test", scheme="http", port=port, path="/server-error")
        assert err500.outcome == "ok"
        assert err500.status_code == 500

        # Safe in-scope redirect is followed
        safe_redir = assessor.assess("local.test", "local.test", scheme="http", port=port, path="/redirect-safe")
        assert safe_redir.outcome == "ok"
        assert safe_redir.status_code == 200
        assert len(safe_redir.redirect_chain) == 1
        assert safe_redir.redirect_chain[0].allowed is True
        assert evaluate_http_findings(safe_redir) == []

        # Unsafe redirect to metadata IP is blocked
        unsafe_ip = assessor.assess("local.test", "local.test", scheme="http", port=port, path="/redirect-unsafe-ip")
        assert unsafe_ip.outcome == "blocked_scope"
        assert unsafe_ip.redirect_chain[0].allowed is False
        assert any(f.finding_type == "unsafe_redirect_blocked" for f in evaluate_http_findings(unsafe_ip))

        # Out-of-scope redirect is blocked
        oos = assessor.assess("local.test", "local.test", scheme="http", port=port, path="/redirect-out-of-scope")
        assert oos.outcome == "blocked_scope"
        assert oos.redirect_chain[0].allowed is False

        # Timeout is reported explicitly as timeout
        slow = assessor.assess("local.test", "local.test", scheme="http", port=port, path="/slow")
        assert slow.outcome == "timeout"

        # Default ip_validator blocks private/loopback IP destinations
        default_assessor = HttpAssessor(resolver_fn=lambda _h, _p: ["127.0.0.1"])
        blocked = default_assessor.assess("local.test", "local.test", scheme="http", port=port, path="/secure")
        assert blocked.outcome == "blocked_ssrf"


def test_tls_inspector_valid_expired_and_invalid_certs(tmp_path: Path) -> None:
    certs = _write_test_certs(tmp_path)

    # Valid CA-signed certificate
    with _run_http_server(_TestHandler, cert_path=certs["valid_cert"], key_path=certs["valid_key"]) as port:
        inspector = TlsInspector(
            ca_file=str(certs["ca"]),
            resolver_fn=lambda _h, _p: ["127.0.0.1"],
            ip_validator=_allow_loopback_only_for_local_test,
        )
        res = inspector.inspect("local.test", "local.test", port=port)
        assert res.outcome == "ok"
        assert res.validation_passed is True
        assert res.hostname_verified is True
        assert "local.test" in res.subject_alternative_names
        assert res.remaining_days is not None and res.remaining_days > 60
        assert res.sha256_fingerprint is not None
        assert evaluate_tls_findings(res) == []

    # Expired certificate
    with _run_http_server(_TestHandler, cert_path=certs["expired_cert"], key_path=certs["expired_key"]) as port:
        inspector = TlsInspector(
            ca_file=str(certs["ca"]),
            resolver_fn=lambda _h, _p: ["127.0.0.1"],
            ip_validator=_allow_loopback_only_for_local_test,
        )
        res = inspector.inspect("local.test", "local.test", port=port)
        assert res.validation_passed is False
        assert res.remaining_days is not None and res.remaining_days < 0
        findings = evaluate_tls_findings(res)
        assert [f.finding_type for f in findings] == ["tls_certificate_expired"]
        assert findings[0].severity == "high"

    # Self-signed / hostname mismatch certificate
    with _run_http_server(_TestHandler, cert_path=certs["selfsigned_cert"], key_path=certs["selfsigned_key"]) as port:
        inspector = TlsInspector(
            ca_file=str(certs["ca"]),
            resolver_fn=lambda _h, _p: ["127.0.0.1"],
            ip_validator=_allow_loopback_only_for_local_test,
        )
        res = inspector.inspect("local.test", "local.test", port=port)
        assert res.validation_passed is False
        assert res.is_self_signed is True
        findings = evaluate_tls_findings(res)
        assert [f.finding_type for f in findings] == ["tls_certificate_validation_failed"]
