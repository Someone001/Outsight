"""Unit tests for CT discovery, DNS resolution, ownership verification, and orchestrator."""

from __future__ import annotations

from types import SimpleNamespace

import dns.exception
import dns.resolver
import httpx

from surfaceshift.engine.discovery.crtsh import CrtShCollector
from surfaceshift.engine.discovery_orchestrator import DiscoveryOrchestrator, classify_dns_results
from surfaceshift.engine.dns_service import DnsLookupResult, DnsService
from surfaceshift.security.ownership import (
    build_verification_record_name,
    generate_verification_token,
    verify_dns_txt_ownership,
)


def _mock_http_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_crtsh_deduplicates_normalises_and_flags_out_of_scope() -> None:
    payload = [
        {"common_name": "*.api.example.com", "name_value": "api.example.com\nAPI.EXAMPLE.COM."},
        {"common_name": "attacker-example.com", "name_value": "example.com.attacker.test\nmail.example.com"},
        {"common_name": "invalid..host", "name_value": "127.0.0.1"},
    ]

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    collector = CrtShCollector(http_client=_mock_http_client(handler))
    result = collector.discover("example.com")

    assert result.succeeded is True
    assert [c.hostname for c in result.candidates] == ["api.example.com", "mail.example.com"]
    assert all(c.source == "ct_crtsh" for c in result.candidates)
    assert [c.hostname for c in result.out_of_scope_candidates] == [
        "attacker-example.com",
        "example.com.attacker.test",
    ]
    assert result.invalid_entries_count == 2


def test_crtsh_handles_empty_results() -> None:
    collector = CrtShCollector(
        http_client=_mock_http_client(lambda _req: httpx.Response(200, json=[])),
        max_retries=0,
    )
    result = collector.discover("example.com")

    assert result.succeeded is True
    assert result.candidates == []
    assert result.raw_record_count == 0
    assert result.error_message is None


def test_crtsh_retries_on_404_and_recovers() -> None:
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(404, text="Not Found")
        return httpx.Response(200, json=[{"common_name": "api.example.com", "name_value": "api.example.com"}])

    collector = CrtShCollector(
        http_client=_mock_http_client(handler),
        max_retries=2,
        retry_backoff_seconds=0.0,
    )
    result = collector.discover("example.com")

    assert calls["count"] == 2
    assert result.succeeded is True
    assert [c.hostname for c in result.candidates] == ["api.example.com"]


def test_crtsh_404_reports_honest_message_without_false_absence() -> None:
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(404, text="Not Found")

    collector = CrtShCollector(
        http_client=_mock_http_client(handler),
        max_retries=1,
        retry_backoff_seconds=0.0,
    )
    result = collector.discover("example.com")

    assert calls["count"] == 2
    assert result.succeeded is False
    assert "404" in (result.error_message or "")
    assert "not proof" in (result.error_message or "").lower()


def test_ct_failure_preserves_dns_discovery_and_prevents_false_removal() -> None:
    from surfaceshift.engine.drift_engine import compare_snapshots

    collector = CrtShCollector(
        http_client=_mock_http_client(lambda _req: httpx.Response(404, text="Not Found")),
        max_retries=0,
    )
    fake_dns = DnsService(
        resolver=_FakeResolver({("example.com", "A"): _FakeAnswer(["93.184.216.34"])})  # type: ignore[arg-type]
    )
    orchestrator = DiscoveryOrchestrator(ct_collector=collector, dns_service=fake_dns)
    report = orchestrator.run("example.com", resolve_dns=True)

    assert report.status == "partial"
    assert report.ct_result.succeeded is False
    by_host = {a.hostname: a for a in report.assets}
    assert by_host["example.com"].classification == "dns_validated"

    # Drift comparison against an earlier complete snapshot must NOT emit conclusive removal
    diff = compare_snapshots(
        base_snapshot_id=1,
        target_snapshot_id=2,
        base_scan_id=1,
        target_scan_id=2,
        base_is_complete=True,
        target_is_complete=False,
        base_discovery_status="ok",
        target_discovery_status="failed",
        base_assets={
            "example.com": {"dns": {"A": ["93.184.216.34"]}, "dns_statuses": {"A": "ok"}},
            "api.example.com": {"dns": {"A": ["93.184.216.35"]}, "dns_statuses": {"A": "ok"}},
        },
        target_assets={"example.com": {"dns": {"A": ["93.184.216.34"]}, "dns_statuses": {"A": "ok"}}},
    )
    assert diff.comparable_for_removals is False
    assert all(e.event_type != "asset_removed_candidate" for e in diff.events)
    assert any(e.event_type == "asset_not_observed_incomplete" and not e.conclusive for e in diff.events)


def test_crtsh_handles_http_error_honestly() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="Bad Gateway")

    collector = CrtShCollector(http_client=_mock_http_client(handler))
    result = collector.discover("example.com")

    assert result.succeeded is False
    assert result.candidates == []
    assert "502" in (result.error_message or "")


def test_crtsh_handles_timeout() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    collector = CrtShCollector(http_client=_mock_http_client(handler), timeout_seconds=2.0)
    result = collector.discover("example.com")

    assert result.succeeded is False
    assert "timed out" in (result.error_message or "").lower()


def test_crtsh_handles_malformed_json() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{not-json")

    collector = CrtShCollector(http_client=_mock_http_client(handler))
    result = collector.discover("example.com")

    assert result.succeeded is False
    assert "malformed json" in (result.error_message or "").lower()


def test_crtsh_enforces_max_response_bytes() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"[" + b"x" * 2048 + b"]")

    collector = CrtShCollector(http_client=_mock_http_client(handler), max_response_bytes=1024)
    result = collector.discover("example.com")

    assert result.succeeded is False
    assert "maximum allowed size" in (result.error_message or "").lower()


class _FakeAnswer(list):
    def __init__(self, items, ttl: int = 300):
        super().__init__(items)
        self.rrset = SimpleNamespace(ttl=ttl)


class _FakeResolver:
    def __init__(self, responses):
        self._responses = responses

    def resolve(self, hostname: str, rtype: str, raise_on_no_answer: bool = True):
        key = (hostname, rtype)
        val = self._responses.get(key)
        if isinstance(val, Exception):
            raise val
        if val is None:
            raise dns.resolver.NoAnswer()
        return val


def test_dns_service_classifies_all_outcomes() -> None:
    fake = _FakeResolver(
        {
            ("example.com", "A"): _FakeAnswer(["93.184.216.34"], ttl=600),
            ("example.com", "MX"): _FakeAnswer([SimpleNamespace(preference=10, exchange="mail.example.com.")]),
            ("example.com", "TXT"): _FakeAnswer([SimpleNamespace(strings=[b"v=spf1 -all"])]),
            ("gone.example.com", "A"): dns.resolver.NXDOMAIN(),
            ("servfail.example.com", "A"): dns.resolver.NoNameservers("SERVFAIL"),
            ("slow.example.com", "A"): dns.resolver.LifetimeTimeout(),
            ("bad.example.com", "A"): dns.exception.FormError("bad packet"),
        }
    )
    svc = DnsService(resolver=fake)  # type: ignore[arg-type]

    assert svc.resolve_record("example.com", "A").status == "ok"
    assert svc.resolve_record("example.com", "A").values == ["93.184.216.34"]
    assert svc.resolve_record("example.com", "MX").values == ["10 mail.example.com"]
    assert svc.resolve_record("example.com", "TXT").values == ["v=spf1 -all"]
    assert svc.resolve_record("gone.example.com", "A").status == "nxdomain"
    assert svc.resolve_record("servfail.example.com", "A").status == "servfail"
    assert svc.resolve_record("slow.example.com", "A").status == "timeout"
    assert svc.resolve_record("bad.example.com", "A").status == "malformed"


def test_ownership_verification_requires_exact_token() -> None:
    token = generate_verification_token()
    record_name = build_verification_record_name("example.com")

    ok_svc = DnsService(
        resolver=_FakeResolver(
            {(record_name, "TXT"): _FakeAnswer([SimpleNamespace(strings=[token.encode("utf-8")])])}
        )  # type: ignore[arg-type]
    )
    ok_res = verify_dns_txt_ownership("example.com", token, ok_svc)
    assert ok_res.verified is True
    assert ok_res.status == "verified"

    wrong_svc = DnsService(
        resolver=_FakeResolver(
            {(record_name, "TXT"): _FakeAnswer([SimpleNamespace(strings=[b"surfaceshift-verification=wrong"])])}
        )  # type: ignore[arg-type]
    )
    wrong_res = verify_dns_txt_ownership("example.com", token, wrong_svc)
    assert wrong_res.verified is False
    assert wrong_res.status == "failed"

    missing_svc = DnsService(resolver=_FakeResolver({(record_name, "TXT"): dns.resolver.NXDOMAIN()}))  # type: ignore[arg-type]
    missing_res = verify_dns_txt_ownership("example.com", token, missing_svc)
    assert missing_res.verified is False
    assert missing_res.status == "failed"


def test_orchestrator_classification_and_no_auto_authorise() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {"common_name": "api.example.com", "name_value": "api.example.com"},
                {"common_name": "old.example.com", "name_value": "old.example.com"},
                {"common_name": "timeout.example.com", "name_value": "timeout.example.com"},
                {"common_name": "attacker-example.com", "name_value": "attacker-example.com"},
            ],
        )

    fake_dns = DnsService(
        resolver=_FakeResolver(
            {
                ("example.com", "A"): _FakeAnswer(["93.184.216.34"]),
                ("api.example.com", "A"): _FakeAnswer(["93.184.216.35"]),
                ("old.example.com", "A"): dns.resolver.NXDOMAIN(),
                ("timeout.example.com", "A"): dns.resolver.LifetimeTimeout(),
            }
        )  # type: ignore[arg-type]
    )
    orchestrator = DiscoveryOrchestrator(
        ct_collector=CrtShCollector(http_client=_mock_http_client(handler)),
        dns_service=fake_dns,
    )
    report = orchestrator.run("example.com")

    by_host = {a.hostname: a for a in report.assets}
    assert by_host["example.com"].classification == "dns_validated"
    assert by_host["api.example.com"].classification == "dns_validated"
    assert by_host["old.example.com"].classification == "unresolved_candidate"
    assert by_host["timeout.example.com"].classification == "failed_lookup"
    assert all(a.authorization_state == "candidate" for a in report.assets)
    assert [o.hostname for o in report.out_of_scope] == ["attacker-example.com"]
    assert report.status == "partial"


def test_classify_dns_results_empty() -> None:
    assert classify_dns_results([]) == "discovered_candidate"
    assert (
        classify_dns_results([DnsLookupResult(hostname="a.test", record_type="A", status="nxdomain")])
        == "unresolved_candidate"
    )
