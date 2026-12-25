"""Tests for upgraded OUTSIGHT executive/technical JSON, CSV, and PDF report exports."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_upgraded_report_sections_and_date_validation(test_client: TestClient) -> None:
    r = test_client.get("/api/v1/reports/export?format=json")
    assert r.status_code == 200
    body = r.json()
    for section in (
        "executive_summary",
        "domains",
        "assets",
        "dns_infrastructure",
        "http_assessments",
        "tls_observations",
        "findings",
        "investigation_status",
        "drift_observations",
        "warnings",
        "limitations",
    ):
        assert section in body

    bad_date = test_client.get("/api/v1/reports/export?format=json&date_from=not-a-date")
    assert bad_date.status_code == 422

    pdf = test_client.get("/api/v1/reports/export?format=pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")

    csv_resp = test_client.get("/api/v1/reports/export?format=csv")
    assert csv_resp.status_code == 200
    assert "finding_id,rule_id,severity" in csv_resp.text
