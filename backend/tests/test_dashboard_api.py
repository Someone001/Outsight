"""Tests for dashboard overview, assets, graph, findings, and report export endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_dashboard_empty_database_endpoints(test_client: TestClient) -> None:
    ov = test_client.get("/api/v1/overview")
    assert ov.status_code == 200
    assert ov.json()["registered_domains"] == 0
    assert ov.json()["total_assets"] == 0
    assert ov.json()["recent_scans"] == []

    assert test_client.get("/api/v1/assets").json() == []
    assert test_client.get("/api/v1/scans").json() == []
    assert test_client.get("/api/v1/findings").json() == []
    graph = test_client.get("/api/v1/graph").json()
    assert graph["nodes"] == []
    assert graph["edges"] == []
    assert graph["truncated"] is False
    assert graph["compare_mode"] is False


def test_report_exports_json_csv_and_pdf(test_client: TestClient) -> None:
    r_json = test_client.get("/api/v1/reports/export?format=json")
    assert r_json.status_code == 200
    assert r_json.headers["content-type"].startswith("application/json")
    assert r_json.json()["summary"]["assets"] == 0

    r_csv = test_client.get("/api/v1/reports/export?format=csv")
    assert r_csv.status_code == 200
    assert r_csv.headers["content-type"].startswith("text/csv")
    assert "hostname,asset_type" in r_csv.text

    r_pdf = test_client.get("/api/v1/reports/export?format=pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"].startswith("application/pdf")
    assert r_pdf.content.startswith(b"%PDF")
