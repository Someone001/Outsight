"""Tests validating OpenAPI schema generation and API versioning."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_openapi_schema_generates_and_uses_v1_prefix(test_client: TestClient) -> None:
    resp = test_client.get("/openapi.json")
    assert resp.status_code == 200
    schema = resp.json()
    assert schema["info"]["version"] == "0.1.0"
    paths = list(schema["paths"].keys())
    assert len(paths) >= 50
    assert all(p.startswith("/api/v1/") for p in paths)
    # Audit log must remain read-only (no DELETE/PATCH/PUT/POST on /api/v1/audit)
    assert set(schema["paths"]["/api/v1/audit"].keys()) == {"get"}
    assert set(schema["paths"]["/api/v1/audit/export"].keys()) == {"get"}
