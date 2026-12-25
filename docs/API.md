# OUTSIGHT (formerly SurfaceShift) — API Reference & Usage Guide (`/api/v1`)

Interactive OpenAPI documentation is served locally at:
- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **ReDoc:** `http://127.0.0.1:8000/redoc`
- **OpenAPI JSON:** `http://127.0.0.1:8000/openapi.json`

---

## 1. Versioning, Binding & Error Format

- **Versioning Strategy:** All endpoints are mounted under `/api/v1`. Breaking changes will be introduced under `/api/v2` while keeping `/api/v1` stable within a major version.
- **Local-First Binding:** Defaults to `127.0.0.1:8000` with CORS restricted to local origins (`http://localhost:5173`, `http://127.0.0.1:5173`). Wildcard `*` and non-local origins are rejected by `Settings`.
- **Standard Error Envelope:**
  ```json
  {
    "error": {
      "code": "ownership_not_verified",
      "message": "Domain ownership must be verified via DNS TXT before active assessment is permitted."
    }
  }
  ```
- **Stable Error Codes:** `http_404`, `validation_error` (`422`), `invalid_domain` (`422`), `invalid_cidr` (`422`), `invalid_date` (`422`), `invalid_job_type` (`422`), `invalid_cadence` (`422`), `ownership_not_verified` (`403`), `out_of_scope` (`403`/`400`), `scope_excluded` (`403`), `confirmation_mismatch` (`400`), `duplicate_investigation` (`409`), `duplicate_job` (`409`), `domain_exists` (`409`), `database_unavailable` (`503`), `internal_server_error` (`500`).

---

## 2. Authentication & Remote Deployment Architecture

OUTSIGHT v0.1.x is designed for **local single-user operation** bound to `127.0.0.1`. No authentication is required on localhost.

If you ever deploy OUTSIGHT for **remote or multi-user access**, place it behind a TLS-terminating reverse proxy with:
- OIDC / OAuth 2.0 or token-based authentication at the gateway.
- Role-based access control (`viewer` read-only vs. `operator` scan/scope management vs. `admin` backup/delete).
- Per-client rate limiting at the reverse proxy (in addition to OUTSIGHT's internal per-host target rate limiting).
- Strict `SURFACESHIFT_CORS_ORIGINS` allowlisting.

---

## 3. Registered Endpoints (57 Paths)

### Health
- `GET /api/v1/health` — app & SQLite state (`empty`, `populated`, `schema_missing`, `unavailable`)
- `GET /api/v1/health/db` — database connectivity (`503` if unavailable or unmigrated)

### Projects & Domains
- `GET /api/v1/projects`, `POST /api/v1/projects`
- `GET /api/v1/domains`, `POST /api/v1/domains`
- `GET /api/v1/domains/{domain_id}`
- `DELETE /api/v1/domains/{domain_id}?confirm_domain=<root_domain>`
- `POST /api/v1/domains/{domain_id}/verify`
- `POST /api/v1/domains/{domain_id}/verification/regenerate`

### Discovery, Assets & Observations
- `POST /api/v1/domains/{domain_id}/discover`
- `GET /api/v1/domains/{domain_id}/assets`
- `GET /api/v1/domains/{domain_id}/assets/{hostname}/history`
- `GET /api/v1/assets` (`domain_id`)
- `GET /api/v1/assets/{asset_id}/observations`

### Active Exposure Assessments *(Verified Domains Only)*
- `POST /api/v1/assets/{asset_id}/assess`
- `POST /api/v1/domains/{domain_id}/assess`

### Explicit Scope Management
- `GET /api/v1/domains/{domain_id}/scope`
- `POST /api/v1/domains/{domain_id}/scope/rules`
- `DELETE /api/v1/domains/{domain_id}/scope/rules/{rule_id}`
- `PUT /api/v1/domains/{domain_id}/scope/permissions`
- `GET /api/v1/domains/{domain_id}/scope/evaluate?hostname=...&ip=...`

### Snapshots & Exposure Drift
- `GET /api/v1/domains/{domain_id}/snapshots`
- `GET /api/v1/snapshots/{snapshot_id}`
- `GET /api/v1/snapshots/compare?base_id={id}&target_id={id}`
- `GET /api/v1/domains/{domain_id}/drift/new`
- `GET /api/v1/domains/{domain_id}/drift/changed`
- `GET /api/v1/domains/{domain_id}/drift/removed`

### Findings & Risk Overview
- `GET /api/v1/findings` (`domain_id`)
- `GET /api/v1/findings/overview` (`domain_id`)
- `GET /api/v1/findings/{finding_id}`
- `PATCH /api/v1/findings/{finding_id}`

### Investigations
- `GET /api/v1/domains/{domain_id}/investigations` (rule-based candidates)
- `GET /api/v1/investigations` (`domain_id`, `status`, `severity`, `q`)
- `POST /api/v1/investigations`
- `GET /api/v1/investigations/{investigation_id}`
- `PATCH /api/v1/investigations/{investigation_id}`
- `POST /api/v1/investigations/{investigation_id}/notes`
- `POST /api/v1/investigations/{investigation_id}/link`

### Background Jobs & Monitoring Schedules
- `GET /api/v1/jobs`, `POST /api/v1/jobs`
- `GET /api/v1/jobs/{job_id}`
- `POST /api/v1/jobs/{job_id}/cancel`, `POST /api/v1/jobs/{job_id}/retry`
- `GET /api/v1/schedules`, `POST /api/v1/schedules`
- `PATCH /api/v1/schedules/{schedule_id}`, `DELETE /api/v1/schedules/{schedule_id}`
- `POST /api/v1/schedules/{schedule_id}/pause`, `POST /api/v1/schedules/{schedule_id}/resume`
- `GET /api/v1/schedules/{schedule_id}/history`
- `POST /api/v1/schedules/dispatch`

### Notifications, Audit Log, Backups, Graph & Reports
- `GET /api/v1/notifications`, `GET /api/v1/notifications/unread-count`
- `POST /api/v1/notifications/{notification_id}/read`, `POST /api/v1/notifications/read-all`
- `GET /api/v1/notifications/preferences`, `PUT /api/v1/notifications/preferences`
- `GET /api/v1/audit` (`event_type`, `result`, `object_type`, `q`) — read-only
- `GET /api/v1/audit/export?format=json|csv`
- `GET /api/v1/backups`, `POST /api/v1/backups`
- `POST /api/v1/backups/{filename}/validate`, `POST /api/v1/backups/{filename}/restore`
- `GET /api/v1/overview`, `GET /api/v1/scans`
- `GET /api/v1/graph` (`domain_id`, `limit`, `base_snapshot_id`, `target_snapshot_id`)
- `GET /api/v1/reports/export?format=json|csv|pdf` (`domain_id`, `date_from`, `date_to`, `base_snapshot_id`, `target_snapshot_id`)

---

## 4. Example Requests

### Health Check
```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
```

### Queue a Passive Discovery Job
```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/jobs `
  -ContentType "application/json" `
  -Body '{"domain_id": 1, "job_type": "domain_discovery"}'
```

### Export JSON Report with Date Range
```powershell
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/reports/export?format=json&date_from=2026-01-01"
```
