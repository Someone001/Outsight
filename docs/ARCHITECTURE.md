# OUTSIGHT — System Architecture

> **Status:** Implemented (`v0.1.0` Public Beta — Local-First Single-User Edition; formerly *SurfaceShift*)

## 1. Architectural Goals

- **Local-first & zero-cost**: Single-user or small-team local operation backed by SQLite.
- **CLI-independent engine**: All discovery, resolution, assessment, drift, finding, and reporting logic lives in a pure Python engine package (`surfaceshift_engine` / `backend/app/engine`), callable from both the FastAPI server and a standalone CLI (`typer` or `argparse`).
- **Clear separation of concerns**: Strict boundaries between API routes, orchestration/services, network probes, drift/finding engines, persistence, and presentation.
- **Fail-safe networking**: Every outbound active request passes through a centralised network guard that resolves DNS, validates destination IPs, and pins the connection to avoid DNS rebinding.

## 2. High-Level Component Diagram

```mermaid
flowchart TD
    UI["React + TypeScript + Vite Frontend"] -->|REST JSON / Localhost| API["FastAPI API Layer"]
    CLI["CLI Runner"] --> ORCH["Scan Orchestrator Service"]
    API --> ORCH
    API --> REPO["Repository / SQLAlchemy Layer"]
    ORCH --> SCOPE["Scope & Ownership Verifier"]
    ORCH --> DISC["Discovery Service (CT Logs)"]
    ORCH --> DNS["DNS Resolver Service (dnspython)"]
    ORCH --> HTTP["HTTP/HTTPS Assessor (httpx)"]
    ORCH --> TLS["TLS Certificate Inspector (ssl / cryptography)"]
    ORCH --> GUARD["Safe Network Guard (SSRF / Rebinding / Rate Limit)"]
    DNS --> GUARD
    HTTP --> GUARD
    TLS --> GUARD
    ORCH --> DRIFT["Drift Detection Engine"]
    ORCH --> FIND["Evidence-Backed Finding Engine"]
    ORCH --> REPORT["Report Generator (ReportLab / JSON / CSV)"]
    ORCH --> REPO
    REPO --> DB[("SQLite Local Database")]
```

## 3. Proposed Folder Structure

```text
surfaceshift/
├── README.md
├── docs/
│   ├── ARCHITECTURE.md
│   ├── PRODUCT_SPEC.md
│   ├── SECURITY.md
│   ├── DATA_SOURCES.md
│   └── DEVELOPMENT_ROADMAP.md
├── backend/
│   ├── pyproject.toml
│   ├── src/
│   │   └── surfaceshift/
│   │       ├── __init__.py
│   │       ├── cli.py                  # Standalone CLI entrypoint
│   │       ├── config.py               # Settings, timeouts, rate limits, data dir
│   │       ├── api/
│   │       │   ├── app.py              # FastAPI app factory, CORS (localhost only)
│   │       │   ├── deps.py             # DB session & service dependencies
│   │       │   └── routes/
│   │       │       ├── domains.py      # Root domains & TXT verification
│   │       │       ├── assets.py       # Discovered candidates & authorised inventory
│   │       │       ├── scans.py        # Scan runs & status
│   │       │       ├── snapshots.py    # Historical snapshots & comparisons
│   │       │       ├── drift.py        # Drift events & filters
│   │       │       ├── findings.py     # Evidence-backed findings & investigation queue
│   │       │       ├── graph.py        # Nodes & edges for infrastructure mapping
│   │       │       └── reports.py      # PDF / JSON / CSV generation & download
│   │       ├── db/
│   │       │   ├── base.py             # SQLAlchemy declarative base & engine
│   │       │   ├── models.py           # ORM models
│   │       │   ├── migrations/         # Alembic migrations
│   │       │   └── repositories.py     # Parameterised DB access layer
│   │       ├── schemas/                # Pydantic request/response contracts
│   │       ├── security/
│   │       │   ├── scope.py            # Hostname normalisation & suffix/scope validation
│   │       │   ├── net_guard.py        # IP range checks (private/loopback/link-local/metadata)
│   │       │   ├── ownership.py        # DNS TXT challenge generator & verifier
│   │       │   └── rate_limiter.py     # Per-host & global token-bucket limiter
│   │       ├── engine/
│   │       │   ├── discovery/
│   │       │   │   └── crtsh.py        # Certificate Transparency passive collector
│   │       │   ├── dns_service.py      # dnspython A/AAAA/CNAME/MX/NS/TXT resolution
│   │       │   ├── http_assessor.py    # httpx safe GET/HEAD, redirects, security headers
│   │       │   ├── tls_inspector.py    # Peer cert extraction & cryptography parsing
│   │       │   ├── drift_engine.py     # Pure snapshot diffing logic
│   │       │   ├── finding_engine.py   # Rule-based findings & stale/dangling checks
│   │       │   └── orchestrator.py     # Coordinates a full scan run & records snapshots
│   │       └── reporting/
│   │           ├── json_report.py
│   │           ├── csv_report.py
│   │           └── pdf_report.py       # ReportLab PDF builder
│   └── tests/
│       ├── unit/
│       ├── integration/
│       └── fixtures/                   # Recorded real-format responses (no prod mocks)
└── frontend/
    ├── package.json
    ├── vite.config.ts
    ├── tsconfig.json
    ├── index.html
    └── src/
        ├── main.tsx
        ├── App.tsx
        ├── api/                        # Typed REST client
        ├── pages/                      # Domains, Assets, Scans, Drift, Graph, Queue, Reports
        ├── components/                 # Tables, EvidenceDrawer, DiffView, StatusBadges
        └── tests/                      # Vitest + React Testing Library
```

## 4. Database Schema (SQLite + SQLAlchemy)

All timestamps are stored as ISO-8601 UTC strings (or SQLite `DATETIME`). Foreign keys are enforced (`PRAGMA foreign_keys = ON`).

### Core Tables

1. **`domains`**
   - `id` (INTEGER PK)
   - `root_domain` (TEXT UNIQUE NOT NULL) — normalised lowercase punycode FQDN
   - `verification_token` (TEXT NOT NULL) — random cryptographic challenge string
   - `verification_record_name` (TEXT NOT NULL) — e.g. `_surfaceshift-verify.<root_domain>`
   - `verification_status` (TEXT NOT NULL) — `pending` | `verified` | `failed` | `revoked`
   - `verified_at` (DATETIME NULL)
   - `last_verification_check_at` (DATETIME NULL)
   - `is_active_scan_allowed` (BOOLEAN NOT NULL DEFAULT 0)
   - `created_at` (DATETIME NOT NULL)

2. **`assets`**
   - `id` (INTEGER PK)
   - `domain_id` (INTEGER FK -> `domains.id` ON DELETE CASCADE)
   - `hostname` (TEXT NOT NULL) — normalised FQDN
   - `source` (TEXT NOT NULL) — e.g. `ct_crtsh`, `manual`, `dns_cname_ref`
   - `authorization_state` (TEXT NOT NULL) — `candidate` | `authorised` | `excluded`
   - `lifecycle_state` (TEXT NOT NULL) — `discovered` | `active` | `stale_candidate` | `unreachable` | `retired`
   - `first_seen_at` (DATETIME NOT NULL)
   - `last_seen_at` (DATETIME NOT NULL)
   - `consecutive_failures` (INTEGER NOT NULL DEFAULT 0)
   - UNIQUE(`domain_id`, `hostname`)

3. **`scan_runs`**
   - `id` (INTEGER PK)
   - `domain_id` (INTEGER FK -> `domains.id` ON DELETE CASCADE)
   - `trigger_type` (TEXT NOT NULL) — `manual` | `cli` | `scheduled`
   - `scan_mode` (TEXT NOT NULL) — `passive_only` | `full_assessment`
   - `status` (TEXT NOT NULL) — `queued` | `running` | `completed` | `partial` | `failed` | `cancelled`
   - `started_at` (DATETIME NULL)
   - `finished_at` (DATETIME NULL)
   - `config_json` (TEXT NOT NULL) — timeouts, rate limit, enabled modules
   - `error_summary` (TEXT NULL)

4. **`snapshots`**
   - `id` (INTEGER PK)
   - `scan_run_id` (INTEGER FK -> `scan_runs.id` ON DELETE CASCADE)
   - `domain_id` (INTEGER FK -> `domains.id` ON DELETE CASCADE)
   - `snapshot_hash` (TEXT NOT NULL) — deterministic SHA-256 of canonical snapshot state
   - `asset_count` (INTEGER NOT NULL)
   - `created_at` (DATETIME NOT NULL)

5. **`dns_records`**
   - `id` (INTEGER PK)
   - `snapshot_id` (INTEGER FK -> `snapshots.id` ON DELETE CASCADE)
   - `asset_id` (INTEGER FK -> `assets.id` ON DELETE CASCADE)
   - `record_type` (TEXT NOT NULL) — `A` | `AAAA` | `CNAME` | `MX` | `NS` | `TXT`
   - `value` (TEXT NOT NULL)
   - `ttl` (INTEGER NULL)
   - `resolution_status` (TEXT NOT NULL) — `ok` | `nxdomain` | `servfail` | `timeout` | `no_answer` | `blocked_scope`
   - `resolved_at` (DATETIME NOT NULL)
   - `error_detail` (TEXT NULL)

6. **`http_observations`**
   - `id` (INTEGER PK)
   - `snapshot_id` (INTEGER FK -> `snapshots.id` ON DELETE CASCADE)
   - `asset_id` (INTEGER FK -> `assets.id` ON DELETE CASCADE)
   - `scheme` (TEXT NOT NULL) — `http` | `https`
   - `port` (INTEGER NOT NULL)
   - `target_ip` (TEXT NULL) — exact IP connected to
   - `outcome` (TEXT NOT NULL) — `ok` | `timeout` | `connection_refused` | `tls_error` | `blocked_ssrf` | `blocked_scope` | `http_error`
   - `status_code` (INTEGER NULL)
   - `final_url` (TEXT NULL)
   - `redirect_chain_json` (TEXT NOT NULL DEFAULT '[]')
   - `security_headers_json` (TEXT NOT NULL DEFAULT '{}')
   - `response_time_ms` (INTEGER NULL)
   - `observed_at` (DATETIME NOT NULL)
   - `error_detail` (TEXT NULL)

7. **`tls_observations`**
   - `id` (INTEGER PK)
   - `snapshot_id` (INTEGER FK -> `snapshots.id` ON DELETE CASCADE)
   - `asset_id` (INTEGER FK -> `assets.id` ON DELETE CASCADE)
   - `port` (INTEGER NOT NULL)
   - `target_ip` (TEXT NULL)
   - `outcome` (TEXT NOT NULL) — `ok` | `timeout` | `handshake_failed` | `invalid_cert` | `blocked_ssrf`
   - `sha256_fingerprint` (TEXT NULL)
   - `subject_cn` (TEXT NULL)
   - `san_json` (TEXT NOT NULL DEFAULT '[]')
   - `issuer` (TEXT NULL)
   - `not_before` (DATETIME NULL)
   - `not_after` (DATETIME NULL)
   - `tls_version` (TEXT NULL)
   - `is_self_signed` (BOOLEAN NULL)
   - `observed_at` (DATETIME NOT NULL)
   - `error_detail` (TEXT NULL)

8. **`drift_events`**
   - `id` (INTEGER PK)
   - `domain_id` (INTEGER FK -> `domains.id` ON DELETE CASCADE)
   - `base_snapshot_id` (INTEGER FK -> `snapshots.id` ON DELETE CASCADE)
   - `target_snapshot_id` (INTEGER FK -> `snapshots.id` ON DELETE CASCADE)
   - `asset_id` (INTEGER FK -> `assets.id` ON DELETE SET NULL)
   - `hostname` (TEXT NOT NULL)
   - `event_type` (TEXT NOT NULL) — `asset_added` | `asset_removed` | `dns_changed` | `http_state_changed` | `tls_changed` | `header_changed` | `service_changed`
   - `severity_hint` (TEXT NOT NULL) — `info` | `low` | `medium` | `high`
   - `previous_value_json` (TEXT NULL)
   - `new_value_json` (TEXT NULL)
   - `detected_at` (DATETIME NOT NULL)

9. **`findings`**
   - `id` (INTEGER PK)
   - `domain_id` (INTEGER FK -> `domains.id` ON DELETE CASCADE)
   - `asset_id` (INTEGER FK -> `assets.id` ON DELETE CASCADE)
   - `snapshot_id` (INTEGER FK -> `snapshots.id` ON DELETE CASCADE)
   - `rule_id` (TEXT NOT NULL) — e.g. `tls_expiring_soon`, `missing_hsts`, `dangling_cname_candidate`, `stale_dev_env`
   - `category` (TEXT NOT NULL) — `exposure` | `tls` | `headers` | `dns` | `forgotten_infra`
   - `severity` (TEXT NOT NULL) — `info` | `low` | `medium` | `high`
   - `status` (TEXT NOT NULL) — `open` | `acknowledged` | `resolved` | `false_positive`
   - `title` (TEXT NOT NULL)
   - `summary` (TEXT NOT NULL)
   - `evidence_json` (TEXT NOT NULL) — structured raw evidence references
   - `first_detected_at` (DATETIME NOT NULL)
   - `last_detected_at` (DATETIME NOT NULL)

10. **`reports`**
    - `id` (INTEGER PK)
    - `domain_id` (INTEGER FK -> `domains.id` ON DELETE CASCADE)
    - `base_snapshot_id` (INTEGER FK -> `snapshots.id` ON DELETE SET NULL)
    - `target_snapshot_id` (INTEGER FK -> `snapshots.id` ON DELETE CASCADE)
    - `format` (TEXT NOT NULL) — `pdf` | `json` | `csv`
    - `file_path` (TEXT NOT NULL)
    - `sha256_checksum` (TEXT NOT NULL)
    - `created_at` (DATETIME NOT NULL)

## 5. REST API Surface

Base path: `/api/v1` (bound to `127.0.0.1` by default).

- **Domains & Authorisation**
  - `GET /api/v1/domains` — list registered root domains
  - `POST /api/v1/domains` — register a root domain & generate DNS TXT challenge
  - `GET /api/v1/domains/{domain_id}` — domain detail & verification status
  - `POST /api/v1/domains/{domain_id}/verify` — perform live DNS TXT verification
  - `DELETE /api/v1/domains/{domain_id}` — remove domain and local data
- **Assets**
  - `GET /api/v1/domains/{domain_id}/assets` — filter by `authorization_state`, `lifecycle_state`, `q`
  - `POST /api/v1/domains/{domain_id}/assets/{asset_id}/authorise` — promote candidate to authorised (requires verified root domain)
  - `POST /api/v1/domains/{domain_id}/assets/{asset_id}/exclude` — exclude hostname from scans
  - `POST /api/v1/domains/{domain_id}/assets` — manually add an in-scope hostname
- **Scans & Snapshots**
  - `POST /api/v1/domains/{domain_id}/scans` — start `passive_only` or `full_assessment` scan
  - `GET /api/v1/scans/{scan_id}` — poll scan status & summary
  - `POST /api/v1/scans/{scan_id}/cancel` — request cancellation
  - `GET /api/v1/domains/{domain_id}/snapshots` — list snapshots
  - `GET /api/v1/snapshots/compare?base_id=...&target_id=...` — compute or retrieve diff
- **Drift, Findings & Investigation Queue**
  - `GET /api/v1/domains/{domain_id}/drift` — filter drift events by type/snapshot/date
  - `GET /api/v1/domains/{domain_id}/findings` — list evidence-backed findings
  - `PATCH /api/v1/findings/{finding_id}` — update triage status (`acknowledged`, `resolved`, `false_positive`)
- **Infrastructure Graph**
  - `GET /api/v1/domains/{domain_id}/graph?snapshot_id=...` — nodes (domain, hostname, ip, service) and typed edges
- **Reports**
  - `POST /api/v1/domains/{domain_id}/reports` — generate PDF, JSON, or CSV report
  - `GET /api/v1/reports/{report_id}/download` — stream generated file
- **Health**
  - `GET /api/v1/health` — engine, DB, and version status

## 6. Core Workflows

### A. Passive Discovery Workflow
1. User registers `example.org` (root domain stored normalised).
2. `passive_only` scan queries public CT source (`crt.sh`) with strict timeout and response-size cap.
3. Returned CN/SAN names are stripped of wildcards (`*.`), lowercased, converted to IDNA ASCII, and validated against the exact root domain suffix boundary.
4. Valid hostnames are stored as `authorization_state = 'candidate'`. They are **never** actively scanned automatically.

### B. Authorisation & Verification Workflow
1. User adds the DNS TXT record `_surfaceshift-verify.<root_domain>` containing the generated random token.
2. User triggers verification; `dnspython` resolves authoritative/recursive TXT records.
3. Only if an exact match is found does `is_active_scan_allowed` become `true`.
4. User explicitly authorises selected candidate assets (or bulk-authorises verified in-scope candidates).

### C. Active Assessment Workflow
1. For each `authorised` asset, enforce rate limit (token bucket).
2. Resolve DNS (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`) and record explicit outcomes (`ok`, `nxdomain`, `timeout`, `servfail`).
3. Validate resolved IP(s) with `net_guard`. Reject loopback, RFC1918 private, link-local, multicast, reserved, and cloud metadata IPs.
4. Perform HTTP/HTTPS requests using pinned resolved IP (preventing DNS rebinding), checking **every redirect hop** against both scope rules and `net_guard`.
5. Inspect TLS certificate on HTTPS port using Python `ssl` + `cryptography`.
6. Persist immutable `snapshot` rows, run `drift_engine` against previous snapshot, and run `finding_engine` using stored observations as evidence.

## 7. Frontend Graph Visualisation Choice

Recommended free, actively maintained library: **React Flow** (`@xyflow/react`) for interactive node-edge graphs (domain → hostname → IP → service) with built-in zoom/pan, custom nodes, and React 19/TypeScript support — or **Cytoscape.js** if very large graphs (1,000+ nodes) are prioritised. Final choice to be confirmed before Phase 4.
