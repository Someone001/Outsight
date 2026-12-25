# Changelog

All notable changes to **OUTSIGHT** (formerly *SurfaceShift*) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-12-26

Initial public open-source release (local-first single-user edition).

### Implemented Functionality

- **Core Foundation & Persistence:** FastAPI backend (`/api/v1/*`), React 19 + TypeScript + Vite + Tailwind CSS frontend, SQLAlchemy 2 ORM, 10 Alembic migrations (`0001_initial_schema` → `0010_audit_events`, 27 tables), local SQLite persistence, structured JSON logging, centralised error envelope, local-only CORS, defensive HTTP headers, and health checks distinguishing `empty`, `populated`, `schema_missing`, and `unavailable` database states.
- **Domain Lifecycle & Ownership Verification:** Domain registration, cryptographic DNS TXT verification (`_surfaceshift-verify.<domain>`), token regeneration (invalidating previous tokens and revoking active assessment permissions immediately), and transactional domain deletion with typed confirmation.
- **Explicit Scope Management:** Per-domain included/excluded hostnames, IP/CIDR exclusions, permitted assessment types, and modification history.
- **Passive Asset Discovery:** Configurable `crt.sh` Certificate Transparency collector (with URL encoding, retries, backoff, timeouts, and response-size caps) and `dnspython` resolver (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`), plus standalone CLI (`python -m surfaceshift.cli`).
- **Active Exposure Assessment:** SSRF- and DNS-rebinding-guarded `HttpAssessor` and `TlsInspector` wired to API and UI with IP pinning, `trust_env=False`, manual redirect revalidation, HTTP security header inspection, and real TLS certificate validation.
- **Historical Snapshots & Exposure Drift:** Immutable snapshots preserving scan/source completeness and deterministic drift comparison across assets, DNS, HTTP/HTTPS, and TLS without generating false removal events from failed or partial scans.
- **Findings Lifecycle & Investigation Management:** Deterministic evidence-backed findings with independent severity and confidence, deduplication, status lifecycle (`Open`, `Acknowledged`, `In progress`, `Resolved`, `Accepted risk`, `False positive`), and full investigation management (analyst notes, linked evidence/assets, timelines, resolution/dismissal).
- **Background Worker & Scheduled Monitoring:** Persistent SQLite-backed job queue (`python -m surfaceshift.worker`) with retries, backoff, cancellation, concurrency limits, and crash recovery, plus independent schedules (6h, 12h, daily, weekly, custom).
- **Infrastructure Graph:** Interactive SVG graph with zoom, pan, search, filtering, evidence inspection, node limits, and export.
- **Notifications & Immutable Audit Log:** In-app notification centre with unread counts and idempotent event handling, plus append-only audit log with sensitive-data redaction.
- **Reporting & Exports:** Structured PDF (ReportLab), JSON, and CSV exports (with CSV formula-injection neutralisation) covering domain overview, assets, DNS, HTTP/TLS, findings, drift, investigations, evidence, and limitations.
- **Backup & Recovery:** Safe SQLite backup, integrity/schema validation, pre-restore safety backup, and local restore workflow.
- **Frontend UI Redesign:** Dark-first interface across Overview, Domains & Scans, Assets, Asset Detail, Drift Timeline, Infrastructure Graph, Monitoring/Schedules, Findings, Investigations, Notifications, Audit Log, Reports, and Settings.
- **Installation & CI:** `scripts/start-windows.ps1`, `scripts/start-linux.sh`, `docker-compose.yml` with healthchecks and persistent volume, complete `backend/.env.example`, GitHub Actions CI, MIT license, and documentation.

### Installation Requirements

- Python `3.12+` (`pip install -e ".[dev]"` inside `backend/`)
- Node.js `22+` / npm (`npm install` inside `frontend/`)
- Optional: Docker with Compose plugin (manifests provided, not runtime-tested in this release environment)

### Security Considerations

- Designed strictly for defensive monitoring of explicitly authorised domains.
- Binds to `127.0.0.1` by default with no built-in multi-user authentication or RBAC.
- Automated tests pass, but `0.1.0` has not undergone an independent third-party penetration test or security certification.

### Known Limitations

- Public `crt.sh` CT source can experience HTTP `404`/`502` or timeouts; DNS discovery proceeds independently and scans are honestly marked `partial`.
- Linux startup script and Docker Compose runtime execution have not been tested directly in this Windows workspace.
- Internal Python package, CLI, and env var prefix remain `surfaceshift`.

### Future Roadmap

- Runtime verification on Linux and Docker Desktop/Engine.
- Additional optional free passive CT/discovery sources.
- Optional authentication/RBAC for self-hosted team deployments.
- Continued UI, accessibility, and documentation polish.
