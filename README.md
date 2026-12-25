# OUTSIGHT

**Open-source, local-first External Attack Surface Monitoring and Infrastructure Drift Detection.**

> **Release:** `v0.1.0` — Local-first, single-user **Public Beta** (MIT License). Formerly named *SurfaceShift*. The internal Python package, CLI entrypoints, `SURFACESHIFT_*` environment variable prefix, and DNS TXT verification prefix remain `surfaceshift` for backwards compatibility.

---

## Problem Statement

Security teams and independent domain owners routinely lose visibility into their internet-facing footprint as DNS records shift, subdomains are added or forgotten, certificates approach expiry, and HTTP/TLS configurations drift. Most attack-surface tools require paid subscriptions, cloud accounts, or third-party API keys that send infrastructure inventory data off-premises.

OUTSIGHT solves this with a **local-first, zero-paid-dependency** platform designed around **historical exposure drift detection** — not just one-off subdomain enumeration.

## Product Overview

OUTSIGHT monitors explicitly authorised domains, persists immutable historical snapshots in a local SQLite database, and deterministically compares snapshots to surface real, evidence-backed infrastructure changes over time.

It is intended strictly for **defensive monitoring of infrastructure you own or have explicit written permission to assess**.

## Key Capabilities

- **Domain Lifecycle & Ownership Verification** — Register root domains, verify ownership via a cryptographically random DNS TXT challenge (`_surfaceshift-verify.<domain>`), regenerate tokens (immediately invalidating prior tokens and revoking active assessment permissions), and transactionally delete domains with confirmation.
- **Explicit Scope Management** — Separate passive discovery from active assessment. Manage included/excluded hostnames, IP/CIDR exclusions, permitted assessment types, and scope-change history.
- **Passive Asset Discovery** — Certificate Transparency discovery (`crt.sh` with retries, timeouts, and size caps) plus real `dnspython` resolution for `A`, `AAAA`, `CNAME`, `MX`, `NS`, and `TXT` records.
- **Active Exposure Assessment (SSRF-Guarded)** — Manual and background HTTP/HTTPS availability, redirect chain inspection, security header checks, and real TLS certificate inspection (issuer, subject, SANs, expiry, hostname match, verification errors).
- **Immutable Snapshots & Exposure Drift Engine** — Never overwrites history. Compares two snapshots deterministically to detect added/removed/returning assets, DNS changes, HTTP/HTTPS state changes, and TLS changes — without turning failed or incomplete scans into false removal events.
- **Findings Lifecycle & Investigations** — Deterministic, evidence-backed findings (`Open`, `Acknowledged`, `In progress`, `Resolved`, `Accepted risk`, `False positive`) separated by independent **severity** and **confidence**, plus an investigation management workflow for analyst notes, timelines, and resolution.
- **Background Worker & Scheduled Monitoring** — Local SQLite-backed job queue (`python -m surfaceshift.worker`) with retries, cancellation, concurrency limits, crash recovery, and configurable schedules (6h, 12h, daily, weekly, or custom interval).
- **Interactive Infrastructure Graph** — Visualise verified DNS and asset relationships with zoom, pan, search, filtering, evidence inspection, node caps, and export.
- **Notifications & Immutable Audit Log** — In-app notification centre for critical changes and certificate expiry, plus an append-only audit event log with sensitive-data redaction.
- **Reporting & Exports** — Structured PDF (ReportLab), JSON, and CSV exports (with CSV formula-injection neutralisation) covering domain overview, assets, DNS, HTTP/TLS, findings, drift, investigations, evidence, and explicit assessment limitations.
- **Backup & Recovery** — Safe SQLite backup creation, integrity/schema validation, pre-restore safety backups, and local restore workflow.

## Architecture Overview

```text
React + TypeScript + Vite (127.0.0.1:5173)
              │
              ▼  /api/v1/* (local CORS only)
FastAPI Backend (127.0.0.1:8000)
  ├── Security Guards (scope boundary, TXT ownership, SSRF/IP pinning, rate limits)
  ├── Engines (crt.sh CT, DNS, HTTP, TLS, Drift, Findings, Investigations, Audit, Backup)
  ├── SQLite-Backed Job Queue & Scheduler ◄── python -m surfaceshift.worker
  └── SQLAlchemy + Alembic ──► SQLite (backend/data/surfaceshift.db)
```

For full details, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Screenshots

> **Note:** These screenshots were captured from a running local OUTSIGHT `v0.1.0` instance (`1440×900`, headless Chrome) populated with **synthetic example data** (`example.org` / `example.net`, RFC 2606 / RFC 5737 documentation addresses, and placeholder demo tokens). They do **not** represent live scan results.

| Overview Dashboard | Domains & Scan Management |
| :---: | :---: |
| ![OUTSIGHT Overview Dashboard](docs/images/01-overview.png) | ![OUTSIGHT Domains and Scans](docs/images/02-domains-and-scans.png) |

| Asset Inventory | Asset Details & Observations |
| :---: | :---: |
| ![OUTSIGHT Asset Inventory](docs/images/03-assets-inventory.png) | ![OUTSIGHT Asset Details](docs/images/04-asset-details.png) |

| Findings & Risk Overview | Investigations |
| :---: | :---: |
| ![OUTSIGHT Findings](docs/images/05-findings.png) | ![OUTSIGHT Investigations](docs/images/06-investigations.png) |

| Infrastructure Graph | Monitoring & Schedules |
| :---: | :---: |
| ![OUTSIGHT Infrastructure Graph](docs/images/07-infrastructure-graph.png) | ![OUTSIGHT Monitoring and Schedules](docs/images/08-monitoring-schedules.png) |

| Reports & Exports |
| :---: |
| ![OUTSIGHT Reports](docs/images/09-reports.png) |

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Python 3.12+, FastAPI, Uvicorn, Pydantic, pydantic-settings, SQLAlchemy 2, Alembic, SQLite, dnspython, httpx, cryptography, ReportLab |
| **Frontend** | React 19, TypeScript 5, Vite 6, Tailwind CSS 4, React Router 7 |
| **Testing** | pytest (backend), Vitest + React Testing Library + jsdom (frontend) |

## Installation

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for platform-specific notes.

### Windows (PowerShell) — *Verified*

```powershell
cd backend
python -m pip install -e ".[dev]"
cd ..\frontend
npm install
cd ..

powershell -ExecutionPolicy Bypass -File .\scripts\start-windows.ps1
```

Optional background worker (in a second PowerShell window):

```powershell
cd backend
python -m surfaceshift.worker
```

### Linux (Bash) — *Script provided; not runtime-tested on Linux in this workspace*

```bash
cd backend && python3 -m pip install -e ".[dev]"
cd ../frontend && npm install
cd ..
chmod +x scripts/start-linux.sh
./scripts/start-linux.sh
```

### Docker Compose — *Manifests provided; not runtime-tested here (no local Docker daemon)*

```bash
docker compose up --build
```

Binds strictly to `127.0.0.1:8000` (backend) and `127.0.0.1:5173` (frontend) with persistent volume `outsight_data`.

## Configuration

Copy [backend/.env.example](backend/.env.example) to `backend/.env` to override defaults. Key variables:

- `SURFACESHIFT_HOST` / `SURFACESHIFT_PORT` — Defaults to `127.0.0.1:8000` (loopback only).
- `SURFACESHIFT_DATABASE_URL` — Defaults to `sqlite:///./data/surfaceshift.db` (SQLite only).
- `SURFACESHIFT_CORS_ORIGINS` — Allowed local frontend origins.
- `SURFACESHIFT_CT_SOURCE_URL`, `SURFACESHIFT_CT_TIMEOUT_SECONDS`, `SURFACESHIFT_CT_MAX_RETRIES` — Passive CT settings.
- `SURFACESHIFT_DNS_TIMEOUT_SECONDS`, `SURFACESHIFT_DNS_NAMESERVERS` — DNS resolver settings.
- `SURFACESHIFT_DISCOVERY_RATE_LIMIT_SECONDS` — Minimum delay between outbound requests.

## Usage Guide

1. Start the backend and frontend (and optionally `python -m surfaceshift.worker` for queued/scheduled jobs).
2. Open `http://127.0.0.1:5173` in your browser.
3. Go to **Domains & Scans**, register a domain you own or are authorised to assess.
4. Publish the displayed DNS TXT record (`_surfaceshift-verify.<domain>`) and run **Verify Ownership**.
5. Run **Passive Discovery** (`crt.sh` + DNS) to populate assets and create an initial snapshot.
6. Configure scope exclusions if needed, then trigger **HTTP/HTTPS/TLS Assessment** for authorised assets.
7. Run subsequent scans to inspect **Exposure Drift**, **Findings**, **Investigations**, and **Infrastructure Graph**.
8. Export PDF, JSON, or CSV reports from **Reports**, and manage local SQLite backups from **Settings**.

CLI usage:

```powershell
cd backend
python -m surfaceshift.cli challenge your-domain.example
python -m surfaceshift.cli verify your-domain.example "surfaceshift-verification=<token>"
python -m surfaceshift.cli discover your-domain.example
```

## Security Model

- **Local-first by default:** Binds to `127.0.0.1`, restricts CORS to local origins, uses SQLite only, and includes no telemetry or paid cloud services.
- **Explicit authorisation:** Active assessments require valid DNS TXT ownership verification and explicit scope checks, revalidated immediately before execution (including inside background workers).
- **SSRF & DNS-rebinding protection:** Validates resolved IPs against private, loopback, link-local, multicast, reserved, and cloud metadata ranges, pins connections to validated IPs, disables `trust_env`, and manually revalidates every redirect hop.
- **Honest observations:** Timeouts, connection errors, and failed CT lookups are recorded as failures/partial results — never as proof of absence or clean security posture.

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model and [SECURITY.md](SECURITY.md) for responsible disclosure.

## Current Limitations

- **Single-user, local-only design:** There is no built-in multi-user authentication or RBAC; do not expose the API publicly without placing it behind proper authentication and TLS termination.
- **External `crt.sh` reliability:** Public `crt.sh` frequently returns HTTP `404`/`502` or times out under load. Passive DNS discovery continues independently and marks scans as `partial` when CT fails.
- **Runtime verification scope:** Verified on Windows 10/11 (PowerShell 5.1). Linux startup script and Docker Compose manifests have not been runtime-tested in this environment.
- **No independent security audit:** Automated tests pass, but OUTSIGHT has not undergone an independent third-party penetration test or security certification.
- **Internal naming:** Python module, CLI, and env var prefixes remain `surfaceshift`.

## Documentation

- [Getting Started & Installation](docs/INSTALLATION.md)
- [Product Specification](docs/PRODUCT_SPEC.md)
- [Architecture Overview](docs/ARCHITECTURE.md)
- [API Reference](docs/API.md)
- [Security Architecture & Threat Model](docs/SECURITY.md)
- [External Data Sources](docs/DATA_SOURCES.md)
- [Troubleshooting Guide](docs/TROUBLESHOOTING.md)
- [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Responsible Disclosure](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Roadmap

See [docs/DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md) for planned post-`0.1.0` work (runtime verification on Linux/Docker, optional additional free passive CT sources, optional multi-user auth for team deployments, and UI/accessibility refinements).

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request.

## License

Released under the [MIT License](LICENSE).
