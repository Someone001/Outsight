# OUTSIGHT — Development Roadmap

## Released: `v0.1.0` (Local-First Single-User Edition)

- **Foundation & Persistence:** FastAPI backend, React 19/TypeScript/Vite/Tailwind frontend, SQLite + SQLAlchemy + 10 Alembic migrations, health checks, defensive headers, local-only CORS.
- **Domain Lifecycle & Scope:** Domain registration, DNS TXT ownership verification, token regeneration, transactional deletion, explicit per-domain scope management.
- **Discovery & Assessment:** Passive `crt.sh` CT and `dnspython` DNS discovery, standalone CLI, SSRF/DNS-rebinding-guarded HTTP/HTTPS assessment, TLS certificate inspection, security header checks.
- **Drift, Findings & Investigations:** Immutable snapshots, deterministic exposure drift comparison, evidence-backed finding lifecycle, investigation management workflow.
- **Operations & Governance:** SQLite-backed background worker (`python -m surfaceshift.worker`), scheduled monitoring, interactive infrastructure graph, notifications, immutable audit log, PDF/JSON/CSV reporting, local backup & restore.
- **Release Readiness:** Installation scripts (`start-windows.ps1`, `start-linux.sh`), Docker Compose manifests, `.env.example`, GitHub Actions CI, MIT license, and documentation.

## Planned After `v0.1.0`

- **Runtime Verification:** Verify `scripts/start-linux.sh` on Linux hosts and `docker compose up --build` in an environment with an active Docker daemon.
- **Additional Passive Sources:** Optional free, keyless passive discovery sources to reduce reliance on `crt.sh` availability.
- **Team / Multi-User Mode (Optional):** Built-in authentication, RBAC, and reverse-proxy deployment guidance for shared self-hosted environments.
- **UI & Accessibility Polish:** Genuine screenshots in `README.md`, keyboard-navigation audit, and continued performance tuning for very large asset inventories.
