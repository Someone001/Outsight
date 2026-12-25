# OUTSIGHT — Troubleshooting Guide

- **`schema_missing` from `/api/v1/health/db`:** Run `python -m alembic upgrade head` inside `backend/`.
- **Frontend shows "Unable to reach the backend API":** Confirm `uvicorn` is running on `http://127.0.0.1:8000` (check `http://127.0.0.1:8000/api/v1/health`).
- **Queued jobs stay in `queued` state:** Start the background worker in a separate terminal: `cd backend && python -m surfaceshift.worker`.
- **`crt.sh` discovery returns `partial` or `failed`:** Public `crt.sh` frequently returns HTTP `404`/`502` or times out under load. DNS discovery continues independently. Retry later or adjust `SURFACESHIFT_CT_SOURCE_URL` / `SURFACESHIFT_CT_TIMEOUT_SECONDS` in `backend/.env`.
- **DNS TXT verification fails:** Confirm propagation of `_surfaceshift-verify.<your-domain>` and verify the exact `surfaceshift-verification=<token>` value without extra quotes or whitespace. If you regenerated the token, replace the old record at your DNS provider.
- **Active assessment blocked with authorisation/scope error:** Ensure ownership verification is currently valid and the hostname/IP is not excluded in Scope Management.
- **`npm run build` fails on `import.meta.env`:** Ensure `frontend/src/vite-env.d.ts` exists with `/// <reference types="vite/client" />`.
- **Backup restore rejected:** Only intact SQLite backups created from a compatible schema version are accepted. Run backup validation in **Settings → Backup & Recovery**.
- **Docker daemon connection error:** Start Docker Desktop (Windows/macOS) or the Docker Engine service (Linux) before running `docker compose up --build`.
