# OUTSIGHT — Installation & Deployment Guide

## Verified Platform Support
- **Windows 10/11 (PowerShell 5.1):** **Verified** (`Python 3.12.10`, `Node.js v24.19.0`, `npm 11.17.0`).
- **Linux (`scripts/start-linux.sh`):** Script provided; **not runtime-tested on Linux** in this workspace.
- **Docker Compose (`docker-compose.yml`):** Manifests with health checks provided; **not runtime-verified** here (Docker daemon was not running locally).

## 1. Windows Quick Start (PowerShell)
```powershell
# First-time dependency install
cd backend
python -m pip install -e ".[dev]"
cd ..\frontend
npm install
cd ..

# Launch backend + frontend (applies migrations automatically)
powershell -ExecutionPolicy Bypass -File .\scripts\start-windows.ps1
```
Optional background worker (in a second PowerShell window):
```powershell
cd backend
python -m surfaceshift.worker
```

## 2. Linux Quick Start (Bash)
```bash
cd backend && python3 -m pip install -e ".[dev]"
cd ../frontend && npm install
cd ..
chmod +x scripts/start-linux.sh
./scripts/start-linux.sh
```

## 3. Docker Compose (Localhost-Only)
```bash
docker compose up --build
```
- Binds exclusively to `127.0.0.1:8000` (backend) and `127.0.0.1:5173` (frontend).
- Persists SQLite data in named volume `outsight_data`.
- Runs `alembic upgrade head` on backend startup and waits for `/api/v1/health` before starting frontend.
