#!/usr/bin/env bash
# OUTSIGHT — Linux Startup Script
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT/backend"
FRONTEND_DIR="$ROOT/frontend"

command -v python3 >/dev/null 2>&1 || { echo "Error: python3 (3.12+) is required."; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "Error: Node.js 20+ and npm are required."; exit 1; }

if [[ ! -f "$BACKEND_DIR/.env" ]]; then
  cp "$BACKEND_DIR/.env.example" "$BACKEND_DIR/.env"
  echo "==> Created backend/.env from .env.example"
fi

echo "==> Applying SQLite migrations..."
(cd "$BACKEND_DIR" && python3 -m alembic upgrade head)

cleanup() {
  echo ""
  echo "==> Shutting down OUTSIGHT..."
  kill "${BACKEND_PID:-}" "${FRONTEND_PID:-}" 2>/dev/null || true
}
trap cleanup INT TERM EXIT

(cd "$BACKEND_DIR" && python3 -m uvicorn surfaceshift.api.app:app --host 127.0.0.1 --port 8000) &
BACKEND_PID=$!

(cd "$FRONTEND_DIR" && npm run dev) &
FRONTEND_PID=$!

echo "OUTSIGHT running:"
echo "  Dashboard : http://127.0.0.1:5173/"
echo "  API Docs  : http://127.0.0.1:8000/docs"
echo "  Health    : http://127.0.0.1:8000/api/v1/health"
echo "Press Ctrl+C to stop."
wait
