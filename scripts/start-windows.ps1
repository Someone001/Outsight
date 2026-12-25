# OUTSIGHT — Windows PowerShell Startup Script
# Checks prerequisites, applies SQLite migrations, and launches backend + frontend on 127.0.0.1.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$BackendDir = Join-Path $Root "backend"
$FrontendDir = Join-Path $Root "frontend"

Write-Host "==> Checking prerequisites..."
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.12+ is required but was not found on PATH."
}
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "Node.js 20+ and npm are required but were not found on PATH."
}

$EnvFile = Join-Path $BackendDir ".env"
if (-not (Test-Path $EnvFile)) {
    Copy-Item (Join-Path $BackendDir ".env.example") $EnvFile
    Write-Host "==> Created backend/.env from .env.example"
}

Write-Host "==> Running database migrations..."
Push-Location $BackendDir
python -m alembic upgrade head
Pop-Location

Write-Host "==> Starting OUTSIGHT Backend (http://127.0.0.1:8000)..."
$BackendProc = Start-Process -FilePath "python" `
    -ArgumentList "-m", "uvicorn", "surfaceshift.api.app:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory $BackendDir -PassThru

Write-Host "==> Starting OUTSIGHT Frontend (http://127.0.0.1:5173)..."
$FrontendProc = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "dev" `
    -WorkingDirectory $FrontendDir -PassThru

Write-Host ""
Write-Host "OUTSIGHT is starting:"
Write-Host "  Dashboard : http://127.0.0.1:5173/"
Write-Host "  API Docs  : http://127.0.0.1:8000/docs"
Write-Host "  Health    : http://127.0.0.1:8000/api/v1/health"
Write-Host ""
Write-Host "Optional background worker (separate PowerShell window):"
Write-Host "  cd backend; python -m surfaceshift.worker"
Write-Host ""
Write-Host "Press ENTER to stop both processes..."
[void][System.Console]::ReadLine()

foreach ($p in @($FrontendProc, $BackendProc)) {
    if ($p -and -not $p.HasExited) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
}
Write-Host "OUTSIGHT stopped."
