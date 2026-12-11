# One-click local launcher for SentinelDLP (Windows PowerShell)
$ErrorActionPreference = "Stop"

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[Init] Created .env from .env.example"
}

Write-Host "[Docker] Building and starting SentinelDLP distributed cluster (dlp_btl_2026)..."
docker compose --env-file .env -f deploy/docker-compose.local.yml up -d --build

Write-Host ""
Write-Host "SentinelDLP Ready" -ForegroundColor Green
Write-Host "Web Console : http://127.0.0.1:18080  (admin / Admin@DLP2026!)"
Write-Host "Grafana     : http://127.0.0.1:13000  (admin / GrafanaStrongPass2026!)"
Write-Host "Prometheus  : http://127.0.0.1:19090"
Write-Host "MinIO       : http://127.0.0.1:19001"
