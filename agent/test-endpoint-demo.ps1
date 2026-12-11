# Demo Script for Windows VM (Run in a second PowerShell window while run-windows-agent.ps1 is running)
param(
    [string]$WatchDir = "$env:USERPROFILE\DLP_Watch"
)

New-Item -ItemType Directory -Force -Path $WatchDir | Out-Null

Write-Host "[1/3] Creating benign notice file in $WatchDir..." -ForegroundColor Green
Set-Content -Path "$WatchDir\thong_bao_hop.txt" -Value "Thong bao lich hop giao ban dau tuan luc 9h sang tai phong hop A." -Encoding UTF8
Start-Sleep -Seconds 3

Write-Host "[2/3] Creating sensitive payroll file in $WatchDir (triggers QUARANTINE/BLOCK + MinIO)..." -ForegroundColor Yellow
Set-Content -Path "$WatchDir\bang_luong_q4.txt" -Value "Bang luong nhan vien phong ky thuat thang 11/2026 - Nguyen Van A, CCCD 038201004512, SDT 0912345678, muc luong 45,000,000 VND." -Encoding UTF8
Start-Sleep -Seconds 3

Write-Host "[3/3] Copying AWS Access Key to Windows Clipboard (triggers BLOCK + Auto-Wipe Clipboard)..." -ForegroundColor Red
for ($i = 0; $i -lt 5; $i++) {
    try {
        Set-Clipboard -Value "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE" -ErrorAction Stop
        break
    } catch {
        Start-Sleep -Milliseconds 300
    }
}
Start-Sleep -Seconds 4

$after = Get-Clipboard -Raw
Write-Host "Clipboard content after DLP Agent enforcement: $after" -ForegroundColor Cyan
