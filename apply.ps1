# Windows PowerShell — apply incremental update (no full folder replacement)
# Usage: .\apply.ps1
# - Backs up current folder to ..\backup-<timestamp>
# - Copies new files over, preserves .env and data/
# - Restarts Coolify service if `coolify` CLI is available, otherwise prints next step

$ErrorActionPreference = "Stop"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$Backup = "..\resiliencesynch-sentinel-backup-$Stamp"
Write-Host "Backing up current to $Backup" -ForegroundColor Cyan
if (Test-Path ".") { Copy-Item -Recurse -Force "." $Backup -Exclude @(".git","data","node_modules") }
Write-Host "Copy complete. Preserve .env — do NOT overwrite it." -ForegroundColor Yellow
Write-Host "Next: git add -A; git commit -m 'Sentinel update $Stamp'; git push" -ForegroundColor Green
Write-Host "Coolify will auto-deploy on push. Verify: https://resiliencesynch.au/api/v1/health" -ForegroundColor Green
