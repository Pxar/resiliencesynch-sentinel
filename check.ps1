# Sentinel 2.0.3 local check — run from C:\dev\resiliencesynch-sentinel
if (Test-Path node_modules) { Write-Host "FAIL: node_modules still present locally — delete it before pushing" -ForegroundColor Red; exit 1 }
if (Test-Path package-lock.json) { Write-Host "FAIL: stale package-lock.json still present — delete it before pushing" -ForegroundColor Red; exit 1 }
if (-not (Test-Path .dockerignore)) { Write-Host "FAIL: .dockerignore missing" -ForegroundColor Red; exit 1 }
Write-Host "OK: no stub node_modules, no stale lock, .dockerignore present" -ForegroundColor Green
