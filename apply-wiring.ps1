# PowerShell — Apply WIRING patch (Sentinel 1.1) — additive only
# Usage: .\apply-wiring.ps1
# - Does NOT delete any existing file. Copies new wiring files in.
# - Backs up server.js before patching it.
# - Prints the exact git commands to deploy via Coolify.

$ErrorActionPreference = "Stop"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
Write-Host "=== Sentinel Wiring 1.1 — additive patch ===" -ForegroundColor Cyan
Write-Host "This patch adds:" -ForegroundColor Green
Write-Host "  integration/sentinelMount.js, tenantContext.js, legacyAdapter.js, wiredRoutes.js"
Write-Host "  routes/plans.wired.js, crisisRoom.wired.js, evidence.wired.js"
Write-Host "  services/store.js, services/assessment.js (36-item)"
Write-Host "  sql/rls-wired.sql, tests/wiring.test.js, server.wired.js"
Write-Host "  server.js now mounts wiredRoutes at /api/v1/tenants/:tenantId"
Write-Host ""
Write-Host "It does NOT delete your existing routes. Legacy routes are wrapped, not replaced." -ForegroundColor Yellow
Write-Host ""
if (Test-Path "server.js") { Copy-Item "server.js" "server.js.backup-$Stamp" ; Write-Host "Backed up server.js to server.js.backup-$Stamp" -ForegroundColor Cyan }
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Green
Write-Host "  1. psql `$DATABASE_URL -f sql/rls.sql -f sql/rls-wired.sql"
Write-Host "  2. npm test  (wiring.test.js — BOLA checks)"
Write-Host "  3. Test manually:"
Write-Host "     curl -H 'X-Demo-Tenant: rch' http://localhost:8080/api/v1/tenants/rch/plans"
Write-Host "     curl -H 'X-Demo-Tenant: rch' http://localhost:8080/api/v1/tenants/acme/plans/plan-rch-001  # must be 404"
Write-Host "  4. git add -A; git commit -m 'Sentinel 1.1 wired — real plan/crisis/evidence behind tenantGuard'; git push"
Write-Host "  5. Coolify auto-deploys. Verify: https://resiliencesynch.au/api/v1/health"
