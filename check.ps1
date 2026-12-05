$need = @('server.js','package.json','public/index.html','tests/smoke.test.js','tests/wiring.test.js','src/edge/waf.js')
foreach ($f in $need) { if (-not (Test-Path $f)) { Write-Host "MISSING: $f" -ForegroundColor Red } else { Write-Host "OK: $f" -ForegroundColor Green } }
Write-Host "`nRunning npm test..." -ForegroundColor Cyan; npm test
