# Sentinel 2.2.0 Phase 3 - /sentinel = dashboard, / = ResilienceSynch - ASCII only, line-based
$path = 'C:\dev\resiliencesynch-sentinel\server.js'
$lines = [System.IO.File]::ReadAllLines($path)
$proxyIdx = -1
for ($i=0; $i -lt $lines.Length; $i++) {
  if ($lines[$i] -match 'proxy/status') { $proxyIdx = $i; break }
}
if ($proxyIdx -lt 0) { Write-Host "proxy/status not found - abort"; exit 1 }
if ($lines -match 'Phase 3') { Write-Host "Phase 3 already applied - no change"; exit 0 }
Write-Host "Inserting Phase 3 routes before line $proxyIdx"
$newRoutes = @(
  '',
  '// Phase 3 2.2.0: Sentinel UI at /sentinel, / forwards to ResilienceSynch',
  'app.get(''/sentinel'', (req, res) => {',
  '  const KEY = process.env.SENTINEL_DASHBOARD_KEY || '''';',
  '  if (KEY && req.query.key !== KEY && req.headers[''x-sentinel-key''] !== KEY) { return res.status(403).send(''Forbidden''); }',
  '  res.sendFile(path.join(__dirname, ''public'', ''index.html''));',
  '});',
  'app.get(''/sentinel/*'', (req, res) => {',
  '  const KEY = process.env.SENTINEL_DASHBOARD_KEY || '''';',
  '  if (KEY && req.query.key !== KEY && req.headers[''x-sentinel-key''] !== KEY) { return res.status(403).send(''Forbidden''); }',
  '  res.sendFile(path.join(__dirname, ''public'', ''index.html''));',
  '});',
  'app.get(''/'', async (req, res, next) => {',
  '  const UP = process.env.SENTINEL_UPSTREAM || '''';',
  '  if (!UP) { return res.sendFile(path.join(__dirname, ''public'', ''index.html'')); }',
  '  try {',
  '    const r = await fetch(UP + ''/'', { headers: { ''user-agent'': req.headers[''user-agent''] || ''Sentinel-Proxy'' } });',
  '    const t = await r.text();',
  '    res.status(r.status);',
  '    const ct = r.headers.get(''content-type''); if (ct) res.set(''content-type'', ct);',
  '    return res.send(t);',
  '  } catch(e) { return next(); }',
  '});',
  ''
)
$new = @()
for ($i=0; $i -lt $lines.Length; $i++) {
  if ($i -eq $proxyIdx) {
    foreach ($l in $newRoutes) { $new += $l }
  }
  $new += $lines[$i]
}
[System.IO.File]::WriteAllLines($path, $new, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Inserted Phase 3 routes"
Select-String -Path $path -Pattern "Phase 3|/sentinel|proxy/status" | Select-Object LineNumber, Line
node --check $path
if ($LASTEXITCODE -eq 0) { Write-Host "node --check PASSED" } else { Write-Host "node --check FAILED - do not push" }
