# Sentinel 2.0.4 patch - ASCII only
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not (Test-Path "$root\public\index.html")) { $root = Get-Location }
Write-Host "Patch root: $root"
if (-not (Test-Path "$root\public\sentinel-fix-2.0.4.js")) { throw "Missing public/sentinel-fix-2.0.4.js - copy the whole patch folder over your project" }
$htmlPath = "$root\public\index.html"
$html = Get-Content $htmlPath -Raw
if ($html -notmatch 'sentinel-fix-2.0.4.js') {
  $tag = '  <script src="/sentinel-fix-2.0.4.js"></script>'
  if ($html -match '</body>') {
    $html = $html.Replace('</body>', $tag + [Environment]::NewLine + '</body>')
  } else {
    $html = $html + [Environment]::NewLine + $tag + [Environment]::NewLine
  }
  Set-Content $htmlPath $html -Encoding UTF8
  Write-Host "Injected sentinel-fix-2.0.4.js into public/index.html"
} else { Write-Host "public/index.html already loads sentinel-fix-2.0.4.js" }
$serverPath = "$root\server.js"
$server = Get-Content $serverPath -Raw
$server = $server -replace "version:\s*'2\.0\.0'", "version: '2.0.4'"
$server = $server -replace 'version:\s*"2\.0\.0"', 'version: "2.0.4"'
$oldSim = "const { kind = 'sqli', country = 'RU', city = 'Moscow' } = req.body || {};"
if ($server -match [regex]::Escape($oldSim)) {
  $newSim = "const _rawKind = (req.body && (req.body.kind || req.body.type)) || 'sqli';"
  $newSim += [Environment]::NewLine + "    const _kindMap = { sql_injection:'sqli', sqli:'sqli', sql:'sqli', bola_attempt:'bola', bola:'bola', ai_bot:'bot', bot:'bot', credential_stuffing:'brute', stuffing:'brute', brute:'brute', pin_brute:'pin', pin:'pin', xss:'xss', port_scan:'scan', scan:'scan' };"
  $newSim += [Environment]::NewLine + "    const kind = _kindMap[String(_rawKind).toLowerCase()] || 'sqli';"
  $newSim += [Environment]::NewLine + "    const { country = 'RU', city = 'Moscow' } = req.body || {};"
  $server = $server -replace [regex]::Escape($oldSim), $newSim
  Write-Host "Patched simulate-attack to accept kind and type"
} else { Write-Host "simulate-attack line not found verbatim - server already accepts kind, skipping" }
Set-Content $serverPath $server -Encoding UTF8
Write-Host ""
Write-Host "Verify:"
Write-Host "  public/sentinel-fix-2.0.4.js exists: $(Test-Path "$root\public\sentinel-fix-2.0.4.js")"
Write-Host "  index.html loads fix: $((Get-Content $htmlPath -Raw) -match 'sentinel-fix-2.0.4.js')"
Write-Host "  server.js version 2.0.4: $((Get-Content $serverPath -Raw) -match '2\.0\.4')"
Write-Host ""
Write-Host "Next: git add -A; git commit -m 'Sentinel 2.0.4: fix Simulate + Pentest Run silent failure'; git push; then Redeploy in Coolify."
Write-Host "Then hard-refresh dashboard: Ctrl+Shift+R, look for green badge bottom-right 'Sentinel 2.0.4 fix active'."
