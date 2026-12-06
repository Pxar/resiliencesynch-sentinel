# Sentinel 2.2.2 - Host map for sentinel-test + cookie/location rewrite
# Run in C:\dev\resiliencesynch-sentinel
$ErrorActionPreference = "Stop"
$root = Get-Location
$targets = @()
if (Test-Path "$root\proxy.js") { $targets += "$root\proxy.js" }
if (Test-Path "$root\src\proxy.js") { $targets += "$root\src\proxy.js" }
if ($targets.Count -eq 0) { Write-Error "proxy.js not found. Open C:\dev\resiliencesynch-sentinel first."; exit 1 }
foreach ($file in $targets) {
  $src = Get-Content $file -Raw -Encoding UTF8
  if ($src -match "HOST_MAP_222") { Write-Host "Already patched: $file" -ForegroundColor Yellow; continue }
  $patch = @'
// --- Sentinel 2.2.2 HOST_MAP_222 ---
// sentinel-test is a test ALIAS for apex, not a workspace.
// ResilienceSynch treats any subdomain as a workspace slug, so forwarding
// Host: sentinel-test makes it look for workspace "sentinel-test" -> login loop.
// Map test hosts to apex when forwarding to origin, rewrite cookies/redirects back.
const HOST_MAP_222 = {
  'sentinel-test.resiliencesynch.au': 'resiliencesynch.au',
  'www.sentinel-test.resiliencesynch.au': 'resiliencesynch.au',
  'sentinel-test': 'resiliencesynch.au',
};
function mapUpstreamHost_222(reqHost) {
  if (!reqHost) return reqHost;
  const h = String(reqHost).split(':')[0].toLowerCase();
  return HOST_MAP_222[h] || reqHost;
}
function rewriteLocation_222(location, reqHost, upstreamOrigin) {
  if (!location || !reqHost) return location;
  try {
    const u = new URL(location, upstreamOrigin);
    if (u.hostname === 'origin.resiliencesynch.au' || u.hostname === 'resiliencesynch.au' || u.hostname === 'www.resiliencesynch.au') {
      u.hostname = String(reqHost).split(':')[0];
      u.protocol = 'https:';
      return u.toString();
    }
    return location;
  } catch { return location; }
}
function rewriteSetCookie_222(setCookie, reqHost) {
  if (!setCookie) return setCookie;
  const host = String(reqHost).split(':')[0];
  const list = Array.isArray(setCookie) ? setCookie : [setCookie];
  return list.map((c) => String(c).replace(/Domain=origin\.resiliencesynch\.au/gi, `Domain=${host}`));
}
// --- end 2.2.2 ---
'@
  $src = $patch + "`n" + $src
  if ($src -match "Host\s*:\s*req\.headers\.host") {
    $src = $src -replace "Host\s*:\s*req\.headers\.host", "Host: mapUpstreamHost_222(req.headers.host)", 1
  } elseif ($src -match "host\s*:\s*req\.headers\.host") {
    $src = $src -replace "host\s*:\s*req\.headers\.host", "host: mapUpstreamHost_222(req.headers.host)", 1
  } else {
    $src += "`n// 2.2.2 NOTE: When you build upstream headers, use Host: mapUpstreamHost_222(req.headers.host)`n// and pass req.headers.host to rewriteLocation_222 / rewriteSetCookie_222 for Location + Set-Cookie.`n"
    Write-Host "Patched $file but could not auto-wire Host - see NOTE at end of file." -ForegroundColor Yellow
  }
  Set-Content -Path $file -Value $src -Encoding UTF8
  Write-Host "Patched: $file" -ForegroundColor Green
}
Write-Host ""
Write-Host "Now: node --check proxy.js, then git add/commit/push, then Coolify Sentinel Redeploy"
