# Sentinel 1.3 — Repair an existing local repo (Option B)
# Run this INSIDE your existing resiliencesynch-sentinel folder.
# It does NOT delete your history. It untracks node_modules + .env,
# deletes the duplicate files, and leaves you with one clean server.js.
# If you prefer a fresh start, use Option A in FIX-AND-DEPLOY.md instead.
$ErrorActionPreference = 'Stop'
Write-Host "== Sentinel repair ==" -ForegroundColor Cyan

# 1. Safety: show where we are
Get-Location
if (-not (Test-Path 'package.json')) { throw "package.json not found. Run this inside resiliencesynch-sentinel." }

# 2. Stop tracking junk (files stay on disk, just leave git)
git rm -r --cached node_modules 2>$null | Out-Null
git rm --cached .env 2>$null | Out-Null
git rm --cached package-lock.json 2>$null | Out-Null
Write-Host "Untracked node_modules / .env / package-lock.json" -ForegroundColor Green

# 3. Delete duplicates (keep canonical server.js, public/index.html)
$dupes = @('server_1.js','server_2.js','server_3.js','SETUP_DOTFILES_1.txt','SETUP_DOTFILES_2.txt',
  'public/index_1.html','public/index_2.html','public/index_3.html','public/index_4.html','public/index_5.html','public/index_6.html',
  'integration/sentinelMount_1.js','tests/wiring.test_1.js','tests/wiring.test_2.js','cloudflare/worker_1.js')
foreach ($f in $dupes) { if (Test-Path $f) { Remove-Item $f -Force; Write-Host "Deleted $f" } }

# 4. Ensure .gitignore exists (it ships in 1.3 — if you ran this before extracting 1.3, copy it in first)
if (-not (Test-Path '.gitignore')) { Write-Host "WARNING: .gitignore missing — extract Sentinel 1.3 into this folder first." -ForegroundColor Yellow }

# 5. Stage + commit the cleanup
git add -A
git status --short | Select-Object -First 30
git commit -m "Sentinel 1.3 - untrack node_modules/.env, remove duplicates, add .gitignore" -ErrorAction SilentlyContinue
Write-Host "Done. Now: git push" -ForegroundColor Green
