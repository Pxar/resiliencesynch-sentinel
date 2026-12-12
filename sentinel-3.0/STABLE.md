# Sentinel 3.0 - LOCKED STABLE BUILD
Version: 3.0 Phase 3 (Locked Stable + Targets + PDF + Auto-scan)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.

## Verified working (must not regress)
- /api/status returns ok:true, version 3.0 Phase 3, dataDir /app/data
- Dashboard loads, key saved in browser localStorage, survives redeploy
- Persistent volume sentinel3_data:/app/data - history survives redeploy
- Express fix: package.json + Dockerfile npm install --production (fixes MODULE_NOT_FOUND)
- Re-scan REPLACES findings per target (old false positives purged, Clear history works)
- Scanner 1.1: ignores SPA HTML fallback for /.env / /.git / /admin / /api/docs
- Radar labels outside shape, padded viewBox, no clipping (fixed Phase 3)
- Targets saved in /app/data/targets.json, survive redeploy
- Per-target PDF export via browser print (comprehensive report)
- Phase 2 virtual patches + fix PRs, approval-gated, never auto-merge
- Phase 3: auto-scan every 6h when enabled, threat intel feed, AI attacker simulation check

## Files locked
- sentinel-3.0/phase1/server.js (Phase 3)
- sentinel-3.0/phase1/public/index.html (ASCII-only, radar fixed)
- sentinel-3.0/phase1/lib/scanner.js (1.1)
- sentinel-3.0/phase1/lib/phase2.js
- sentinel-3.0/phase1/package.json (express)
- sentinel-3.0/phase1/Dockerfile (npm install)
- sentinel-3.0/phase1/docker-compose.yml (volume sentinel3_data:/app/data)

## Do not
- Do not add emoji / bullet / em-dash / non-ASCII to any file (PowerShell 5.1 mojibake)
- Do not create a workspace called sentinel3 in ResilienceSynch (it is a separate app)
- Do not delete frontend wildcard (rch + client workspaces need it)
- Do not auto-merge fix PRs without approval

