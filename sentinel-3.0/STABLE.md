# Sentinel 3.0 - LOCKED STABLE BUILD v15
Version: 3.0 v15 (Locked Stable + Live Attacker Sim + Live Auto-scan + Space Grotesk + Clean Labels)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.
AUDIT 2026-12-12: v15 fixes pie legend, makes attacker sim + auto-scan truly live, removes Phase labels, adds Space Grotesk.
## Verified working (must not regress)
- /api/status ok:true, dataDir /app/data, volume sentinel3_data:/app/data
- Express fix, package.json, Dockerfile npm install
- Re-scan REPLACES findings per target, Clear history works
- Scanner 1.1 ignores SPA HTML fallback for /.env /.git /admin /api/docs
- ASCII-only dashboard (no mojibake), radar labels outside shape
- Targets saved, scroll bar on Scan Targets (280px)
- Per-target PDF export, Board PDF export - both Space Grotesk
- Virtual patches + Fix PRs approval-gated (no Phase prefix in UI)
- Early Warning health every 60s, UP/DEGRADED/DOWN, outage banner
- Behavioural anomaly per session, honeypot, graceful degradation, latency <5min, board reporting
## v15 - What is LIVE (not simulation)
- Attacker simulation: POST /api/attacker-sim does REAL HTTP probes to the chosen target: /.env, /.git/HEAD, /admin, /api/v1/admin, /api/docs, /api/health, open redirect, HSTS/CSP. Returns real status + leaked true/false + evidence. History in /app/data/attacker_sim.json.
- Continuous monitoring: GET/POST /api/auto-scan returns enabled, last_auto_scan, next_scan_at, scans_run. Server checks every 60s, runs full scan only when due (every 6h). Health checks run every 60s regardless.
- Test anomaly loader is labelled TEST ONLY - real anomalies come from /api/telemetry.
## UI
- Space Grotesk throughout page + PDFs + board reports (Google Fonts link + fallback)
- Pie legend: colour swatch + name + count + % matching pie slices exactly
- No Phase labels in UI: Virtual patches, Fix PRs, Monitoring & Autonomous response, Continuous monitoring, Attacker simulation
## Do not
- Do not add non-ASCII (PowerShell 5.1 mojibake)
- Do not create workspace sentinel3 in ResilienceSynch
- Do not delete frontend wildcard
- Do not auto-merge without approval, do not block whole tenant for one session
- Do not fake live results - if a feature is not live, label it TEST

