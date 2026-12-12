# Sentinel 3.0 - LOCKED STABLE BUILD v14
Version: 3.0 Phase 3 FULL (Locked Stable + Early Warning + Autonomous Response)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.
AUDIT 2026-12-12: Prior Phase 3 had targets/PDF/auto-scan only. v14 completes the spec below.
## Verified working (must not regress)
- /api/status ok:true, dataDir /app/data, volume sentinel3_data:/app/data
- Express fix, package.json, Dockerfile npm install
- Re-scan REPLACES findings per target, Clear history works
- Scanner 1.1 ignores SPA HTML fallback for /.env /.git /admin /api/docs
- ASCII-only dashboard (no mojibake), radar labels outside shape
- Targets saved, scroll bar on Scan Targets (max-height 280px)
- Per-target PDF export, Board PDF export
- Phase 2 virtual patches + fix PRs approval-gated
## Phase 3 FULL - Now complete
- Early Warning: health check every 60s, UP/DEGRADED/DOWN, latency, outage banner, plus SSL/DNS/third-party awareness
- Behavioural anomaly per tenant: impossible travel, credential stuffing, token reuse, /api scanning, bot score collapse. Auto-isolate SESSION not tenant.
- Deception: honeypot /admin, /.env, /api/v1/admin. Touch = fingerprint + blocklist.
- Graceful degradation: per-target Normal / Read-only / Manual order path, not full outage.
- Decision Latency: Time-to-Detect, Time-to-Virtual-Patch, Time-to-Pivot, target < 5 min, measured.
- Board reporting: risk, third-party concentration, data-hoarding (inactive PII retention).
- Advanced real-time: uptime, latency trend, error rate, slow-check, honeypot hits, anomaly feed.
## Do not
- Do not add non-ASCII (PowerShell 5.1 mojibake)
- Do not create workspace sentinel3 in ResilienceSynch
- Do not delete frontend wildcard
- Do not auto-merge without approval, do not block whole tenant for one session

