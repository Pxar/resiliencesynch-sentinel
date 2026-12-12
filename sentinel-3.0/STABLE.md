# Sentinel 3.0 - LOCKED STABLE BUILD v16
Version: 3.0 v16 (Locked Stable + Live Attacker Modal + Space Grotesk)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.
## Verified working (must not regress)
- /api/status ok:true, dataDir /app/data, volume sentinel3_data:/app/data
- Express fix, package.json, Dockerfile npm install
- Re-scan REPLACES findings per target, Clear history works
- Scanner 1.1 ignores SPA HTML fallback
- ASCII-only dashboard, radar labels outside shape, pie legend swatches matching slices
- Targets saved, scroll, per-target PDF, Board PDF, Attacker PDF - all Space Grotesk
- Virtual patches + Fix PRs approval-gated, no Phase labels in UI
- Early Warning health every 60s, anomaly per session, honeypot, graceful degradation, latency <5min, board reporting
- Attacker sim LIVE: real HTTP probes via /api/attacker-sim
- Auto-scan LIVE: every 6h when enabled, last/next/scans_run tracked
## v16 - Live Attacker Modal
- Run live attacker test opens modal overlay (not inline text)
- Modal shows: target, live probing radar (sweep + dots), live log with timestamps, progress bar, phase text
- Dots: Grey waiting, Blue pulsing probing, Green safe, Red exposed. Numbered 1-9 mapping to probe list.
- On complete: verdict PASS / WARNING, per-probe results, Re-run, Export Attacker PDF, Close
- Progress animation is UI only - results are real server responses from /api/attacker-sim
## Do not
- Do not add non-ASCII, do not create workspace sentinel3, do not delete frontend wildcard
- Do not auto-merge without approval, do not block whole tenant for one session
- Do not fake live results - label test data as TEST

