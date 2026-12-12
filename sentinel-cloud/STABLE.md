# Sentinel Cloud v17 - LOCKED STABLE
Version: Sentinel Cloud v17 (Locked Stable + Cloud Hardening)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.
## What v17 is
- NEW Coolify app sentinel-cloud, separate service from Sentinel Lite proxy. Does NOT touch Lite.
- Root: sentinel-cloud | Port: 8082 | Domain: sentinel.resiliencesynch.au | Volume: sentinel_cloud_data:/app/data
- Env: SENTINEL_CLOUD_SECRET (required) + STRIPE_SECRET_KEY (optional) + SENTINEL_MODE=monitor
- Portal: Scan + AI triage + Live Attacker Test + Targets + Virtual Patches + Fix PRs + Early Warning + Anomaly + Honeypot + Degradation + Latency + Board PDF + Auto-scan 6h + Billing status
## Lessons learnt applied (do not regress)
1. ASCII ONLY - every file checked, no mangled UTF-8, no emoji in code.
2. Dockerfile EXISTS in repo root (sentinel-cloud/Dockerfile) - FROM node:20-alpine, COPY package.json, npm install --omit=dev, COPY ., EXPOSE 8082, CMD node server.js. Never deploy without Dockerfile.
3. package.json HAS express + start script. Every require() resolves to package.json or Node builtin (fs/path/http/https/url). No missing modules.
4. DATA dir: /app/data (Coolify volume) with fallback to ./data if /app not writable. mkdir recursive, never crash on missing dir.
5. requireKey uses SENTINEL_CLOUD_SECRET first, then SENTINEL_DASHBOARD_KEY, SENTINEL_KEY. Error tells user exact env name.
6. /api/status + /healthz are PUBLIC (no key) so Coolify / first-load check works. All other /api/* require key.
7. Attacker-sim: PARALLEL probes via Promise.all, 15s hard server timeout, 9 probes (incl Latency), each probe records ms, returns elapsed_ms. Never sequential 80s.
8. isHtml defensive: h() returns '' if headers falsy, isHtml defaults headers to {}. Server passes r.headers explicitly. Never call isHtml(body) without headers.
9. Modal: progress (i+1)/9, 25s client timeout, elapsed timer every 1s, Close aborts fetch + clears timer. Never hangs at 8/9.
10. No auto-merge, no auto-enforce without approval. Monitor-first, approval-gated. Never block whole tenant for one session. Never create workspace sentinel3. Never delete wildcard routing.
11. No placeholders / stubs / TODOs. All routes live.
12. node --check on server.js + scanner.js + phase2.js before commit. No empty commits - git status checked.
## Verified in sweep (2026-12-12)
- ASCII-only, Dockerfile + package.json + server + scanner + phase2 + dashboard all present and non-empty
- node --check PASS on all 3 JS files
- Static dep sweep PASS: all requires resolve
- Route sweep PASS: /healthz, /api/status, /api/billing, /api/scan, /api/attacker-sim (9 probes), /api/findings, /api/targets, /api/health, /api/anomalies, /api/virtual-patches, /api/fix-prs all present
- Coolify checklist in PS1 footer: Force Rebuild, verify /api/status + portal
## Do not
- Do not deploy Cloud into Lite proxy app. Do not paste key in chat - use <YOUR_KEY>.

