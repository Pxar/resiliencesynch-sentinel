# Sentinel 3.0 — Phase 1: Scanner + AI Triage + Dashboard

**Separate service. Does NOT touch the Lite proxy path.**

Lite proxy (port 8080, in front of ResilienceSynch) stays dumb and transparent: forward, log, apply virtual patch only when Phase 2 tells it to. Phase 1 never blocks a request, never rate-limits login, never rewrites HTML.

Phase 1 runs out-of-band on port 8081:

- **Scanner** — safe, non-destructive checks only on prod: security headers, TLS, exposed paths (/.env, /.git/HEAD, /admin, /api/docs), server header leakage, cookie flags, open-redirect header check, security.txt, robots. Full exploit attempts only on `sentinel-test`, never on prod.
- **AI Triage** — deduplicates, scores, validates exploitability by reasoning about the actual evidence, generates a fix per finding. If `LLM_API_KEY` is set, it calls the LLM; if not, it uses deterministic triage with the same output shape, so it works offline.
- **Dashboard** — `/` shows risk score, assets, findings, scan history, Time-to-Detect. `/api/v1/summary`, `/api/v1/findings`, `/api/v1/assets`, `/api/v1/scan` (POST to trigger a scan, requires `?key=` or `X-Sentinel-Key`).

## Run locally
```
node server.js
# open http://localhost:8081/?key=change-me-in-coolify
```

## Deploy to Coolify (separate app)
1. Create a new Coolify app from the same repo, or a new repo, with this folder as root.
2. Set env from `.env.example`. Set `PORT=8081`.
3. Domains: e.g. `sentinel3.resiliencesynch.au` — do NOT put it in front of ResilienceSynch. It is a dashboard, not a proxy.
4. Deploy. No Traefik wildcard needed.

## Scan targets
Edit `SCAN_TARGETS` in env, or POST to `/api/v1/scan` with `{"targets":["https://example.com"]}`.

## Safety
- No prod exploitation. No brute force. No password guessing. Max 5 rapid requests for rate-limit probe.
- All findings are stored in `data/findings.json` (append-only log in `data/audit.jsonl`).
- Human-in-the-loop: Phase 1 only suggests fixes. It never auto-patches prod. Phase 2 will add virtual patching with approval.
