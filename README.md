# 🛡️ ResilienceSynch Sentinel — Frontline AI Security Module

**The door to resiliencesynch.au.** AI-powered, 24/7, enterprise-grade. It filters everything coming in, knows how the platform should behave, monitors everything accessing the platform, and immediately isolates, treats, and reports in real time — source, threat, what happened, and what to do next.

## What it does (in one screen)

- **Edge & Network Defense** — Cloudflare Worker (outer ring) + Sentinel WAF (inner ring): SQLi, XSS, traversal, SSRF, scanner probing, bot detection, aggressive rate-limiting, strict HSTS/CSP/nosniff/DENY headers, internal ports isolated.
- **Multi-tenancy & Access Control** — Tenant derived from JWT, never from client input. BOLA/IDOR guard on every endpoint. Postgres RLS as database backstop. Passkeys/WebAuthn-ready, SSO (SAML/OIDC) ready, short-lived JWT (15 min) + rotating refresh.
- **Resilience-specific surfaces** — Emergency PIN links: 128-bit tokens, TTL, exponential backoff, lock after 5 fails. Multi-LLM gateway: BYOK AES-256-GCM/KMS, prompt-injection sanitizer with delimiters, zero-retention. File vault: ClamAV + magic-byte + sandbox, cookieless signed URLs.
- **CI/CD + Supply Chain** — Trivy + npm audit + gitleaks in GitHub Actions, blocking on HIGH/CRITICAL. Distroless-style, rootless Docker, non-root user, read-only root. Secrets never in git.
- **Global Threat Intel** — CISA KEV (live, 15-min refresh) + NVD + curated advisories → matched to *your* stack → auto-fix proposals.
- **AI Anomaly + Auto-Fix** — Per-tenant behavioural baseline, deviation scoring, auto-isolate. Code + endpoint + dependency scanner proposes fixes; human approves.
- **Live SOC** — Global hotspot map, real-time feed, threat intel ticker, vuln queue, immutable audit (SHA-256 hash-chained, APRA CPS 230 / ISO 27001 ready), real-time admin notify (Slack / webhook / email).

## Quick start (local)

```powershell
cp .env.example .env
# edit .env — set JWT_SECRET, ENCRYPTION_KEY_HEX (openssl rand -hex 32)
npm install
npm start
# Dashboard: http://localhost:8080/
# Health:    http://localhost:8080/api/v1/health
```

## Deploy — Coolify on BinaryLane behind Cloudflare (PowerShell)

```powershell
git init
git add -A
git commit -m "Sentinel 1.0 — frontline security"
git remote add origin https://github.com/<you>/resiliencesynch-sentinel.git
git push -u origin main
# In Coolify: New Service → From GitHub → resiliencesynch-sentinel → Port 8080
# Set env from .env.example (JWT_SECRET, ENCRYPTION_KEY_HEX, SLACK_WEBHOOK_URL, etc.)
# Domain: sentinel.resiliencesynch.au + route *.resiliencesynch.au through Sentinel
# Cloudflare: deploy cloudflare/worker.js via wrangler, set CLOUDFLARE_* env
```

Or Docker:

```powershell
docker compose up -d --build
```

## First 48 hours

1. Deploy in `SENTINEL_MODE=monitor` — watch dashboard, tune false positives.
2. Switch to `learning` for 24h to build per-tenant baselines.
3. Switch to `enforce` — full block / isolate.
4. Apply `sql/rls.sql` to your Postgres: `psql $DATABASE_URL -f sql/rls.sql`
5. Test BOLA: `curl -H "X-Demo-Tenant: rch" http://localhost:8080/api/v1/tenants/acme/plans/1` → should be 404.
6. Test PIN: `POST /api/v1/emergency/rch-123/pin` with wrong PIN 5× → locked + backoff.

## Dashboard — what to watch

- **Hotspots:** pulsing dots = attack sources. Click a feed item for detail.
- **Simulate:** buttons fire safe synthetic attacks (SQLi, BOLA, bot, brute, PIN) to test notify + map.
- **Auto-fix queue:** Approve → patch returned → apply via git → CI → Coolify → re-scan.
- **Audit:** Verify button checks SHA-256 chain. If it ever fails, treat as breach.

## Files

- `server.js` — gateway + all APIs + pipeline
- `src/edge/` — WAF, bot, rate-limit
- `src/auth/` — tenant guard (BOLA)
- `src/ai/` — anomaly, threat intel (CISA KEV), auto-fixer, prompt sanitizer
- `src/vault/` — file scanner, BYOK vault
- `src/audit/` — hash-chained audit
- `src/notify/` — Slack/webhook/email
- `src/map/` — geo + hotspots
- `public/index.html` — SOC dashboard (no external CDN — no blank-screen risk)
- `sql/rls.sql` — Postgres RLS
- `cloudflare/worker.js` — edge outer ring
- `.github/workflows/security.yml` — Trivy + gitleaks + BOLA tests
- `docs/COMPETITIVE_REVIEW.md` + `docs/ARCHITECTURE.md`

## Competitive position

See `docs/COMPETITIVE_REVIEW.md`. Sentinel doesn't replace Cloudflare / Wiz / CrowdStrike / Palo Alto — it sits in front of them and wires them to ResilienceSynch's tenants, emergency links, LLM gateway, and code.

## Compliance

ISO 27001, ISO 22301, APRA CPS 230, OWASP API Top 10 2023, NIST CSF 2.0. Audit log is append-only + hash-chained.

## Human-in-the-loop

Nothing is auto-applied to production without admin approval. Auto-fixes are proposed → approved → git → CI → deploy. Isolations auto-expire in 15 min unless extended.
