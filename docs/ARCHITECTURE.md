# ResilienceSynch Sentinel — Architecture

## The Door

```
Internet
  ↓
Cloudflare Edge (Worker + WAF + DDoS + Bot Challenge) — outer ring
  ↓
Sentinel (this service, :8080) — inner, app-aware ring
  ├─ WAF (SQLi/XSS/traversal/SSRF/scanner)
  ├─ Bot detector (heuristic + velocity)
  ├─ Rate limiter (per-IP / per-user / auth / emergency PIN)
  ├─ Tenant guard (JWT → tenant_id, BOLA check, RLS context)
  ├─ AI anomaly (per-tenant baseline vs live)
  ├─ LLM gateway (prompt sanitizer + BYOK vault + zero-retention)
  ├─ File vault (ClamAV + magic-byte + sandbox)
  └─ Audit (SHA-256 hash-chained, append-only)
  ↓
Core ResilienceSynch app (plans, crisis rooms, evidence, AI drafting)
  ↓
Postgres (RLS) + S3/R2 (cookieless signed URLs) + KMS/Vault
```

## Data flows

- **Incoming:** Every `/api/*` + `/gateway/*` request passes the full pipeline. Blocked = 403 + event + audit + notify if high/critical.
- **Outgoing:** LLM calls go through sanitizer + BYOK vault. File downloads go through cookieless signed URLs with `Content-Disposition: attachment`.
- **Intel in:** CISA KEV (15-min refresh) + NVD + curated advisories → match to stack → auto-fix queue.
- **Intel out:** Hotspots + events + audit → SOC dashboard + Slack/webhook/email to admin.

## Tenancy

- Subdomain `rch.resiliencesynch.au` → tenant slug `rch`
- JWT claim `tenant_id` is authoritative. URL `:tenantId` must equal it, else 404.
- Postgres: `SET LOCAL app.tenant_id = 'rch'` on every transaction → RLS denies cross-tenant rows even if app code has a bug.
- Emergency links: `token_hash` lookup server-side, never client-supplied tenant. PIN: 5 fails → exponential backoff (1m → 5m → 15m → 60m).

## Modes

- `monitor` — log only, don't block. Use for first 48h after deploy.
- `learning` — build baselines, challenge suspects, don't isolate.
- `enforce` — full block / isolate. Default in production.

## Human-in-the-loop

- Auto-fixes are **proposed**, never auto-applied to prod. Admin approves in dashboard → patch returned → operator applies via git → CI (Trivy + gitleaks + BOLA tests) → Coolify deploy → Sentinel re-scans.
- Isolations auto-expire in 15 min unless admin extends. Manual isolate/release in dashboard.

## Compliance mapping

- ISO 27001 — audit, access control, incident response, logging
- APRA CPS 230 — immutable audit, operational resilience, third-party (LLM) risk
- ISO 22301 — crisis-room + emergency-link guardrails, continuity of security during incident
- OWASP API Top 10 2023 — BOLA (API1), auth, rate-limit, injection
- NIST CSF 2.0 — Govern / Protect / Detect / Respond / Recover mapped to Sentinel modules
