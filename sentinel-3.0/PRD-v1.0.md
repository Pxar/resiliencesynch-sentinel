# Sentinel 3.0 - PRD v1.0
Advanced AI-powered 24/7 sentinel: continuous pen-testing, vulnerability discovery, autonomous response - before AI attackers find them.
Locked v1.0 - 12 Dec 2026 - Lite proxy path: UNTOUCHED by Phase 1

## 1. Why
AI compressed timelines: CrowdStrike 2026 eCrime breakout 29 min avg, fastest 27s. AI adversaries +89%. AWS MadPot: 800% spike on exposed AI tools. ASD: 1500+ major incidents (+20%). Nov 2026: record 25 disclosed attacks. Australia vulnerability-to-breach: years -> hours -> 31 min (Dec 2026). Dec 2026 wave: Woolworths ~14M, Australia Post 5M+, Bunnings 70k, NAB + banks DDoS, NSW Health, Monash IVF, Estia, Cabrini, Regis, Court Services Victoria, QLD Justice, Cabcharge, Flight Centre, Megaport, Nick Scali, Snowys, 4WD Supacentre. Patching averages 43 days. Prevention-only fails.

## 2. Vision / Principles
True 24/7 sentinel: scan on every deploy, every new CVE, every hour. Never break prod: Phase 1 never blocks, never rate-limits, never rewrites. Out-of-band. Full exploit attempts only on sentinel-test. Human-in-the-loop: AI suggests, human approves. No auto-merge to prod in Phase 1/2. Lean solo-ops: one service, JSON store, zero mandatory deps, no DB. Proof, not promises: every finding has evidence, reasoning, fix, audit trail.

## 3. Architecture - Lite proxy untouched
Lite proxy (8080): forward, log, apply virtual patch only when Phase 2 tells it to. Phase 1 (8081, NEW Coolify app): Scanner + AI Brain + Dashboard. Separate container/volume. Talks over HTTPS like any external scanner. Never in request path. Phase 2: Brain -> Lite via signed API: WAF rule in monitor, then enforce after approval. Phase 3: Brain -> Runtime: isolate session, flip tenant to degraded mode.

## 4. Phase 1 - Scanner + AI Triage + Dashboard
Scanner - safe checks only on prod: Asset discovery (SCAN_TARGETS), security headers (HSTS, CSP, X-Frame, X-Content-Type), exposed paths GET only (/.env, /.git/HEAD, /admin, /api/docs, /swagger), cookie flags (Secure/HttpOnly/SameSite), server leakage, open-redirect header check (do not follow), TLS, rate-limit probe max 5 requests. No exploitation, no brute force.
AI Triage: Severity Critical/High/Medium/Low/Info, CVSS-like score, exploitability reasoning, fix, effort. Dedupe by target+check. Deterministic if no LLM_API_KEY, LLM second pass if key set, fallback on failure. Critical requires evidence.
Dashboard: Single page, no external CDN. Risk score 0-100, counts, findings table, threat intel strip, Run Scan (requires ?key=). API: GET /api/v1/health, /summary, /findings, /assets, /intel, POST /api/v1/scan. Data: data/findings.json, data/audit.jsonl.
Threat intel (Phase 1): Curated: CISA KEV .NET zero-day, exposed AI tools / MCP, breakout 29 min. Phase 2: live CISA KEV + NVD + GitHub Advisories, auto-match to stack.

## 5. Phase 2 - Virtual patching + Fix PRs (next)
Brain generates exact patch: code diff, Traefik/Cloudflare WAF rule, config, dep upgrade. Human approves -> WAF rule to Lite in monitor, then enforce. Fix PRs in GitHub, no auto-merge. Live CVE feed auto-scan on new CVE.

## 6. Phase 3 - Autonomous response (future, with approval)
Behavioural anomaly per tenant, auto-isolate session not whole tenant. Deception honeypots /admin, /.env. Graceful degradation: read-only / manual order path. Decision Latency: Time-to-Detect / Virtual-Patch / Pivot, target <5 min. Board reporting: risk, third-party concentration, data-hoarding check.

## 7. Data, privacy, safety
No prod exploitation. No PII exfiltration. Scanner stores headers/status/short snippets only. If /.env readable, treat all secrets as compromised - rotate immediately. Audit append-only. Multi-site via SCAN_TARGETS.

## 8. Acceptance - Phase 1
Dashboard loads on 8081, no CDN, no blank screen. Scan of resiliencesynch.au + rch + sentinel-test completes, findings have evidence+fix+severity. test123.resiliencesynch.au/login shows Workspace not found test123. Lite untouched: login + Switch still work while Phase 1 scans. Host calm: no spike. Deterministic triage works with no LLM key; LLM works when set.

## 9. Risks
Scanner breaks prod -> safe GET only, low volume, sentinel-test for full tests. LLM hallucinates -> deterministic fallback, evidence required. Virtual patch breaks login (CSP) -> Phase 2 monitor first, test login+Switch. Alert fatigue -> dedupe + triage. Host overload -> out-of-band, separate container, 60 min interval.

## Appendix - Targets
Default SCAN_TARGETS: https://resiliencesynch.au, https://rch.resiliencesynch.au, https://sentinel-test.resiliencesynch.au. Do not scan sites you do not own without authorisation.
- End PRD v1.0 -
