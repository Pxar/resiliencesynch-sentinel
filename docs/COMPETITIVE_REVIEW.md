# Competitive Review — Why Sentinel Exists

> Researched Dec 2026 from vendor docs, CISA KEV, OWASP, and public comparisons.

## Leaders (what they do best)

| Provider | Strength | Price signal (2026) | Gap for ResilienceSynch |
| --- | --- | --- | --- |
| **Cloudflare WAF + Bot Management** | Best value edge WAF, huge attack-visibility network, free to enterprise | Pro $20/mo, Business $200/mo, Bot Mgmt = Enterprise add-on | Knows the internet, not *your* tenants, emergency PIN links, or LLM gateway. No BOLA/RLS, no prompt-injection, no auto-fix for your code. |
| **AWS WAF + Bot Control** | Cloud-native, WCU-based, tight AWS integration | Pay-per-request + WCU | Same gap — generic rules, no resilience-SaaS behaviour baseline, no multi-tenant RLS. |
| **Fastly Next-Gen WAF** | SmartParse (not regex) = very low false positives, great API schema validation | Quote | Excellent WAF, but not a full SOC, no global threat-intel-to-fix loop, no BYOK/prompt guard. |
| **Akamai / Imperva** | Enterprise depth, compliance-grade WAF, market-leading bot defence (Akamai) | Quote only | Heavy, expensive, needs a team. Solo-operator hostile. |
| **Wiz CNAPP** | Fastest agentless multi-cloud visibility, attack-path graph | ~$50k/yr enterprise | Sees cloud posture, not live request behaviour, not BOLA in real time, not emergency-link abuse. |
| **Palo Alto Prisma / Cortex Cloud + Prisma AIRS** | Broadest code-to-cloud CNAPP, #1 in AI-SPM editorial ranking Nov 2026 | ~$10k/yr module pricing, quote | Broad but complex to run solo. AI-SPM is strong, but not wired to *your* LLM gateway + prompt sanitizer + BYOK vault. |
| **CrowdStrike Falcon Cloud Security** | Best endpoint + threat intel, EDR-to-cloud unification | ~$8/endpoint/mo | Endpoint-first. Not a front-door for a SaaS, not a tenant guard. |

## The gap Sentinel fills

No vendor ships **one front-door that knows ResilienceSynch's behaviour**:

1. **Multi-tenant BOLA** — every request must prove tenant ownership, backed by Postgres RLS. Generic WAFs cannot do this.
2. **Resilience-specific surfaces** — zero-login stakeholder links, offline emergency PIN views, crisis-room activation, multi-LLM plan drafting. These are high-value targets with bespoke guardrails (128-bit tokens, TTL, PIN backoff, prompt delimiters).
3. **Behavioural baseline** — "how this tenant normally behaves" (endpoints, geos, hours, UAs) vs. live traffic. Generic anomaly tools don't learn per-tenant SaaS behaviour.
4. **Threat-intel → fix loop in one place** — CISA KEV (1,814 entries, 119 added in last 90 days to Dec 4, 2026) → match to *your* stack → auto-fix proposal → human approve → deploy via Coolify. Competitors stop at "alert".
5. **Solo-operator operability** — one Docker service, one dashboard, one audit chain, real-time admin notify. No SOC team required.

## Sentinel's design choice

**Don't replace Cloudflare / Wiz / CrowdStrike — sit in front of them and wire them together.**

- Cloudflare Worker = outer ring (edge WAF, DDoS, bot challenge)
- Sentinel (this repo) = inner, app-aware ring (WAF + BOLA + anomaly + LLM + vault + audit)
- Wiz / Prisma / CrowdStrike = optional posture + endpoint feeds (import their findings into Sentinel's vuln queue)
- CISA KEV + NVD = free, authoritative, always-on intel

That is why Sentinel is built as a single deployable service on BinaryLane + Coolify, not as a new vendor lock-in.

## Sources

- Cloudflare vs AWS vs Akamai vs Imperva comparisons, 2026 (EdgeOne, Indusface, CybersecurityNews)
- Wiz vs Prisma vs CrowdStrike CNAPP comparisons, May–Nov 2026 (Axis Intelligence, Onam Security)
- Prisma AIRS / AI-SPM ranking, Nov 2026 (Globe Market Research)
- CISA KEV Catalog — Dec 3–4, 2026 additions: CVE-2026-139934 (Azure APIM), CVE-2026-80325/80326 (PingIDM), CVE-2026-87887 (Acronis)
- OWASP API Security Top 10 2023 — API1 BOLA #1, OWASP Top 10 A01 Broken Access Control
