/**
 * ResilienceSynch Sentinel 1.3 â€” Frontline AI Security Module (fixed build: complete src/ + tests/ + wired routes + real OSM map)
 * The door to resiliencesynch.au. Every request in/out passes through here.
 *
 * Pipeline (in order):
 *  1. Request ID + Geo + fingerprint
 *  2. WAF (SQLi / XSS / traversal / SSRF / scanner signatures)
 *  3. Bot detection (behavioural + header + velocity)
 *  4. Rate limiting (per-IP, per-user, per-endpoint, PIN backoff)
 *  5. Tenant guard (JWT -> tenant_id, BOLA/IDOR check, RLS context)
 *  6. AI anomaly engine (baseline vs live behaviour)
 *  7. Handler / proxy to core ResilienceSynch app
 *  8. Immutable audit (hash-chained) + real-time notify + map hotspot
 *
 * Modes: monitor | learning | enforce (env SENTINEL_MODE)
 * In monitor, blocks are logged but not enforced â€” use for first 48h.
 */

import express from 'express';
import sentinelProxy from "./proxy.js";
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import path from 'path';
import { fileURLToPath } from 'url';
import { randomUUID } from 'crypto';
import fs from 'node:fs';

import { wafInspect } from './src/edge/waf.js';
import { botScore } from './src/edge/botDetector.js';
import { rateLimitCheck, pinAttemptCheck } from './src/edge/rateLimiter.js';
import { tenantGuard, requireRole } from './src/auth/tenantGuard.js';
import { anomalyScore, recordBehaviour } from './src/ai/anomaly.js';
import { getThreatIntel, refreshThreatIntel, matchIntelToStack } from './src/ai/threatIntel.js';
import { scanCodebase, listFixes, approveFix } from './src/ai/autoFixer.js';
import { scanUpload } from './src/vault/fileScanner.js';
import { encryptByok, decryptByok } from './src/vault/byok.js';
import { sanitizeForLLM } from './src/ai/promptSanitizer.js';
import { audit, getAudit, verifyAuditChain } from './src/audit/auditLog.js';
import { notifyAdmin, notifyWebhook } from './src/notify/notifier.js';
import { geoLookup, hotspotAggregate } from './src/map/geo.js';
import { runPentest, buildReport } from './src/pentest/engine.js';
import { wiredRoutes } from './integration/wiredRoutes.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express()
app.use((req,res,next)=>{ if(req.path.endsWith('.html')||req.path==='/') res.setHeader('Content-Type','text/html; charset=utf-8'); if(req.path.endsWith('.js')) res.setHeader('Content-Type','application/javascript; charset=utf-8'); next(); });;

const PORT = process.env.PORT || 8080;
const MODE = process.env.SENTINEL_MODE || 'enforce'; // enforce | monitor | learning
// SOC page must show the LIVE mode (saved by /sentinel/api/mode in /app/data/mode.json),
// not just the env var at boot. Otherwise the toggle looks dead on the SOC page.
// Permissive CSP for the SOC page only - it uses inline <style> + inline <script> + onclick="..."
// Helmet's global CSP blocks inline, so SOC buttons never run. This header overrides Helmet for /index.html only.
const SOC_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://static.cloudflareinsights.com https://unpkg.com; script-src-elem 'self' 'unsafe-inline' https://static.cloudflareinsights.com https://unpkg.com; script-src-attr 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://unpkg.com; style-src-elem 'self' 'unsafe-inline' https://unpkg.com; style-src-attr 'self' 'unsafe-inline'; img-src 'self' data: https://*.tile.openstreetmap.org https://tile.openstreetmap.de https://*.tile.openstreetmap.de https://*.basemaps.cartocdn.com https://server.arcgisonline.com https://*.arcgisonline.com; connect-src 'self' https://*.tile.openstreetmap.org https://tile.openstreetmap.de https://*.tile.openstreetmap.de https://*.basemaps.cartocdn.com https://server.arcgisonline.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
function getLiveMode(){
  try {
    const raw = fs.readFileSync('/app/data/mode.json', 'utf8');
    const j = JSON.parse(raw);
    if (j.mode === 'monitor' || j.mode === 'enforce' || j.mode === 'learning') return j.mode;
  } catch {}
  try {
    const raw2 = fs.readFileSync(new URL('./data/mode.json', import.meta.url), 'utf8');
    const j2 = JSON.parse(raw2);
    if (j2.mode === 'monitor' || j2.mode === 'enforce' || j2.mode === 'learning') return j2.mode;
  } catch {}
  return MODE;
}

// ---- In-memory stores (production: replace with Redis + Postgres) ----
// These are intentionally explicit so a solo operator can see the whole state.
export const store = {
  events: [], // security events, newest first, capped
  blockedIPs: new Map(), // ip -> { until, reason, count }
  isolatedTenants: new Set(),
  isolatedIPs: new Set(),
  baselines: new Map(), // tenant -> baseline stats
  pinAttempts: new Map(), // pinId -> { fails, lockedUntil }
  vulns: [],
  fixes: [],
  intel: { updatedAt: null, kev: [], advisories: [] },
  stats: { total: 0, blocked: 0, challenged: 0, allowed: 0, byType: {}, lastReset: Date.now() },
  pentestRuns: [], // Sentinel 2.0 pentest runs, newest first, capped at 50
};

function pushEvent(ev) {
  const full = { id: randomUUID(), ts: new Date().toISOString(), ...ev };
  store.events.unshift(full);
  if (store.events.length > 2000) store.events.length = 2000;
  store.stats.total++;
  if (full.action === 'BLOCK') store.stats.blocked++;
  if (full.action === 'CHALLENGE') store.stats.challenged++;
  if (full.action === 'ALLOW') store.stats.allowed++;
  store.stats.byType[full.type] = (store.stats.byType[full.type] || 0) + 1;
  audit(full);
  // Real-time: high/critical always notifies. Medium batches in dashboard.
  if (full.severity === 'critical' || full.severity === 'high') {
    notifyAdmin(full).catch(() => {});
    notifyWebhook(full).catch(() => {});
  }
  return full;
}

// ---- Hardening headers â€” Leaflet + OpenStreetMap allowed, nothing else ----
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://unpkg.com'],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://unpkg.com'],
      imgSrc: ["'self'", 'data:', 'https://*.tile.openstreetmap.org', 'https://tile.openstreetmap.de', 'https://*.tile.openstreetmap.de', 'https://*.basemaps.cartocdn.com', 'https://server.arcgisonline.com', 'https://*.arcgisonline.com'],
      connectSrc: ["'self'", 'https://*.tile.openstreetmap.org', 'https://tile.openstreetmap.de', 'https://*.tile.openstreetmap.de', 'https://*.basemaps.cartocdn.com', 'https://server.arcgisonline.com'],
      frameAncestors: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
    },
  },
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  frameguard: { action: 'deny' },
  referrerPolicy: { policy: 'no-referrer' },
  crossOriginResourcePolicy: { policy: 'same-origin' },
}));
app.use(cors({ origin: (o, cb) => cb(null, true), credentials: true }));
app.use(express.json({ limit: '10mb', verify: (req, res, buf) => { try { req.rawBody = buf; } catch {} } }));
app.use(express.urlencoded({ extended: true, verify: (req, res, buf) => { try { req.rawBody = buf; } catch {} } }));
app.use(cookieParser());
// SOC page (/index.html) with its own CSP that allows its inline code - overrides Helmet for this page only.
app.get('/index.html', (req, res) => {
  res.setHeader('Content-Security-Policy', SOC_CSP);
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

// ---- 1. Fingerprint + Geo ----
app.use((req, res, next) => {
  req.id = randomUUID();
  req.start = Date.now();
  const ip = (req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']?.split(',')[0] || req.ip || '127.0.0.1').trim();
  req.clientIp = ip;
  req.geo = geoLookup(ip);
  req.fingerprint = [
    req.headers['user-agent'] || '',
    req.headers['accept-language'] || '',
    req.headers['sec-ch-ua'] || '',
  ].join('|').slice(0, 400);
  // Tenant from subdomain: rch.resiliencesynch.au -> tenant slug rch
  const host = (req.headers.host || '').toLowerCase();
  req.tenantSlug = host.split('.')[0] && host.includes('resiliencesynch.au') && host.split('.')[0] !== 'www' && host.split('.')[0] !== 'resiliencesynch' ? host.split('.')[0] : null;
  next();
});

// ---- Health (no auth, for Coolify) â€” MUST be BEFORE the WAF pipeline ----
// 1.3.2 fix: health was defined AFTER the pipeline, so localhost health checks
// (Host: localhost:8080) were blocked as SSRF and Coolify saw the app as down.
app.get('/api/v1/health', (req, res) => {
  res.json({ status: 'protected', mode: MODE, uptime: process.uptime(), events: store.events.length, intelUpdatedAt: store.intel.updatedAt, version: '2.1.0' });
});

// ---- 2-4. Front-door pipeline for /api/* and /gateway/* ----
app.use(['/api', '/gateway'], async (req, res, next) => {
  // Health bypass â€” defense in depth, even if route order changes later
  if (req.path === '/api/v1/health' || req.path === '/health') return next();
  // 2.0: admin test endpoints bypass the attacker pipeline â€” Simulate + Pentest are admin actions that
  // deliberately send attack-shaped payloads to TEST the controls. Blocking them here would make the
  // test itself fail silently. They only create synthetic events / run read-only checks, never real exploits.
  if (req.path === '/api/v1/security/simulate-attack' || req.path.startsWith('/api/v1/pentest')) return next();
  const ip = req.clientIp;

  // Isolated IP / tenant â€” immediate drop
  if (store.isolatedIPs.has(ip)) {
    const ev = pushEvent({ type: 'ISOLATED_IP', severity: 'high', action: 'BLOCK', ip, geo: req.geo, path: req.path, detail: 'Request from isolated IP dropped at door', tenant: req.tenantSlug });
    return res.status(403).json({ error: 'isolated', requestId: req.id, eventId: ev.id });
  }

  // WAF
  const waf = wafInspect(req);
  if (waf.block) {
    const ev = pushEvent({ type: waf.rule, severity: waf.severity, action: getLiveMode() === 'enforce' ? 'BLOCK' : 'LOG', ip, geo: req.geo, path: req.path, detail: waf.detail, tenant: req.tenantSlug, payload: waf.sample });
    if (getLiveMode() === 'enforce') return res.status(403).json({ error: 'blocked_by_waf', rule: waf.rule, requestId: req.id, eventId: ev.id });
  }

  // Bot
  const bot = botScore(req);
  if (bot.score >= 85) {
    const ev = pushEvent({ type: 'AI_BOT', severity: 'high', action: getLiveMode() === 'enforce' ? 'BLOCK' : 'LOG', ip, geo: req.geo, path: req.path, detail: `Bot score ${bot.score}: ${bot.reasons.join(', ')}`, tenant: req.tenantSlug });
    if (getLiveMode() === 'enforce') return res.status(403).json({ error: 'bot_blocked', requestId: req.id, eventId: ev.id });
  } else if (bot.score >= 55) {
    pushEvent({ type: 'SUSPECT_BOT', severity: 'medium', action: 'CHALLENGE', ip, geo: req.geo, path: req.path, detail: `Challenge â€” bot score ${bot.score}`, tenant: req.tenantSlug });
    // In real Cloudflare deploy, this becomes a Managed Challenge. Here we add a delay + header.
    res.setHeader('X-Sentinel-Challenge', '1');
  }

  // Rate limit
  const rl = rateLimitCheck(req);
  if (!rl.allowed) {
    const ev = pushEvent({ type: 'RATE_LIMIT', severity: 'medium', action: 'BLOCK', ip, geo: req.geo, path: req.path, detail: `Rate limit: ${rl.reason}`, tenant: req.tenantSlug });
    return res.status(429).json({ error: 'rate_limited', retryAfter: rl.retryAfter, requestId: req.id, eventId: ev.id });
  }

  // Anomaly â€” learns what "normal" looks like per tenant
  const anomaly = anomalyScore(req, store.baselines);
  recordBehaviour(req, store.baselines);
  if (anomaly.score >= 80) {
    const ev = pushEvent({ type: 'BEHAVIOUR_ANOMALY', severity: 'high', action: getLiveMode() === 'enforce' ? 'ISOLATE' : 'LOG', ip, geo: req.geo, path: req.path, detail: `Anomaly ${anomaly.score}: ${anomaly.reasons.join(', ')}`, tenant: req.tenantSlug });
    if (getLiveMode() === 'enforce') {
      store.isolatedIPs.add(ip);
      setTimeout(() => store.isolatedIPs.delete(ip), 15 * 60 * 1000); // 15 min auto-isolation, admin can extend
      return res.status(403).json({ error: 'isolated_anomaly', requestId: req.id, eventId: ev.id });
    }
  }

  next();
});

// ---- Health lives above, before the WAF pipeline (see 1.3.2 fix) ----

// ---- Security APIs (protected by tenantGuard in production â€” demo allows dashboard) ----

// Status + stats for SOC dashboard
app.get('/api/v1/security/status', (req, res) => {
  res.json({
    mode: getLiveMode(),
    status: store.isolatedTenants.size ? 'containing' : 'protected',
    stats: store.stats,
    intel: { updatedAt: store.intel.updatedAt, kevCount: store.intel.kev.length, advisories: store.intel.advisories.length },
    blockedIPs: [...store.blockedIPs.keys()].length,
    isolatedIPs: [...store.isolatedIPs].length,
    auditVerified: verifyAuditChain().ok,
    tenantSlug: req.tenantSlug,
  });
});

// Live events feed
app.get('/api/v1/security/events', (req, res) => {
  const { severity, type, limit = 100 } = req.query;
  let list = store.events;
  if (severity) list = list.filter(e => e.severity === severity);
  if (type) list = list.filter(e => e.type === type);
  res.json(list.slice(0, Number(limit)));
});

// Global map hotspots
app.get('/api/v1/security/map/hotspots', (req, res) => {
  res.json(hotspotAggregate(store.events));
});

// Threat intel â€” live + cached
app.get('/api/v1/security/threat-intel', async (req, res) => {
  const intel = await getThreatIntel(store);
  res.json(intel);
});
app.post('/api/v1/security/threat-intel/refresh', async (req, res) => {
  const intel = await refreshThreatIntel(store);
  pushEvent({ type: 'INTEL_REFRESH', severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `Threat intel refreshed: ${intel.kev.length} KEV, ${intel.advisories.length} advisories` });
  res.json(intel);
});

// Proactive: match intel to this stack
app.get('/api/v1/security/threat-intel/match', async (req, res) => {
  const matches = await matchIntelToStack(store);
  res.json(matches);
});

// Vulnerabilities + auto-fix queue (human-in-the-loop)
app.get('/api/v1/security/vulnerabilities', async (req, res) => {
  const result = await scanCodebase();
  store.vulns = result.vulns;
  store.fixes = result.fixes;
  res.json(result);
});
app.get('/api/v1/security/fixes', (req, res) => res.json(store.fixes));
app.post('/api/v1/security/fixes/:id/approve', (req, res) => {
  const out = approveFix(store, req.params.id, req.body?.approvedBy || 'admin');
  if (!out.ok) return res.status(404).json(out);
  pushEvent({ type: 'AUTOFIX_APPROVED', severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `Auto-fix approved: ${out.fix.title}` });
  res.json(out);
});
app.post('/api/v1/security/fixes/:id/reject', (req, res) => {
  const fix = store.fixes.find(f => f.id === req.params.id);
  if (!fix) return res.status(404).json({ ok: false });
  fix.status = 'rejected';
  res.json({ ok: true, fix });
});

// ---- Sentinel 2.0 Pentest â€” AI-native, human-validated, continuous ----
// Runs the engine (real control tests, not scanner guesses), stores the run, human-validates findings.
app.post('/api/v1/pentest/run', async (req, res) => {
  try {
    const { scope = 'sentinel', mode = 'white-box', categories = null } = req.body || {};
    const run = await runPentest({ scope, mode, categories });
    store.pentestRuns.unshift(run);
    if (store.pentestRuns.length > 50) store.pentestRuns.length = 50;
    pushEvent({ type: 'PENTEST_RUN', severity: run.summary.fail ? 'high' : 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `Pentest run ${run.id.slice(0, 8)} â€” Grade ${run.grade} (${run.score}/100), ${run.summary.fail} proven exploit(s), ${run.summary.needsHuman} need human review` });
    res.json({ ok: true, run });
  } catch (e) { res.status(500).json({ ok: false, error: String(e?.message || e) }); }
});
app.get('/api/v1/pentest/runs', (req, res) => { res.json(store.pentestRuns.map(r => ({ id: r.id, startedAt: r.startedAt, scope: r.scope, mode: r.mode, score: r.score, grade: r.grade, verdict: r.verdict, summary: r.summary, retestOf: r.retestOf || null }))); });
app.get('/api/v1/pentest/runs/:id', (req, res) => { const r = store.pentestRuns.find(x => x.id === req.params.id); if (!r) return res.status(404).json({ ok: false }); res.json({ ok: true, run: r }); });
app.post('/api/v1/pentest/runs/:id/findings/:findingId/validate', (req, res) => {
  const run = store.pentestRuns.find(x => x.id === req.params.id); if (!run) return res.status(404).json({ ok: false });
  const f = run.findings.find(x => x.id === req.params.findingId); if (!f) return res.status(404).json({ ok: false });
  const { verdict = 'confirm', note = '' } = req.body || {};
  if (verdict === 'confirm') f.validation = { status: 'HUMAN_VALIDATED', validatedBy: 'admin', validatedAt: new Date().toISOString(), note };
  else if (verdict === 'dismiss') f.validation = { status: 'DISMISSED', validatedBy: 'admin', validatedAt: new Date().toISOString(), note };
  else return res.status(400).json({ ok: false, error: 'verdict must be confirm|dismiss' });
  pushEvent({ type: 'PENTEST_VALIDATED', severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `Human ${verdict} on ${f.id} â€” ${f.title}` });
  res.json({ ok: true, finding: f });
});
app.post('/api/v1/pentest/runs/:id/retest', async (req, res) => {
  const prev = store.pentestRuns.find(x => x.id === req.params.id); if (!prev) return res.status(404).json({ ok: false });
  const run = await runPentest({ scope: prev.scope, mode: prev.mode });
  run.retestOf = prev.id;
  store.pentestRuns.unshift(run); if (store.pentestRuns.length > 50) store.pentestRuns.length = 50;
  pushEvent({ type: 'PENTEST_RETEST', severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `Pentest retest of ${prev.id.slice(0, 8)} -> ${run.id.slice(0, 8)} â€” Grade ${run.grade} (${run.score}/100)` });
  res.json({ ok: true, run });
});
app.get('/api/v1/pentest/runs/:id/report', (req, res) => {
  const run = store.pentestRuns.find(x => x.id === req.params.id); if (!run) return res.status(404).json({ ok: false });
  const format = ['executive', 'technical', 'certificate'].includes(req.query.format) ? req.query.format : 'executive';
  res.json({ ok: true, report: buildReport(run, format) });
});

// Simulate an attack â€” for demo / tabletop / board reporting (safe, synthetic)
app.post('/api/v1/security/simulate-attack', (req, res) => {
  const _rawKind = (req.body && (req.body.kind || req.body.type)) || 'sqli';
    const _kindMap = { sql_injection:'sqli', sqli:'sqli', sql:'sqli', bola_attempt:'bola', bola:'bola', ai_bot:'bot', bot:'bot', credential_stuffing:'brute', stuffing:'brute', brute:'brute', pin_brute:'pin', pin:'pin', xss:'xss', port_scan:'scan', scan:'scan' };
    const kind = _kindMap[String(_rawKind).toLowerCase()] || 'sqli';
    const { country = 'RU', city = 'Moscow' } = req.body || {};
  const templates = {
    sqli: { type: 'SQL_INJECTION', severity: 'high', detail: "Blocked SQLi: ' OR 1=1 -- on /api/plans" },
    xss: { type: 'XSS', severity: 'high', detail: 'Blocked stored XSS <script> in evidence upload' },
    bot: { type: 'AI_BOT', severity: 'high', detail: 'AI scanner probing /api/* â€” 240 req/min, headless fingerprint' },
    bola: { type: 'BOLA_ATTEMPT', severity: 'critical', detail: 'Tenant A tried to read Tenant B plan via swapped ID â€” RLS denied' },
    brute: { type: 'CREDENTIAL_STUFFING', severity: 'high', detail: 'Credential stuffing on /auth/login â€” 38 attempts, backoff applied' },
    pin: { type: 'PIN_BRUTE', severity: 'medium', detail: 'Emergency PIN brute force â€” locked after 4 fails' },
    scan: { type: 'PORT_SCAN', severity: 'medium', detail: 'Port scan probing internal ports â€” dropped' },
  };
  const t = templates[kind] || templates.sqli;
  const ev = pushEvent({ ...t, action: 'BLOCK', ip: `203.0.113.${Math.floor(Math.random() * 200) + 1}`, geo: { country, city, lat: -33 + Math.random() * 60, lng: 20 + Math.random() * 100 }, path: '/api/simulate', detail: t.detail });
  res.json(ev);
});

// Isolate / release â€” admin actions
app.post('/api/v1/security/isolate', (req, res) => {
  const { ip, tenant, reason } = req.body || {};
  if (ip) store.isolatedIPs.add(ip);
  if (tenant) store.isolatedTenants.add(tenant);
  const ev = pushEvent({ type: 'MANUAL_ISOLATE', severity: 'high', action: 'ISOLATE', ip: ip || req.clientIp, geo: req.geo, path: req.path, detail: `Manual isolate: ${reason || 'admin action'} ip=${ip || ''} tenant=${tenant || ''}` });
  res.json({ ok: true, event: ev });
});
app.post('/api/v1/security/release', (req, res) => {
  const { ip, tenant } = req.body || {};
  if (ip) store.isolatedIPs.delete(ip);
  if (tenant) store.isolatedTenants.delete(tenant);
  res.json({ ok: true });
});

// ---- WIRED REAL ROUTES â€” plan / crisis / evidence behind tenantGuard ----
// These REPLACE the demo plan routes. They are mounted before any legacy/demo
// handler so they take precedence. Legacy routes are wrapped separately in server.wired.js.
app.use('/api/v1/tenants/:tenantId', wiredRoutes);

// ---- Tenant-guarded core APIs (wired, not demo) ----
// Demo GET /plans/:planId and POST /plans removed â€” now served by routes/plans.wired.js
// with full CRUD, 36-item assessment, and dependency mapping.

// ---- Emergency PIN link â€” exponential backoff ----
app.post('/api/v1/emergency/:linkId/pin', (req, res) => {
  const { linkId } = req.params;
  const { pin } = req.body || {};
  const check = pinAttemptCheck(store, linkId, pin === '1234'); // demo: correct PIN is 1234 â€” replace with real hash compare
  if (!check.allowed) {
    pushEvent({ type: 'PIN_BRUTE', severity: 'medium', action: 'BLOCK', ip: req.clientIp, geo: req.geo, path: req.path, detail: `PIN locked for link ${linkId}: ${check.reason}` });
    return res.status(429).json({ error: 'pin_locked', retryAfter: check.retryAfter });
  }
  if (!check.ok) {
    pushEvent({ type: 'PIN_FAIL', severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `PIN fail ${check.fails}/5 for link ${linkId}` });
    return res.status(401).json({ error: 'invalid_pin', attemptsLeft: 5 - check.fails });
  }
  pushEvent({ type: 'PIN_SUCCESS', severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `Emergency PIN accepted for link ${linkId}` });
  res.json({ ok: true, view: 'emergency-offline' });
});

// ---- LLM Gateway â€” prompt-injection sanitized, BYOK encrypted ----
app.post('/api/v1/ai/draft', tenantGuard, (req, res) => {
  const { documentText = '', prompt = '' } = req.body || {};
  const clean = sanitizeForLLM(documentText, prompt);
  if (clean.blocked) {
    pushEvent({ type: 'PROMPT_INJECTION', severity: 'high', action: 'BLOCK', ip: req.clientIp, geo: req.geo, path: req.path, detail: `Prompt injection blocked: ${clean.reasons.join(', ')}`, tenant: req.tenant?.id });
    return res.status(400).json({ error: 'prompt_injection_blocked', reasons: clean.reasons });
  }
  // In production, forward clean.sanitized to LLM with zero-retention + BYOK key from vault.
  res.json({ ok: true, sanitized: clean.sanitized.slice(0, 500), delimiters: 'applied', zeroRetention: true, note: 'Forward to OpenAI/Anthropic/Gemini/DeepSeek with BYOK + zero-retention in prod' });
});

// BYOK vault demo
app.post('/api/v1/vault/byok', tenantGuard, requireRole(['admin']), (req, res) => {
  const { provider, apiKey } = req.body || {};
  if (!provider || !apiKey) return res.status(400).json({ error: 'provider_and_apiKey_required' });
  const enc = encryptByok(apiKey);
  pushEvent({ type: 'BYOK_STORED', severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `BYOK key stored for ${provider} (AES-256-GCM, KMS)`, tenant: req.tenant?.id });
  res.json({ ok: true, provider, encrypted: enc.ciphertext.slice(0, 32) + 'â€¦', keyId: enc.keyId, neverPlaintext: true });
});
app.post('/api/v1/vault/byok/decrypt', tenantGuard, requireRole(['admin']), (req, res) => {
  try {
    const out = decryptByok(req.body || {});
    res.json({ ok: true, decryptedLength: out.length });
  } catch { res.status(400).json({ error: 'decrypt_failed' }); }
});

// File upload â€” scanned before storage
app.post('/api/v1/vault/upload', tenantGuard, async (req, res) => {
  const { filename = 'evidence.pdf', contentBase64 = '', mime = 'application/pdf' } = req.body || {};
  const result = await scanUpload({ filename, contentBase64, mime });
  if (!result.safe) {
    pushEvent({ type: 'MALWARE_UPLOAD', severity: 'critical', action: 'BLOCK', ip: req.clientIp, geo: req.geo, path: req.path, detail: `Malware blocked in ${filename}: ${result.reasons.join(', ')}`, tenant: req.tenant?.id });
    return res.status(400).json({ error: 'malware_blocked', reasons: result.reasons });
  }
  pushEvent({ type: 'FILE_SCANNED', severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail: `File scanned clean: ${filename}`, tenant: req.tenant?.id });
  // In prod: store to S3/R2, serve via cookieless signed URL with Content-Disposition: attachment
  res.json({ ok: true, filename, scan: result, storage: 's3/r2 signed URL (cookieless domain)', contentDisposition: 'attachment' });
});

// Audit
app.get('/api/v1/security/audit', (req, res) => res.json(getAudit(Number(req.query.limit || 100))));
app.get('/api/v1/security/audit/verify', (req, res) => res.json(verifyAuditChain()));


// Phase 3 2.2.0 + 2.2.6: /sentinel is handled ONLY by proxy.js (sentinelProxy.middleware, mounted below).
// Do NOT add a /sentinel route here - it would bypass the host check (rch must 404)
// and serve index.html for /sentinel/api/status instead of JSON.
app.get('/', async (req, res, next) => {
  const UP = process.env.SENTINEL_UPSTREAM || '';
  if (!UP) { return res.sendFile(path.join(__dirname, 'public', 'index.html')); }
  try {
    const r = await fetch(UP + '/', { headers: { 'user-agent': req.headers['user-agent'] || 'Sentinel-Proxy' } });
    const t = await r.text();
    res.status(r.status);
    const ct = r.headers.get('content-type'); if (ct) res.set('content-type', ct);
    return res.send(t);
  } catch(e) { return next(); }
});

app.get("/api/v1/proxy/status", sentinelProxy.statusHandler);
app.use(sentinelProxy.middleware);

// Fallback â€” SPA
app.get('*', (req, res) => {
  if (req.path.startsWith('/api')) return res.status(404).json({ error: 'not_found' });
  res.setHeader('Content-Security-Policy', SOC_CSP);
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Seed: a few realistic past events so the SOC map is alive on first load
function seed() {
  const seeds = [
    { type: 'AI_BOT', severity: 'high', action: 'BLOCK', ip: '185.220.101.4', geo: { country: 'NL', city: 'Amsterdam', lat: 52.37, lng: 4.89 }, path: '/api/auth/login', detail: 'AI scanner probing auth â€” 312 req/min, blocked' },
    { type: 'SQL_INJECTION', severity: 'high', action: 'BLOCK', ip: '45.155.204.12', geo: { country: 'RU', city: 'Moscow', lat: 55.75, lng: 37.61 }, path: '/api/plans', detail: "Blocked SQLi: UNION SELECT on /api/plans" },
    { type: 'BOLA_ATTEMPT', severity: 'critical', action: 'BLOCK', ip: '103.75.10.22', geo: { country: 'IN', city: 'Mumbai', lat: 19.07, lng: 72.87 }, path: '/api/tenants/other/plans/99', detail: 'Cross-tenant BOLA attempt â€” RLS denied' },
    { type: 'CREDENTIAL_STUFFING', severity: 'medium', action: 'BLOCK', ip: '196.251.100.9', geo: { country: 'ZA', city: 'Johannesburg', lat: -26.20, lng: 28.04 }, path: '/api/auth/login', detail: 'Credential stuffing â€” 47 attempts, backoff' },
    { type: 'XSS', severity: 'medium', action: 'BLOCK', ip: '91.240.118.77', geo: { country: 'DE', city: 'Berlin', lat: 52.52, lng: 13.40 }, path: '/api/evidence', detail: 'Stored XSS in evidence title blocked' },
  ];
  seeds.forEach(s => pushEvent(s));
  // Initial intel refresh in background
  refreshThreatIntel(store).catch(() => {});
  scanCodebase().then(r => { store.vulns = r.vulns; store.fixes = r.fixes; }).catch(() => {});
}
seed();

app.listen(PORT, () => {
  console.log(`ðŸ›¡ï¸  ResilienceSynch Sentinel running on :${PORT} â€” mode=${MODE} â€” https://resiliencesynch.au`);
  console.log(`   Dashboard: http://localhost:${PORT}/`);
  console.log(`   Health: http://localhost:${PORT}/api/v1/health`);
});

