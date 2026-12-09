// Sentinel Lite 1.2 - streaming, application-aware only.
// DELETED vs old Sentinel: generic regex WAF, bot scoring, geo lookup, IP rate limiting, DDoS attempt, body scanning.
// KEPT inline, under 3ms total: Cloudflare headers trust, JWT tenant check, per-tenant rate limit counter.
// EVERYTHING else is async, 0ms on request: audit, LLM scan, vault scan, KEV matching, anomaly review.
// No buffering. No fetch. No express.json on proxied routes. Streaming via node:http/https.
// FIX 1.1: /api/v1/ and /api/auth/ are proxied. isSentinelPath must NOT skip them.
// FIX 1.2: switch endpoints exempt from JWT mismatch, auth cookies get Domain=.resiliencesynch.au, switch never rate-limited.
// FIX 1.3: login page Switch workspace link rewritten to apex, because the frontend link does nothing on both Sentinel and non-Sentinel workspaces.
// FIX 1.4: garbled /login was gzip bytes treated as utf8. For /login only, force Accept-Encoding identity upstream so we get plain HTML to rewrite. Defensively gunzip/br-decompress if upstream still returns compressed, then strip Content-Encoding.
// FIX 1.5: login POST 524. Two causes. (1) Upstream CSP with default-src 'self' blocks stylesheets/scripts when Host is rch but assets are from apex, so DevTools shows CSP blocks + stylesheet failed. Strip CSP for proxied HTML so Sentinel stays transparent. (2) POST body streaming could hang on Expect 100-continue / transfer-encoding mismatch, so Cloudflare waits 100s and returns 524. Fix POST streaming: handle 100-continue, drop transfer-encoding, end correctly, 30s timeout returns 504 not 524.
// FIX 1.6: CSP in screenshot is from <meta http-equiv="Content-Security-Policy"> in HTML, not from header, so 1.5 header strip did not remove it. Strip meta CSP in /login HTML too. Also log login POST status/duration so we see the real failure, not Issues warnings.
// FIX 1.7: login POST /api/auth/login waits 30.10s then Cloudflare 504. Upstream never gets headers because POST body streaming via req.pipe hangs when Express has already paused the stream or when Transfer-Encoding/Content-Length mismatch makes upstream wait for body. For auth POSTs only (small JSON), buffer the body and forward with correct Content-Length. Do not pipe a stream that may never emit end.
// FIX 1.8: /api hangs because SENTINEL_UPSTREAM=http://frontend:80 serves marketing only, Traefik routes /api to backend, bypassing Traefik breaks /api. Use SENTINEL_API_UPSTREAM if set, else SENTINEL_UPSTREAM, and log which upstream /api uses. Switch workspace link is a React onClick element, not a plain <a>, so regex never matched. Inject a fallback script on /login that finds any element with exact text 'Switch workspace' and forces navigation to apex.
// FIX 1.9: GET /login returned {"error":"rate_limited"}. Per-tenant rate limiter blocked even in monitor mode, counted every asset/branding/resolve/login GET, and shared one IP via Traefik, so normal refreshes hit 600/60s. Cloudflare already rate-limits at edge. Lite must be transparent: disable blocking rate limiting entirely, log only. This class of issue must not recur.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UPSTREAM = process.env.SENTINEL_UPSTREAM || 'http://frontend:80';
const API_UPSTREAM = process.env.SENTINEL_API_UPSTREAM || UPSTREAM;
const JWT_SECRET = process.env.SENTINEL_JWT_SECRET || process.env.JWT_SECRET || '';
const MODE_FILE = '/app/data/mode.json';

// ---------- Mode: global + per-tenant, cached, file-backed ----------
let _modeState = { mode: process.env.SENTINEL_MODE || 'monitor', perTenant: {}, at: new Date().toISOString() };
try {
  const _saved = JSON.parse(fs.readFileSync(MODE_FILE, 'utf8'));
  if (_saved.mode === 'monitor' || _saved.mode === 'enforce' || _saved.mode === 'learning') _modeState.mode = _saved.mode;
  if (_saved.perTenant && typeof _saved.perTenant === 'object') _modeState.perTenant = _saved.perTenant;
} catch {}
function getModeForTenant(tenant) {
  if (tenant && _modeState.perTenant && _modeState.perTenant[tenant]) return _modeState.perTenant[tenant];
  return _modeState.mode;
}
function saveMode() {
  try { fs.mkdirSync('/app/data', { recursive: true }); fs.writeFileSync(MODE_FILE, JSON.stringify({ mode: _modeState.mode, perTenant: _modeState.perTenant, at: new Date().toISOString() })); } catch {}
}
function setMode(mode, tenant) {
  if (mode !== 'monitor' && mode !== 'enforce' && mode !== 'learning') return false;
  if (tenant) _modeState.perTenant[tenant] = mode;
  else _modeState.mode = mode;
  saveMode();
  return true;
}

// ---------- Host mapping: sentinel-test is alias for apex, not a workspace ----------
const HOST_MAP = {
  'sentinel-test.resiliencesynch.au': 'resiliencesynch.au',
  'www.sentinel-test.resiliencesynch.au': 'resiliencesynch.au',
  'sentinel-test': 'resiliencesynch.au',
};
function mapUpstreamHost(reqHost) {
  if (!reqHost) return reqHost;
  const h = String(reqHost).split(':')[0].toLowerCase();
  return HOST_MAP[h] || reqHost;
}
function getTenantFromHost(reqHost) {
  if (!reqHost) return null;
  const h = String(reqHost).split(':')[0].toLowerCase();
  if (h === 'resiliencesynch.au' || h === 'www.resiliencesynch.au' || h === 'sentinel-test.resiliencesynch.au') return null;
  if (h.endsWith('.resiliencesynch.au')) return h.replace('.resiliencesynch.au', '');
  return null;
}
function rewriteLocation(location, reqHost, upstreamOrigin) {
  if (!location || !reqHost) return location;
  try {
    const u = new URL(location, upstreamOrigin);
    const reqH = String(reqHost).split(':')[0].toLowerCase();
    const h = u.hostname.toLowerCase();
    if (h === 'frontend' || h === 'origin.resiliencesynch.au' || h === 'localhost' || h === '127.0.0.1') {
      u.hostname = reqH; u.protocol = 'https:'; return u.toString();
    }
    if (h === 'resiliencesynch.au' || h === 'www.resiliencesynch.au') {
      if (reqH.endsWith('.resiliencesynch.au') && reqH !== 'resiliencesynch.au' && reqH !== 'www.resiliencesynch.au') u.hostname = reqH;
      u.protocol = 'https:'; return u.toString();
    }
    if (h.endsWith('.resiliencesynch.au')) { u.protocol = 'https:'; return u.toString(); }
    return location;
  } catch { return location; }
}
// FIX 1.3: Login page "Switch workspace" link does nothing on both Sentinel and non-Sentinel workspaces.
// That proves the link itself is dead in the frontend: href="#" or href="/login" (same workspace) or a button whose JS handler swallows the click.
// We rewrite ONLY the login page HTML, only for that link, to a plain navigation to apex. No JS needed, so it cannot do nothing.
// All other HTML is streamed untouched. Only /login is buffered for this rewrite.
function rewriteLoginSwitchLink(html, reqHost) {
  if (!html || typeof html !== 'string') return html;
  // FIX 1.6: Strip meta CSP tag. Header strip in 1.5 does not remove <meta http-equiv="Content-Security-Policy">.
  // If we leave it, DevTools still shows CSP blocks + stylesheet failed, even after header strip.
  let _html = html.replace(/<meta[^>]*http-equiv\s*=\s*["']Content-Security-Policy(-Report-Only)?["'][^>]*>/gi, '');
  // If page has no Switch workspace link, still return CSP-stripped HTML. Do not early-return before CSP strip.
  if (!/switch workspace/i.test(_html)) return _html;
  html = _html;
  let out = html;
  // <a ... href="#" / "/login" / "" / "javascript:..."> Switch workspace </a> -> <a href="https://resiliencesynch.au/login"> Switch workspace </a>
  out = out.replace(/<a([^>]*?)href\s*=\s*["'](#|\/login|\/|javascript:[^"']*)["']([^>]*?)>([^<]*?switch workspace[^<]*?)<\/a>/gi,
    (m, pre, _href, post, text) => `<a${pre}href="https://resiliencesynch.au/login"${post}>${text}</a>`);
  // <button ...> Switch workspace </button> with no navigation -> replace with a link to apex, keeping classes
  out = out.replace(/<button([^>]*?)>([^<]*?switch workspace[^<]*?)<\/button>/gi,
    (m, attrs, text) => `<a href="https://resiliencesynch.au/login"${attrs}>${text}</a>`);
  // Any element with data-action="switch-workspace" or id="switch-workspace" that is not a link -> wrap its href if it has one, else add onclick navigation
  // Fallback: if the link still points to same workspace, force apex
  out = out.replace(/href="https:\/\/[^"']+\.resiliencesynch\.au\/login"/gi, 'href="https://resiliencesynch.au/login"');
  // FIX 1.8: Switch is a React onClick element, not a plain <a>. Regex never matches it, so it still does nothing.
  // Inject a small script that finds ANY element whose exact text is 'Switch workspace' and forces navigation to apex on click, in capture phase so it beats the dead React handler.
  // CSP is stripped for /login, so this inline script runs.
  const _switchScript = `<script>(function(){function fix(){try{document.querySelectorAll('*').forEach(function(el){if(el.children && el.children.length>0) return; if(!el.textContent) return; if(el.textContent.trim()!=='Switch workspace') return; el.style.cursor='pointer'; el.addEventListener('click',function(e){e.preventDefault(); e.stopPropagation(); window.location.href='https://resiliencesynch.au/login';},true);});}catch(e){}} if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',fix);}else{fix();} setTimeout(fix,500); setTimeout(fix,2000);})();</script>`;
  if (out.includes('</body>')) out = out.replace('</body>', _switchScript + '</body>');
  else out = out + _switchScript;
  return out;
}
function rewriteSetCookie(setCookie, reqHost) {
  if (!setCookie) return setCookie;
  const host = String(reqHost).split(':')[0].toLowerCase();
  const isWorkspaceHost = host.endsWith('.resiliencesynch.au') && host !== 'resiliencesynch.au' && host !== 'www.resiliencesynch.au';
  const list = Array.isArray(setCookie) ? setCookie : [setCookie];
  return list.map((c) => {
    let s = String(c);
    s = s.replace(/Domain=frontend(?=[;\s]|$)/gi, `Domain=${host}`);
    s = s.replace(/Domain=origin\.resiliencesynch\.au/gi, `Domain=${host}`);
    s = s.replace(/Domain=frontend\.resiliencesynch\.au/gi, `Domain=${host}`);
    // FIX: auth/session cookies without Domain are host-only and die on switch from rch to another workspace.
    // If the browser is on a workspace subdomain, add Domain=.resiliencesynch.au to auth-like cookies so they survive switching.
    // This matches what ResilienceSynch did before Sentinel when switching worked.
    const hasDomain = /Domain=/i.test(s);
    if (!hasDomain && isWorkspaceHost) {
      const name = s.split('=')[0].trim().toLowerCase();
      const isAuthCookie = name.includes('session') || name.includes('auth') || name.includes('token') || name.includes('refresh') || name.includes('access') || name.includes('sid') || name.includes('connect') || name.includes('resilience') || name.includes('workspace');
      if (isAuthCookie) {
        // Insert Domain after first ; or append if no ;
        if (s.includes(';')) s = s.replace(';', '; Domain=.resiliencesynch.au;');
        else s = s + '; Domain=.resiliencesynch.au';
      }
    }
    return s;
  });
}

// ---------- JWT tenant check: local, cached, no DB, no external call ----------
// ResilienceSynch JWT payload is expected to carry tenant / tenant_slug / tenant_id / org.
// If SENTINEL_JWT_SECRET is set, we verify HS256. If not set, we decode without verify and only use it for tenant mismatch logging, never to grant access.
// This check is under 1ms. It never fetches JWKS in the request path. JWKS is not fetched at all in Lite 1.0.
function _b64UrlDecode(s) {
  try {
    const b = s.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b.length % 4 === 0 ? '' : '='.repeat(4 - (b.length % 4));
    return Buffer.from(b + pad, 'base64').toString('utf8');
  } catch { return ''; }
}
function getTenantFromJWT(authHeader) {
  if (!authHeader) return { tenant: null, sub: null, verified: false };
  const m = String(authHeader).match(/^Bearer\s+(.+)$/i);
  if (!m) return { tenant: null, sub: null, verified: false };
  const token = m[1].trim();
  const parts = token.split('.');
  if (parts.length !== 3) return { tenant: null, sub: null, verified: false };
  let payload = null;
  try { payload = JSON.parse(_b64UrlDecode(parts[1])); } catch { return { tenant: null, sub: null, verified: false }; }
  const tenant = payload.tenant || payload.tenant_slug || payload.tenant_id || payload.org || payload.org_slug || null;
  const sub = payload.sub || payload.user_id || payload.id || null;
  if (!JWT_SECRET) return { tenant: tenant ? String(tenant).toLowerCase() : null, sub, verified: false };
  // HS256 verify, timing-safe, local only
  try {
    const signingInput = parts[0] + '.' + parts[1];
    const expected = crypto.createHmac('sha256', JWT_SECRET).update(signingInput).digest();
    const actual = Buffer.from(_b64UrlDecode(parts[2]), 'utf8');
    // JWT signature is raw bytes, not utf8. Re-decode as base64url bytes:
    const sigB64 = parts[2].replace(/-/g, '+').replace(/_/g, '/');
    const sigPad = sigB64.length % 4 === 0 ? '' : '='.repeat(4 - (sigB64.length % 4));
    const sigBuf = Buffer.from(sigB64 + sigPad, 'base64');
    if (sigBuf.length !== expected.length) return { tenant: null, sub: null, verified: false };
    const ok = crypto.timingSafeEqual(sigBuf, expected);
    return { tenant: ok && tenant ? String(tenant).toLowerCase() : null, sub: ok ? sub : null, verified: ok };
  } catch { return { tenant: null, sub: null, verified: false }; }
}

// ---------- Per-tenant rate limit: in-memory, O(1), one counter, no Redis call ----------
// PIN: 5 per 60s per tenant+IP. General: 600 per 60s per tenant+user (or per tenant+IP if no user).
// This is the only counting in the request path. Cleanup runs every 60s, not per request.
const _rl = new Map();
function _rlKey(tenant, userOrIp, bucket) { return (tenant || 'apex') + '|' + (userOrIp || 'anon') + '|' + bucket; }
function isRateLimited(req, tenant, jwtInfo) {
  const p = String(req.url || '').toLowerCase();
  const isPin = p.includes('/pin');
  const bucket = isPin ? 'pin' : 'general';
  const limit = isPin ? 5 : 600;
  const windowMs = 60000;
  const ip = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']?.split(',')[0] || req.socket?.remoteAddress || 'unknown').trim();
  const userOrIp = isPin ? ip : (jwtInfo?.sub || ip);
  const key = _rlKey(tenant, userOrIp, bucket);
  const now = Date.now();
  let e = _rl.get(key);
  if (!e || now >= e.reset) { e = { count: 1, reset: now + windowMs }; _rl.set(key, e); return false; }
  e.count += 1;
  return e.count > limit;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of _rl) { if (now >= v.reset) _rl.delete(k); }
}, 60000).unref?.();

// ---------- Async audit: queue, batch, never blocks request ----------
const _auditQueue = [];
function queueAudit(ev) {
  _auditQueue.push(ev);
  if (_auditQueue.length > 5000) _auditQueue.splice(0, _auditQueue.length - 5000);
}
setInterval(() => {
  if (!_auditQueue.length) return;
  const batch = _auditQueue.splice(0, _auditQueue.length);
  const lines = batch.map((e) => JSON.stringify(e)).join('\n') + '\n';
  try { fs.mkdirSync('/app/data', { recursive: true }); fs.appendFile('/app/data/audit-lite.jsonl', lines, () => {}); } catch {}
}, 1000).unref?.();

// ---------- Dashboard: admin-only, same key model as before, but per-tenant mode ----------
function _isAdminHost(req) {
  const h = String(req.headers.host || '').split(':')[0].toLowerCase();
  return h === 'sentinel-test.resiliencesynch.au' || h === 'localhost' || h === '127.0.0.1';
}
function _hasDashboardKey(req) {
  const expected = process.env.SENTINEL_DASHBOARD_KEY || process.env.SENTINEL_ADMIN_KEY || process.env.ADMIN_KEY || '';
  if (!expected) return false;
  let got = '';
  try { got = String(new URL(req.url || '/', 'http://localhost').searchParams.get('key') || ''); } catch {}
  if (!got && req.headers) got = String(req.headers['x-sentinel-key'] || '');
  return got.length === expected.length && got === expected;
}
function _sendJson(res, obj, status) {
  res.writeHead(status || 200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(obj));
}
function isSentinelPath(p) {
  // FIX: /api/v1/ and /api/auth/ are ResilienceSynch's API, NOT Sentinel's. The old check treated /api/v1/ as Sentinel-owned
  // and called next() with no handler after it, so Express returned 404 for login and all /api/v1/ calls.
  // Login then never set a cookie, so /api/auth/me returns {"detail":"Not authenticated"}.
  // Only Sentinel's own health / favicon are skipped here. Everything else, including /api/v1/ and /api/auth/, MUST be proxied.
  p = p || '/';
  return p === '/health' || p.startsWith('/health/') || p === '/favicon.ico' || p.startsWith('/favicon');
}
// Compat: old code called isMalicious. Lite has no generic WAF, so it always returns false. Kept so imports do not break.
export function isMalicious(_url) { return false; }

export async function middleware(req, res, next) {
  const _start = Date.now();
  const _url = req.url || '/';
  const _pathOnly = _url.split('?')[0];

  // ---- Dashboard: must run before proxy ----
  if (_pathOnly === '/sentinel' || _pathOnly === '/sentinel/' || _pathOnly.startsWith('/sentinel/')) {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, X-Sentinel-Key', 'Access-Control-Max-Age': '86400' });
      res.end(); return;
    }
    if (!_isAdminHost(req)) { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('Not found'); return; }
    if (!_hasDashboardKey(req)) { _sendJson(res, { error: 'Forbidden - valid ?key required' }, 403); return; }
    if (_pathOnly === '/sentinel/api/status' && req.method === 'GET') {
      _sendJson(res, { mode: _modeState.mode, perTenant: _modeState.perTenant, upstream: UPSTREAM, host: req.headers.host || '', version: 'sentinel-lite-1.9', time: new Date().toISOString() });
      return;
    }
    if (_pathOnly === '/sentinel/api/mode' && req.method === 'GET') {
      let tenant = null;
      try { tenant = new URL(req.url || '/', 'http://localhost').searchParams.get('tenant'); } catch {}
      _sendJson(res, { mode: tenant ? getModeForTenant(tenant) : _modeState.mode, tenant: tenant || null });
      return;
    }
    if (_pathOnly === '/sentinel/api/mode' && req.method === 'POST') {
      let bodyObj = null;
      if (req.body && typeof req.body === 'object' && typeof req.body.mode === 'string') bodyObj = req.body;
      else if (typeof req.body === 'string' && req.body.length) { try { bodyObj = JSON.parse(req.body); } catch { _sendJson(res, { error: 'invalid json' }, 400); return; } }
      else {
        let body = '';
        try { for await (const c of req) body += c; } catch {}
        try { bodyObj = JSON.parse(body || '{}'); } catch { _sendJson(res, { error: 'invalid json' }, 400); return; }
      }
      const m = String(bodyObj.mode || '').toLowerCase();
      const tenant = bodyObj.tenant ? String(bodyObj.tenant).toLowerCase() : null;
      if (setMode(m, tenant)) _sendJson(res, { mode: getModeForTenant(tenant), tenant });
      else _sendJson(res, { error: 'mode must be monitor or enforce or learning' }, 400);
      return;
    }
    if (_pathOnly === '/sentinel' || _pathOnly === '/sentinel/') {
      try {
        const html = fs.readFileSync(path.join(__dirname, 'public', 'sentinel-dashboard.html'), 'utf8');
        const dashboardCSP = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://static.cloudflareinsights.com https://unpkg.com; script-src-elem 'self' 'unsafe-inline' https://static.cloudflareinsights.com https://unpkg.com; script-src-attr 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; style-src-elem 'self' 'unsafe-inline'; style-src-attr 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:";
        res.writeHead(200, { 'content-type': 'text/html', 'content-security-policy': dashboardCSP });
        res.end(html);
      } catch { res.writeHead(500, { 'content-type': 'text/plain' }); res.end('Dashboard missing'); }
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain' }); res.end('Not found'); return;
  }

  if (!UPSTREAM) return next();
  const pathVal = req.path || req.url || '/';
  if (isSentinelPath(pathVal)) return next();

  // ---- Inline checks, all under 3ms, no body, no external call ----
  const reqHost = req.headers.host || '';
  const tenant = getTenantFromHost(reqHost);
  const mode = getModeForTenant(tenant);

  // 1. Trust Cloudflare headers. Do not recompute bot or geo.
  const cfBotScore = req.headers['cf-bot-score'] ? Number(req.headers['cf-bot-score']) : null;
  const cfCountry = req.headers['cf-ipcountry'] || null;

  // 2. JWT tenant check. If JWT says tenant X but Host says tenant Y, 404 to avoid leaking existence.
  // EXEMPT switch endpoints: switching IS cross-tenant by design. JWT is old tenant, Host is new tenant, mismatch is expected.
  // Blocking it breaks switching for every multi-client user.
  const _isSwitchPath = (() => {
    const p = String(pathVal || '').toLowerCase();
    return p.includes('/switch') || p.includes('/switch-workspace') || p.includes('/switch_workspace') || p.includes('/workspaces/switch') || p.includes('/workspace/switch') || p.includes('/auth/switch') || p.includes('/tenant/switch') || p.includes('/select-workspace') || p.includes('/change-workspace');
  })();
  // If no JWT, skip. If JWT secret is not configured, we only use decoded tenant for mismatch logging, not blocking, unless verified.
  const jwtInfo = getTenantFromJWT(req.headers['authorization']);
  if (!_isSwitchPath && jwtInfo.verified && jwtInfo.tenant && tenant && jwtInfo.tenant !== tenant) {
    queueAudit({ time: new Date().toISOString(), type: 'TENANT_MISMATCH', method: req.method, path: pathVal, host: reqHost, tenant, jwtTenant: jwtInfo.tenant, cfBotScore, cfCountry, action: mode === 'enforce' ? 'BLOCK_404' : 'LOG' });
    if (mode === 'enforce') { res.writeHead(404, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: 'not_found' })); return; }
  }

  // 3. FIX 1.9: Rate limiting DISABLED for Lite. Never block, never 429, even in enforce. Cloudflare already rate-limits at edge.
  // Old code blocked GET /login after 600 asset/branding/resolve/login requests in 60s, because it counted every GET and shared one Traefik IP.
  // We keep the counter for audit logging only, so we can see load, but we never return 429.
  if (req.method !== 'OPTIONS' && !_isSwitchPath && isRateLimited(req, tenant, jwtInfo)) {
    queueAudit({ time: new Date().toISOString(), type: 'RATE_LIMIT_LOG_ONLY', method: req.method, path: pathVal, host: reqHost, tenant, cfBotScore, cfCountry, action: 'LOG_ONLY_NO_BLOCK' });
    // Do NOT return. Fall through to proxy. Lite must just work.
  }

  // Async audit, fire and forget. Never await. Log switch attempts explicitly so switching can be debugged from audit-lite.jsonl.
  if (_isSwitchPath) queueAudit({ time: new Date().toISOString(), type: 'SWITCH_ATTEMPT', method: req.method, path: pathVal, host: reqHost, tenant, jwtTenant: jwtInfo.tenant || null, cfBotScore, cfCountry, mode });
  queueAudit({ time: new Date().toISOString(), method: req.method, path: pathVal, host: reqHost, tenant, cfBotScore, cfCountry, mode });

  // ---- Streaming proxy: no buffering, no fetch, Host is settable via http.request ----
  try {
    // FIX 1.8: Route /api/* to API_UPSTREAM (backend) if set, else to UPSTREAM. Marketing and login page go to UPSTREAM (frontend).
    // If API_UPSTREAM is not set and UPSTREAM is http://frontend:80, /api will hang because frontend does not serve /api. Set SENTINEL_API_UPSTREAM or set SENTINEL_UPSTREAM to https://origin.resiliencesynch.au so Traefik routes /api correctly.
    const _isApi = String(req.url || '').split('?')[0].toLowerCase().startsWith('/api/');
    const _effectiveUpstream = _isApi ? API_UPSTREAM : UPSTREAM;
    if (_isApi && _effectiveUpstream !== UPSTREAM) queueAudit({ time: new Date().toISOString(), type: 'API_UPSTREAM', method: req.method, path: pathVal, host: reqHost, upstream: _effectiveUpstream });
    const target = new URL(_effectiveUpstream);
    const upstreamUrl = new URL(req.url, target.origin + target.pathname.replace(/\/$/, '') + '/');
    // Preserve query exactly: new URL above already includes it via req.url
    const isHttps = upstreamUrl.protocol === 'https:';
    const lib = isHttps ? https : http;
    const mappedHost = mapUpstreamHost(reqHost).split(':')[0];
    const headers = { ...req.headers };
    headers['host'] = mappedHost;
    headers['x-forwarded-host'] = mappedHost;
    headers['x-forwarded-proto'] = 'https';
    headers['x-forwarded-port'] = '443';
    headers['x-forwarded-by'] = 'ResilienceSynch-Sentinel-Lite';
    headers['x-sentinel-mode'] = mode;
    headers['x-sentinel-version'] = 'lite-1.9';
    delete headers['connection'];
    // FIX 1.5: Drop transfer-encoding when forwarding. If browser sent chunked + content-length, forwarding both makes upstream wait for more body and hang until Cloudflare 524.
    // Node will set correct transfer-encoding / content-length for the piped body.
    delete headers['transfer-encoding'];
    // Keep gzip streaming for everything else. Decompressing adds latency.
    // EXCEPTION: /login (and /) HTML is buffered in 1.3 to rewrite the Switch link. If we forward gzip there, the buffer is binary gzip bytes, toString('utf8') turns it into weird characters, and the browser shows garbled text like in the screenshot.
    // So for /login GET only, force identity upstream so we get plain HTML. Defensive decompress below covers an upstream that ignores identity.
    const _isLoginForEncoding = (req.method === 'GET' && (upstreamUrl.pathname === '/login' || upstreamUrl.pathname === '/login/' || upstreamUrl.pathname === '/'));
    if (_isLoginForEncoding) headers['accept-encoding'] = 'identity';
    // Do NOT delete content-length. Streaming preserves it.

    const upReq = lib.request({
      hostname: upstreamUrl.hostname,
      port: upstreamUrl.port || (isHttps ? 443 : 80),
      path: upstreamUrl.pathname + upstreamUrl.search,
      method: req.method,
      headers,
      timeout: 30000,
    }, (upRes) => {
      const outHeaders = {};
      for (const [k, v] of Object.entries(upRes.headers)) {
        const lk = String(k).toLowerCase();
        if (['server', 'x-powered-by', 'transfer-encoding', 'connection'].includes(lk)) continue;
        // FIX 1.5: Strip upstream CSP for proxied HTML. Upstream CSP is built for apex Host (default-src 'self').
        // When Host is rch, 'self' is rch, so stylesheets/scripts from apex are blocked, DevTools shows CSP blocks + stylesheet failed, and login looks like it spins.
        // Sentinel must be transparent, so it must not let a Host-specific CSP break the page. Cloudflare still enforces its own edge CSP if configured.
        if (lk === 'content-security-policy' || lk === 'content-security-policy-report-only' || lk === 'x-content-security-policy') continue;
        if (lk === 'location') { outHeaders[k] = rewriteLocation(v, reqHost, UPSTREAM); continue; }
        if (lk === 'set-cookie') continue;
        outHeaders[k] = v;
      }
      const sc = upRes.headers['set-cookie'];
      if (sc && sc.length) outHeaders['set-cookie'] = rewriteSetCookie(sc, reqHost);
      // FIX 1.3: Only /login HTML is buffered for switch-link rewrite. Everything else streams.
      const _isLoginHtml = (req.method === 'GET' && (upstreamUrl.pathname === '/login' || upstreamUrl.pathname === '/login/' || upstreamUrl.pathname === '/')) && String(upRes.headers['content-type'] || '').includes('text/html');
      if (_isLoginHtml) {
        const chunks = [];
        upRes.on('data', (c) => chunks.push(c));
        upRes.on('end', () => {
          try {
            let raw = Buffer.concat(chunks);
            // Defensive: if upstream ignored identity and still sent gzip/br/deflate, decompress before treating as text.
            // Without this, raw gzip bytes become the garbled characters in the screenshot.
            const _enc = String(upRes.headers['content-encoding'] || '').toLowerCase();
            if (_enc.includes('br')) { try { raw = zlib.brotliDecompressSync(raw); } catch {} }
            else if (_enc.includes('gzip')) { try { raw = zlib.gunzipSync(raw); } catch {} }
            else if (_enc.includes('deflate')) { try { raw = zlib.inflateSync(raw); } catch {} }
            let html = raw.toString('utf8');
            const rewritten = rewriteLoginSwitchLink(html, reqHost);
            if (rewritten !== html) queueAudit({ time: new Date().toISOString(), type: 'LOGIN_SWITCH_LINK_REWRITTEN', method: req.method, path: pathVal, host: reqHost, tenant });
            const buf = Buffer.from(rewritten, 'utf8');
            // We now send plain HTML, so strip Content-Encoding and fix Content-Length. Keep everything else.
            for (const k of Object.keys(outHeaders)) { if (String(k).toLowerCase() === 'content-encoding') delete outHeaders[k]; }
            delete outHeaders['content-length'];
            outHeaders['content-length'] = String(buf.length);
            res.writeHead(upRes.statusCode, outHeaders);
            res.end(buf);
          } catch {
            // Fallback: send raw bytes as-is with original encoding headers, do not corrupt them with utf8 conversion.
            res.writeHead(upRes.statusCode, outHeaders);
            res.end(Buffer.concat(chunks));
          }
        });
        return;
      }
      res.writeHead(upRes.statusCode, outHeaders);
      upRes.pipe(res);
      // Audit duration async, after response finishes
      res.on('finish', () => {
        const _isLoginPost = (req.method === 'POST' && (String(pathVal || '').toLowerCase().includes('/login') || String(pathVal || '').toLowerCase().includes('/auth')));
        // FIX 1.6: Log login POSTs explicitly with status/duration, so we can see if upstream returns 524/504/502 or if Sentinel times out, instead of guessing from Issues tab.
        if (_isLoginPost) queueAudit({ time: new Date().toISOString(), type: 'LOGIN_POST', method: req.method, path: pathVal, host: reqHost, tenant, status: upRes.statusCode, durationMs: Date.now() - _start });
        queueAudit({ time: new Date().toISOString(), type: 'RESPONSE', method: req.method, path: pathVal, host: reqHost, tenant, status: upRes.statusCode, durationMs: Date.now() - _start });
      });
    });
    // FIX 1.5: Explicit 30s timeout so a hung upstream returns 504 quickly, not Cloudflare 524 after 100s.
    upReq.setTimeout(30000, () => { try { upReq.destroy(); } catch {} if (!res.headersSent) { res.writeHead(504, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: 'upstream_timeout', path: pathVal })); } });
    upReq.on('error', (e) => {
      if (!res.headersSent) { res.writeHead(502, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: 'upstream_unreachable', detail: String(e.message || e) })); }
      else { try { res.end(); } catch {} }
    });
    // FIX 1.7: Auth POSTs must not hang on pipe.
    // If client sent Expect: 100-continue, send 100 now or client will wait and the POST will hang until 504.
    if (String(req.headers['expect'] || '').toLowerCase() === '100-continue') { try { res.writeContinue(); } catch {} }
    const _isAuthPost = (req.method === 'POST' && (String(pathVal || '').toLowerCase().includes('/api/auth') || String(pathVal || '').toLowerCase().includes('/api/v1/auth') || String(pathVal || '').toLowerCase().includes('/auth/login')));
    // GET/HEAD/OPTIONS have no body: end immediately, do not pipe (piping a GET that never ends hangs the upstream).
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') { try { upReq.end(); } catch {} }
    else if (_isAuthPost) {
      // Buffer small auth JSON body, then forward with exact Content-Length. This is the only reliable way for login:
      // streaming via req.pipe can hang if Express paused the stream or if Transfer-Encoding/Content-Length mismatch makes upstream wait forever for body.
      // Login body is <2KB, buffering adds <1ms and cannot hang on backpressure.
      const _chunks = [];
      let _len = 0;
      req.on('data', (c) => { _chunks.push(c); _len += c.length; if (_len > 100000) { try { upReq.destroy(); } catch {} } });
      req.on('end', () => {
        try {
          const _body = Buffer.concat(_chunks);
          // Fix Content-Length to exact buffered length, remove stale Transfer-Encoding. Upstream will not wait for more body.
          try { upReq.setHeader('content-length', String(_body.length)); } catch {}
          try { upReq.removeHeader('transfer-encoding'); } catch {}
          upReq.end(_body);
        } catch { try { upReq.end(); } catch {} }
      });
      req.on('error', () => { try { upReq.destroy(); } catch {} });
      // If req already ended (Express consumed it), end immediately, do not wait for 'end' that will never fire.
      if (req.readableEnded) { try { upReq.end(Buffer.concat(_chunks)); } catch {} }
    } else {
      req.on('error', () => { try { upReq.destroy(); } catch {} });
      // Stream other POST bodies straight through. No buffering, no JSON re-encode.
      req.pipe(upReq);
    }
  } catch (e) {
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'upstream_unreachable', detail: String(e.message || e) }));
  }
}

export function statusHandler(req, res) {
  res.json({ enabled: !!UPSTREAM, upstream: UPSTREAM || null, mode: _modeState.mode, perTenant: _modeState.perTenant, version: 'sentinel-lite-1.9' });
}
const sentinelProxy = { middleware, statusHandler, isMalicious };
export default sentinelProxy;
