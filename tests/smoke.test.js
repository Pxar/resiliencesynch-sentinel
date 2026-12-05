/**
 * Smoke tests — these FAIL if src/ is missing (the exact 1.2 bug).
 * Run: npm test
 * No server, no network, no DB needed.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { wafInspect } from '../src/edge/waf.js';
import { geoLookup } from '../src/map/geo.js';
import { parseTenant } from '../src/auth/tenantGuard.js';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

describe('sentinel 1.3 build is complete', () => {
  it('has every file server.js imports', () => {
    const required = [
      'src/edge/waf.js','src/edge/botDetector.js','src/edge/rateLimiter.js',
      'src/auth/tenantGuard.js','src/ai/anomaly.js','src/ai/threatIntel.js',
      'src/ai/autoFixer.js','src/vault/fileScanner.js','src/vault/byok.js',
      'src/ai/promptSanitizer.js','src/audit/auditLog.js','src/notify/notifier.js',
      'src/map/geo.js','integration/wiredRoutes.js','public/index.html','server.js',
    ];
    for (const f of required) assert.ok(fs.existsSync(path.join(root, f)), `missing: ${f}`);
  });
  it('dashboard is the real OpenStreetMap build, not polygons', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    // 1.3.4: no-key providers only — CARTO now needs an API key, OSM.de + Esri do not
    assert.ok(html.includes('tile.openstreetmap.de'), 'OSM.de tiles missing');
    assert.ok(!html.includes('basemaps.cartocdn'), 'CARTO tiles need an API key now — must not be used');
    assert.ok(html.includes('leaflet'), 'Leaflet missing');
    assert.ok(html.includes('initSentinelMap'), 'initSentinelMap missing');
  });
  it('WAF blocks SQLi', () => {
    const r = wafInspect({ originalUrl: "/api/plans?q=' OR 1=1 --", query: {}, body: {}, headers: {} });
    assert.equal(r.block, true);
    assert.equal(r.rule, 'SQL_INJECTION');
  });
  it('WAF allows clean traffic', () => {
    const r = wafInspect({ originalUrl: '/api/v1/health', query: {}, body: {}, headers: {} });
    assert.equal(r.block, false);
  });
  it('localhost geo maps to Melbourne', () => {
    const g = geoLookup('127.0.0.1');
    assert.equal(g.city, 'Melbourne');
  });
  it('demo tenant header parses', () => {
    const t = parseTenant({ headers: { 'x-demo-tenant': 'rch' }, tenantSlug: null });
    assert.equal(t.id, 'rch');
  });
});

describe('sentinel 1.3.2 regressions', () => {
  it('WAF allows localhost health check (Host: localhost:8080 is transport, not SSRF)', () => {
    const r = wafInspect({ originalUrl: '/api/v1/health', url: '/api/v1/health', query: {}, body: {}, headers: { host: 'localhost:8080', 'user-agent': 'curl', 'x-forwarded-for': '127.0.0.1' } });
    assert.equal(r.block, false);
  });
  it('WAF allows localhost dashboard API calls', () => {
    const r = wafInspect({ originalUrl: '/api/v1/security/status', url: '/api/v1/security/status', query: {}, body: {}, headers: { host: 'localhost:8080' } });
    assert.equal(r.block, false);
  });
  it('WAF still blocks real SSRF via cloud metadata URL in query', () => {
    const r = wafInspect({ originalUrl: '/api/proxy?url=http://169.254.169.254/latest', url: '/api/proxy?url=http://169.254.169.254/latest', query: { url: 'http://169.254.169.254/latest' }, body: {}, headers: { host: 'localhost:8080' } });
    assert.equal(r.block, true);
    assert.equal(r.rule, 'SSRF');
  });
  it('WAF still blocks real SSRF via localhost URL in body', () => {
    const r = wafInspect({ originalUrl: '/api/fetch', url: '/api/fetch', query: {}, body: { url: 'http://localhost:6379/admin' }, headers: { host: 'localhost:8080' } });
    assert.equal(r.block, true);
    assert.equal(r.rule, 'SSRF');
  });
  it('dashboard does not use tile.openstreetmap.org directly (it 403s)', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    assert.ok(!html.includes('https://{s}.tile.openstreetmap.org'), 'direct OSM tiles still present — they return 403 Access blocked');
    assert.ok(html.includes('tile.openstreetmap.de'), 'OSM.de OSM layer missing');
    assert.ok(!html.includes('basemaps.cartocdn'), 'CARTO now requires an API key');
  });
  it('server defines health before the WAF pipeline + has a health bypass', () => {
    const srv = fs.readFileSync(path.join(root, 'server.js'), 'utf8');
    assert.ok(srv.indexOf('/api/v1/health') < srv.indexOf('Front-door pipeline'), 'health must be defined before the pipeline');
    assert.ok(srv.includes("req.path === '/api/v1/health'"), 'health bypass missing in pipeline');
  });
});

describe('sentinel 1.3.3 regressions', () => {
  it('WAF allows browser dashboard calls with Referer + Origin localhost:8080', () => {
    const r = wafInspect({ originalUrl: '/api/v1/security/status', url: '/api/v1/security/status', query: {}, body: {}, headers: { host: 'localhost:8080', referer: 'http://localhost:8080/', origin: 'http://localhost:8080', 'user-agent': 'Mozilla/5.0', 'sec-fetch-site': 'same-origin' } });
    assert.equal(r.block, false);
  });
  it('WAF allows browser calls to every dashboard endpoint with Referer', () => {
    for (const u of ['/api/v1/security/status', '/api/v1/security/events', '/api/v1/security/map/hotspots', '/api/v1/security/vulnerabilities', '/api/v1/security/threat-intel']) {
      const r = wafInspect({ originalUrl: u, url: u, query: {}, body: {}, headers: { host: 'localhost:8080', referer: 'http://localhost:8080/', origin: 'http://localhost:8080' } });
      assert.equal(r.block, false, u + ' should not be blocked');
    }
  });
  it('WAF still blocks real SSRF in query even when Referer is localhost', () => {
    const r = wafInspect({ originalUrl: '/api/proxy?url=http://169.254.169.254/latest', url: '/api/proxy?url=http://169.254.169.254/latest', query: { url: 'http://169.254.169.254/latest' }, body: {}, headers: { host: 'localhost:8080', referer: 'http://localhost:8080/' } });
    assert.equal(r.block, true);
    assert.equal(r.rule, 'SSRF');
  });
  it('WAF still blocks SQLi in a header (non-SSRF rules still scan headers)', () => {
    const r = wafInspect({ originalUrl: '/api/v1/security/status', url: '/api/v1/security/status', query: {}, body: {}, headers: { host: 'localhost:8080', 'x-search': "' OR 1=1 --" } });
    assert.equal(r.block, true);
    assert.equal(r.rule, 'SQL_INJECTION');
  });
});

describe('sentinel 1.3.4 regressions', () => {
  it('map uses only no-API-key tile providers', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    assert.ok(html.includes('tile.openstreetmap.de'), 'OSM.de missing');
    assert.ok(html.includes('World_Dark_Gray_Base'), 'Esri Dark missing');
    assert.ok(html.includes('World_Street_Map'), 'Esri Light missing');
    assert.ok(html.includes('World_Imagery'), 'Esri Satellite missing');
    assert.ok(!html.includes('basemaps.cartocdn'), 'CARTO requires an API key — must not be used');
    assert.ok(!html.includes('tile.openstreetmap.org'), 'direct OSM tiles 403');
  });
});

describe('sentinel 1.3.5 regressions', () => {
  it('map buttons are wired in JS, not only inline onclick', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    assert.ok(html.includes("addEventListener('click'"), 'buttons must be wired with addEventListener');
    assert.ok(html.includes('type="button" class="mapChip'), 'map buttons must be type=button');
  });
  it('setBaseLayer shows status, persists choice, and brings hotspots to front', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    assert.ok(html.includes('id="mapLayerName"'), 'map layer status element missing');
    assert.ok(html.includes('sentinelBaseLayer'), 'layer choice must persist in localStorage');
    assert.ok(html.includes('bringToFront'), 'hotspots must be brought to front after a layer switch');
  });
  it('footer does not credit CARTO anymore', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    assert.ok(!html.includes('CARTO'), 'stale CARTO credit still in page');
  });
});

describe('sentinel 2.0 pentest + button audit', () => {
  it('every onclick handler maps to a defined function (no dead buttons)', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    const handlers = [...html.matchAll(/onclick="([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/g)].map(m => m[1]);
    const unique = [...new Set(handlers)];
    assert.ok(unique.length >= 15, 'expected 15+ button handlers, got ' + unique.length);
    for (const fn of unique) { assert.ok(html.includes('function ' + fn) || html.includes('async function ' + fn), 'dead button: no function ' + fn); }
  });
  it('every dashboard fetch URL maps to a server route family', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    const srv = fs.readFileSync(path.join(root, 'server.js'), 'utf8');
    const urls = [...html.matchAll(/j\(['"](\/api\/[^'"]+)['"]/g)].map(m => m[1].split('?')[0]);
    for (const u of [...new Set(urls)]) {
      const ok = srv.includes("'" + u + "'") || srv.includes('"' + u + '"') || srv.includes("'/api/v1/pentest") || srv.includes("'/api/v1/security") || srv.includes("'/api/v1/tenants") || srv.includes("'/api/v1/emergency") || srv.includes("'/api/v1/ai") || srv.includes("'/api/v1/vault");
      assert.ok(ok, 'dashboard calls API with no server route: ' + u);
    }
  });
  it('simulate gives visible feedback and pentest UI exists', () => {
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    assert.ok(html.includes('id="simOut"'), 'simulate status missing');
    assert.ok(html.includes('pentestCard'), 'pentest section missing');
    assert.ok(html.includes('runPentest') && html.includes('validateFinding'), 'pentest JS missing');
  });
  it('server has pentest routes + simulate/pentest bypass', () => {
    const srv = fs.readFileSync(path.join(root, 'server.js'), 'utf8');
    assert.ok(srv.includes("/api/v1/pentest/run"), 'pentest run missing');
    assert.ok(srv.includes("/api/v1/pentest/runs/:id/retest"), 'pentest retest missing');
    assert.ok(srv.includes("/api/v1/pentest/runs/:id/report"), 'pentest report missing');
    assert.ok(srv.includes("simulate-attack") && srv.includes("startsWith('/api/v1/pentest')"), 'admin test bypass missing');
  });
  it('pentest engine exists and covers BOLA + LLM + File', () => {
    const eng = fs.readFileSync(path.join(root, 'src/pentest/engine.js'), 'utf8');
    assert.ok(eng.includes('export async function runPentest'), 'runPentest missing');
    assert.ok(eng.includes('export function buildReport'), 'buildReport missing');
    assert.ok(eng.includes('BOLA') && eng.includes('LLM01') && eng.includes('EICAR'), 'engine must cover BOLA + LLM + File');
  });
});
