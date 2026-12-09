import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import http from 'node:http';
import https from 'node:https';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// --- Sentinel 2.2.2 HOST_MAP_222 ---
// sentinel-test is a test ALIAS for apex, not a workspace.
// ResilienceSynch treats any subdomain as a workspace slug, so forwarding
// Host: sentinel-test makes it look for workspace "sentinel-test" -> login loop.
// Map test hosts to apex when forwarding to origin, rewrite cookies/redirects back.
const HOST_MAP_222 = {
  'sentinel-test.resiliencesynch.au': 'resiliencesynch.au',
  'www.sentinel-test.resiliencesynch.au': 'resiliencesynch.au',
  'sentinel-test': 'resiliencesynch.au',
};
function mapUpstreamHost_222(reqHost) {
  if (!reqHost) return reqHost;
  const h = String(reqHost).split(':')[0].toLowerCase();
  return HOST_MAP_222[h] || reqHost;
}
function rewriteLocation_222(location, reqHost, upstreamOrigin) {
  if (!location || !reqHost) return location;
  try {
    const u = new URL(location, upstreamOrigin);
    const reqH = String(reqHost).split(':')[0].toLowerCase();
    const h = u.hostname.toLowerCase();
    // Upstream internal host -> back to the host the browser used
    if (h === 'frontend' || h === 'frontend:80' || h === 'origin.resiliencesynch.au' || h === 'localhost' || h === '127.0.0.1') {
      u.hostname = reqH; u.protocol = 'https:'; return u.toString();
    }
    // Apex / www redirect while on a workspace (e.g. /login -> /dashboard on apex) -> stay on the workspace host
    if (h === 'resiliencesynch.au' || h === 'www.resiliencesynch.au') {
      // If the browser is on a workspace subdomain, keep it there. If it is on apex, keep apex.
      if (reqH.endsWith('.resiliencesynch.au') && reqH !== 'resiliencesynch.au' && reqH !== 'www.resiliencesynch.au') {
        u.hostname = reqH;
      }
      u.protocol = 'https:'; return u.toString();
    }
    // Workspace switch: upstream redirects to another *.resiliencesynch.au subdomain -> keep that target, just force https
    if (h.endsWith('.resiliencesynch.au')) { u.protocol = 'https:'; return u.toString(); }
    // http -> https for same-site, leave external alone
    return location;
  } catch { return location; }
}
function rewriteSetCookie_222(setCookie, reqHost) {
  if (!setCookie) return setCookie;
  const host = String(reqHost).split(':')[0];
  const list = Array.isArray(setCookie) ? setCookie : [setCookie];
  return list.map((c) => {
    let s = String(c);
    // Internal hosts -> browser host. Apex .resiliencesynch.au is intentionally KEPT - it is the shared cookie that lets switching work across subdomains.
    s = s.replace(/Domain=frontend(?=[;\s]|$)/gi, `Domain=${host}`);
    s = s.replace(/Domain=origin\.resiliencesynch\.au/gi, `Domain=${host}`);
    s = s.replace(/Domain=frontend\.resiliencesynch\.au/gi, `Domain=${host}`);
    return s;
  });
}
// --- end 2.2.2 ---
// Sentinel 2.1.3 - ESM proxy (package.json has "type": "module", so NO require / module.exports)
const UPSTREAM = process.env.SENTINEL_UPSTREAM || '';
let MODE = process.env.SENTINEL_MODE || 'monitor';
try { const _saved = JSON.parse(fs.readFileSync('/app/data/mode.json','utf8')); if (_saved.mode === 'monitor' || _saved.mode === 'enforce') MODE = _saved.mode; } catch {}
function setSentinelMode(m) {
  if (m !== 'monitor' && m !== 'enforce') return false;
  MODE = m;
  try { fs.mkdirSync('/app/data', {recursive:true}); fs.writeFileSync('/app/data/mode.json', JSON.stringify({mode:m, at:new Date().toISOString()})); } catch {}
  return true;
}
const BLOCK = [ /(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b)/i, /<script/i, /javascript:/i, /onerror\s*=/i, /(\.\.\/|\.\.\\|%2e%2e)/i, /(169\.254\.169\.254|metadata\.google)/i ];
export function isMalicious(url){ try{ return BLOCK.some(p=>p.test(decodeURIComponent(url||'').slice(0,8000))); }catch(e){ return BLOCK.some(p=>p.test((url||'').slice(0,8000))); } }
function isSentinelPath(p){ p=p||'/'; return p.startsWith('/api/v1/') || p.startsWith('/sentinel-fix-') || p.startsWith('/public/')  || p.startsWith('/health') || p==='/index.html' || p.startsWith('/favicon'); }

// --- Sentinel 2.2.6 canonical dashboard helpers ---
function _isAdminHost(req) {
  const h = String(req.headers.host || '').split(':')[0].toLowerCase();
  return h === 'sentinel-test.resiliencesynch.au' || h === 'localhost' || h === '127.0.0.1';
}
function _hasDashboardKey(req) {
  const expected = process.env.SENTINEL_DASHBOARD_KEY || process.env.SENTINEL_ADMIN_KEY || process.env.ADMIN_KEY || '';
  if (!expected) return false;
  let got = '';
  if (req.query && req.query.key) got = String(req.query.key);
  else {
    try { got = String(new URL(req.url || '/', 'http://localhost').searchParams.get('key') || ''); } catch {}
  }
  if (!got && req.headers) got = String(req.headers['x-sentinel-key'] || '');
  return got.length === expected.length && got === expected;
}
function _sendJson(res, obj, status) {
  res.writeHead(status || 200, {'content-type':'application/json'});
  res.end(JSON.stringify(obj));
}

export async function middleware(req,res,next){
  // Canonical /sentinel dashboard - must run before proxy. Single block, no duplicates.
  const _url = req.url || '/';
  const _pathOnly = _url.split('?')[0];
  if (_pathOnly === '/sentinel' || _pathOnly === '/sentinel/' || _pathOnly.startsWith('/sentinel/')) {
    // CORS preflight - browser sends OPTIONS before POST with application/json.
    // PowerShell never sends this, which is why PowerShell worked and the button did not.
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, X-Sentinel-Key',
        'Access-Control-Max-Age': '86400',
      });
      res.end();
      return;
    }
    if (!_isAdminHost(req)) {
      res.writeHead(404, {'content-type':'text/plain'});
      res.end('Not found');
      return;
    }
    if (!_hasDashboardKey(req)) {
      _sendJson(res, {error:'Forbidden - valid ?key required'}, 403);
      return;
    }
    if (_pathOnly === '/sentinel/api/status' && req.method === 'GET') {
      _sendJson(res, {mode: MODE, upstream: UPSTREAM || 'http://frontend:80', host: req.headers.host || '', time: new Date().toISOString()});
      return;
    }
    if (_pathOnly === '/sentinel/api/mode' && req.method === 'GET') {
      _sendJson(res, {mode: MODE});
      return;
    }
    if (_pathOnly === '/sentinel/api/mode' && req.method === 'POST') {
      let bodyObj = null;
      if (req.body && typeof req.body === 'object' && typeof req.body.mode === 'string') {
        bodyObj = req.body;
      } else if (typeof req.body === 'string' && req.body.length) {
        try { bodyObj = JSON.parse(req.body); } catch { _sendJson(res, {error:'invalid json'}, 400); return; }
      } else {
        let body = '';
        try { for await (const c of req) body += c; } catch {}
        try { bodyObj = JSON.parse(body || '{}'); } catch { _sendJson(res, {error:'invalid json'}, 400); return; }
      }
      const m = String(bodyObj.mode || '').toLowerCase();
      if (setSentinelMode(m)) _sendJson(res, {mode: MODE});
      else _sendJson(res, {error:'mode must be monitor or enforce'}, 400);
      return;
    }
    if (_pathOnly === '/sentinel' || _pathOnly === '/sentinel/') {
      try {
        const html = fs.readFileSync(path.join(__dirname, 'public', 'sentinel-dashboard.html'), 'utf8');
        // Dashboard uses inline <style> + inline <script> + onclick="setMode(...)".
        // Helmet's global CSP blocks inline execution, so the buttons look dead.
        // Serve the admin-only dashboard with its own CSP that allows its inline code.
        // Cloudflare beacon is allowed too so the second warning goes away - it is analytics only.
        const dashboardCSP = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://static.cloudflareinsights.com https://unpkg.com; script-src-elem 'self' 'unsafe-inline' https://static.cloudflareinsights.com https://unpkg.com; script-src-attr 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; style-src-elem 'self' 'unsafe-inline'; style-src-attr 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:";
        res.writeHead(200, {'content-type':'text/html', 'content-security-policy': dashboardCSP});
        res.end(html);
      } catch {
        res.writeHead(500, {'content-type':'text/plain'});
        res.end('Dashboard missing');
      }
      return;
    }
    res.writeHead(404, {'content-type':'text/plain'});
    res.end('Not found');
    return;
  }

  if(!UPSTREAM) return next();
  const pathVal = req.path || req.url || '/';
  if(isSentinelPath(pathVal)) return next();
  if(isMalicious(req.url)){
    console.log('[Sentinel proxy] BLOCKED', req.method, req.url, 'mode', MODE);
    if(MODE==='enforce') return res.status(403).json({blocked:true, reason:'Sentinel WAF: malicious pattern', mode:MODE});
  }
  try{
    const target = new URL(UPSTREAM);
    const upstreamUrl = target.origin + target.pathname.replace(/\/$/,'') + req.url;
    const _origHost224 = req.headers.host;
    const _mappedHost224 = mapUpstreamHost_222(_origHost224).split(':')[0];
    const headers = {...req.headers};
    headers['host'] = _mappedHost224;
    headers['x-forwarded-host'] = _mappedHost224;
    headers['x-forwarded-proto'] = 'https';
    headers['x-forwarded-port'] = '443';
    headers['x-forwarded-by']='ResilienceSynch-Sentinel';
    headers['x-sentinel-mode']=MODE;
    delete headers['content-length']; delete headers['accept-encoding']; headers['accept-encoding']='identity';
    let body = undefined;
    if(req.method!=='GET' && req.method!=='HEAD' && req.body!=null){
      body = typeof req.body==='string' ? req.body : JSON.stringify(req.body);
      headers['content-type']=headers['content-type']||'application/json';
    }
    // Use node:http/https, NOT fetch: fetch treats Host as a forbidden header and sends Host: frontend:80,
    // so the upstream picks workspace "frontend" and login / switching fail. http.request lets us set Host: rch...
    const targetUrl = new URL(upstreamUrl);
    const isHttps = targetUrl.protocol === 'https:';
    const lib = isHttps ? https : http;
    // Raw body first (captured by server.js) - preserves urlencoded / multipart / JSON exactly.
    // Fallback: re-encode parsed body according to its original Content-Type.
    let forwardBody = undefined;
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      if (req.rawBody && Buffer.isBuffer(req.rawBody) && req.rawBody.length) forwardBody = req.rawBody;
      else if (typeof req.rawBody === 'string' && req.rawBody.length) forwardBody = Buffer.from(req.rawBody);
      else if (req.body != null) {
        const ct = String(headers['content-type'] || headers['Content-Type'] || '');
        if (ct.includes('application/x-www-form-urlencoded') && typeof req.body === 'object') forwardBody = Buffer.from(new URLSearchParams(req.body).toString());
        else if (ct.includes('application/json')) forwardBody = Buffer.from(typeof req.body === 'string' ? req.body : JSON.stringify(req.body));
        else if (typeof req.body === 'string') forwardBody = Buffer.from(req.body);
        else if (Buffer.isBuffer(req.body)) forwardBody = req.body;
      }
    }
    // Content-Length must match the bytes we actually send, or the upstream hangs / truncates login.
    if (forwardBody !== undefined) headers['content-length'] = String(Buffer.byteLength(forwardBody));
    else delete headers['content-length'];
    await new Promise((resolve, reject) => {
      const upReq = lib.request({
        hostname: targetUrl.hostname,
        port: targetUrl.port || (isHttps ? 443 : 80),
        path: targetUrl.pathname + targetUrl.search,
        method: req.method,
        headers,
        // Do not let Node add its own Host from the URL - we already set Host: <browser host> above.
      }, (upRes) => {
        const chunks = [];
        upRes.on('data', (c) => chunks.push(c));
        upRes.on('end', () => {
          const buf = Buffer.concat(chunks);
          const outHeaders = {};
          for (const [k, v] of Object.entries(upRes.headers)) {
            const lk = String(k).toLowerCase();
            if (['server','x-powered-by','content-encoding','transfer-encoding'].includes(lk)) continue;
            if (lk === 'location') { outHeaders[k] = rewriteLocation_222(v, _origHost224, UPSTREAM); continue; }
            if (lk === 'set-cookie') continue; // handled below, preserves array
            outHeaders[k] = v;
          }
          const sc = upRes.headers['set-cookie'];
          if (sc && sc.length) outHeaders['set-cookie'] = rewriteSetCookie_222(sc, _origHost224);
          res.writeHead(upRes.statusCode, outHeaders);
          res.end(buf);
          resolve();
        });
      });
      upReq.on('error', reject);
      if (forwardBody !== undefined) upReq.write(forwardBody);
      upReq.end();
    });
  }catch(e){
    console.error('[Sentinel proxy] upstream error', e.message);
    return res.status(502).json({error:'Upstream unreachable', detail:String(e.message||e)});
  }
}
export function statusHandler(req,res){ res.json({enabled:!!UPSTREAM, upstream:UPSTREAM||null, mode:MODE}); }
const sentinelProxy = { middleware, statusHandler, isMalicious };
export default sentinelProxy;

// 2.2.2 NOTE: When you build upstream headers, use Host: mapUpstreamHost_222(req.headers.host)
// and pass mapUpstreamHost_222(req.headers.host) to rewriteLocation_222 / rewriteSetCookie_222 for Location + Set-Cookie.
