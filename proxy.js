import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
    if (u.hostname === 'origin.resiliencesynch.au' || u.hostname === 'resiliencesynch.au' || u.hostname === 'www.resiliencesynch.au') {
      u.hostname = String(reqHost).split(':')[0];
      u.protocol = 'https:';
      return u.toString();
    }
    return location;
  } catch { return location; }
}
function rewriteSetCookie_222(setCookie, reqHost) {
  if (!setCookie) return setCookie;
  const host = String(reqHost).split(':')[0];
  const list = Array.isArray(setCookie) ? setCookie : [setCookie];
  return list.map((c) => String(c).replace(/Domain=origin\.resiliencesynch\.au/gi, `Domain=${host}`));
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
    const r = await fetch(upstreamUrl, {method:req.method, headers, body});
    const buf = Buffer.from(await r.arrayBuffer());
    const outHeaders = {};
    r.headers.forEach((v,k)=>{ const lk=k.toLowerCase(); if(['server','x-powered-by','content-encoding','transfer-encoding'].includes(lk)) return; if(lk==='location'){ outHeaders[k]=rewriteLocation_222(v,_origHost224,UPSTREAM); return; } outHeaders[k]=v; });
    if(typeof r.headers.getSetCookie==='function'){ const _sc=r.headers.getSetCookie(); if(_sc && _sc.length) outHeaders['set-cookie']=rewriteSetCookie_222(_sc,_origHost224); }
    res.writeHead(r.status, outHeaders);
    res.end(buf);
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
