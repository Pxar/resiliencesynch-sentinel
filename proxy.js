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
const MODE = (process.env.SENTINEL_MODE || 'enforce').toLowerCase();
const BLOCK = [ /(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b)/i, /<script/i, /javascript:/i, /onerror\s*=/i, /(\.\.\/|\.\.\\|%2e%2e)/i, /(169\.254\.169\.254|metadata\.google)/i ];
export function isMalicious(url){ try{ return BLOCK.some(p=>p.test(decodeURIComponent(url||'').slice(0,8000))); }catch(e){ return BLOCK.some(p=>p.test((url||'').slice(0,8000))); } }
function isSentinelPath(p){ p=p||'/'; return p.startsWith('/api/v1/') || p.startsWith('/sentinel-fix-') || p.startsWith('/public/')  || p.startsWith('/health') || p==='/index.html' || p.startsWith('/favicon'); }
export async function middleware(req,res,next){
  if(!UPSTREAM) return next();
  const path = req.path || req.url || '/';
  if(isSentinelPath(path)) return next();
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
    headers['x-forwarded-by']='ResilienceSynch-Sentinel';
    headers['x-sentinel-mode']=MODE;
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




