// Sentinel 2.1.1 - Fixed reverse-proxy (safe)
// Fixes 2.1.0 hang: 2.1.0 consumed req stream via req.on('data') after Express body-parser
// had already read it, so 'end' never fired and requests hung -> container appeared restarting.
// This version: checks URL only, never consumes stream, forwards with fetch when possible.
// Env: SENTINEL_UPSTREAM, SENTINEL_MODE=enforce|monitor
const UPSTREAM = process.env.SENTINEL_UPSTREAM || '';
const MODE = (process.env.SENTINEL_MODE || 'enforce').toLowerCase();
const BLOCK = [ /(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b)/i, /<script/i, /javascript:/i, /onerror\s*=/i, /(\.\.\/|\.\.\\|%2e%2e)/i, /(169\.254\.169\.254|metadata\.google)/i ];
function isMalicious(url){ try{ return BLOCK.some(p=>p.test(decodeURIComponent(url||'').slice(0,8000))); }catch(e){ return BLOCK.some(p=>p.test((url||'').slice(0,8000))); } }
function isSentinelPath(p){ p=p||'/'; return p.startsWith('/api/v1/') || p.startsWith('/sentinel-fix-') || p.startsWith('/public/') || p==='/' || p.startsWith('/health') || p==='/index.html' || p.startsWith('/favicon'); }
async function middleware(req,res,next){
  if(!UPSTREAM) return next();
  const path = req.path || req.url || '/';
  if(isSentinelPath(path)) return next();
  if(isMalicious(req.url)){
    console.log('[Sentinel proxy] BLOCKED', req.method, req.url, 'mode', MODE);
    if(MODE==='enforce') return res.status(403).json({blocked:true, reason:'Sentinel WAF: malicious pattern', mode:MODE});
  }
  // Forward - use fetch, do not touch req stream
  try{
    const target = new URL(UPSTREAM);
    const upstreamUrl = target.origin + target.pathname.replace(/\/$/,'') + req.url;
    const headers = {...req.headers};
    delete headers['host']; delete headers['content-length'];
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
    r.headers.forEach((v,k)=>{ if(!['server','x-powered-by','content-encoding','transfer-encoding'].includes(k.toLowerCase())) outHeaders[k]=v; });
    res.writeHead(r.status, outHeaders);
    res.end(buf);
  }catch(e){
    console.error('[Sentinel proxy] upstream error', e.message);
    return res.status(502).json({error:'Upstream unreachable', detail:String(e.message||e)});
  }
}
function statusHandler(req,res){ res.json({enabled:!!UPSTREAM, upstream:UPSTREAM||null, mode:MODE}); }
module.exports={middleware, statusHandler, isMalicious};
