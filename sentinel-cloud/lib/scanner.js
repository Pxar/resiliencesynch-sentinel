// Out-of-band scanner v1.1  FIX: ignore SPA fallback (HTML) for exposed-path checks.
// Phase 1.0 flagged any 200 as Critical, even when body was index.html. v1.1 requires real content.
const http = require('http');
const https = require('https');
const { URL } = require('url');

function fetchOnce(targetUrl, opts={}){
  return new Promise((resolve)=>{
    try{
      const u = new URL(targetUrl);
      const lib = u.protocol === 'https:' ? https : http;
      const req = lib.request({ hostname: u.hostname, port: u.port || (u.protocol==='https:'?443:80), path: u.pathname + u.search, method: opts.method || 'GET', headers: { 'user-agent': 'Sentinel-3.0-Scanner/1.1 (safe-check)', 'accept': '*/*', ...(opts.headers||{}) }, timeout: 10000 }, (res)=>{
        let body=''; res.on('data',c=>{ if(body.length<20000) body+=c; }); res.on('end',()=>resolve({ status: res.statusCode, headers: res.headers, body: body.slice(0,20000), url: targetUrl }));
      });
      req.on('timeout', ()=>{ req.destroy(); resolve({ status: 0, headers:{}, body:'', url: targetUrl, error:'timeout' }); });
      req.on('error', (e)=>resolve({ status: 0, headers:{}, body:'', url: targetUrl, error: e.message }));
      req.end();
    }catch(e){ resolve({ status: 0, headers:{}, body:'', url: targetUrl, error: String(e) }); }
  });
}
function h(headers, name){ if(!headers) return ''; const v = headers[name.toLowerCase()]; return Array.isArray(v) ? v.join(', ') : (v||''); }
function isHtml(body, headers){ headers=headers||{};
  const ct = String(h(headers,'content-type')||'').toLowerCase();
  if(ct.includes('text/html')) return true;
  const t = String(body||'').trim().toLowerCase();
  return t.startsWith('<!doctype html') || t.startsWith('<html') || t.includes('<div id="root"') || t.includes('resiliencesynch');
}
function isRealEnv(body){
  const t = String(body||'').trim();
  if(!t || isHtml(t, {})) return false;
  // Real .env looks like KEY=VALUE lines, no HTML tags
  if(t.includes('<')) return false;
  return /^[A-Z_][A-Z0-9_]*\s*=/.test(t) || t.split('\n').filter(l=>/^[A-Z_][A-Z0-9_]*\s*=/.test(l.trim())).length >= 1;
}
function isRealGitHead(body){
  const t = String(body||'').trim();
  return t.startsWith('ref:') && !t.includes('<');
}

async function scanTarget(target){
  const findings = [];
  const started = Date.now();
  const base = target.replace(/\/$/, '');
  const home = await fetchOnce(base + '/');
  const evidence = { home_status: home.status, home_headers: Object.keys(home.headers||{}), server: h(home.headers,'server'), powered: h(home.headers,'x-powered-by') };
  const checks = [
    ['missing-hsts', 'Strict-Transport-Security', 'Missing Strict-Transport-Security', 'Medium'],
    ['missing-csp', 'Content-Security-Policy', 'Missing Content-Security-Policy', 'Medium'],
    ['missing-xframe', 'X-Frame-Options', 'Missing X-Frame-Options (clickjacking on login)', 'Low'],
    ['missing-content-type', 'X-Content-Type-Options', 'Missing X-Content-Type-Options: nosniff', 'Low'],
  ];
  for(const [check, header, title, sev] of checks){
    if(!h(home.headers, header)){
      findings.push({ id: `${target}::${check}`, target, check, title, severity: sev, evidence: { status: home.status, present_headers: evidence.home_headers }, url: base+'/' });
    }
  }
  if(h(home.headers,'server') || h(home.headers,'x-powered-by')){
    findings.push({ id: `${target}::server-leak`, target, check:'server-leak', title:`Server header leaks: ${h(home.headers,'server')||''} ${h(home.headers,'x-powered-by')||''}`.trim(), severity:'Low', evidence, url: base+'/' });
  }
  const login = await fetchOnce(base + '/login');
  const setCookie = login.headers['set-cookie'] || home.headers['set-cookie'] || [];
  const cookies = Array.isArray(setCookie) ? setCookie : [setCookie].filter(Boolean);
  for(const c of cookies){
    const lc = String(c).toLowerCase();
    if(!lc.includes('secure') || !lc.includes('httponly') || !lc.includes('samesite')){
      findings.push({ id: `${target}::cookie-insecure`, target, check:'cookie-insecure', title:'Cookie missing Secure / HttpOnly / SameSite', severity:'Medium', evidence:{ cookie: String(c).slice(0,200) }, url: base+'/login' });
      break;
    }
  }
  // Exposed paths  v1.1: ignore SPA fallback HTML
  const env = await fetchOnce(base + '/.env');
  if(env.status === 200 && isRealEnv(env.body)){
    findings.push({ id: `${target}::exposed-env`, target, check:'exposed-env', title:'Exposed /.env  secrets readable', severity:'Critical', evidence:{ status: env.status, snippet: env.body.slice(0,300) }, url: base+'/.env' });
  }
  const gitHead = await fetchOnce(base + '/.git/HEAD');
  if(gitHead.status === 200 && isRealGitHead(gitHead.body)){
    findings.push({ id: `${target}::exposed-git`, target, check:'exposed-git', title:'Exposed /.git/HEAD  source readable', severity:'Critical', evidence:{ status: gitHead.status, snippet: gitHead.body.slice(0,300) }, url: base+'/.git/HEAD' });
  }
  // /admin /api/docs: only flag if NOT HTML fallback AND not SPA shell
  for(const [p, check, title, sev] of [['/admin','exposed-admin','Public /admin reachable  verify it is behind auth / allowlist','Medium'], ['/api/docs','exposed-docs','Public /api/docs or Swagger  leaks API shape','Low'], ['/swagger','exposed-docs','Public /swagger  leaks API shape','Low']]){
    const r = await fetchOnce(base + p);
    if(r.status === 200 && r.body && !isHtml(r.body, r.headers)){
      findings.push({ id: `${target}::${check}`, target, check, title, severity: sev, evidence:{ status:r.status, snippet: r.body.slice(0,300) }, url: base+p });
    }
  }
  const redir = await fetchOnce(base + '/login?next=https://evil.example.com');
  const loc = h(redir.headers, 'location');
  if(loc && loc.includes('evil.example.com')){
    findings.push({ id: `${target}::open-redirect`, target, check:'open-redirect', title:'Open redirect: /login?next= redirects to external evil.example.com', severity:'Medium', evidence:{ location: loc, status: redir.status }, url: base+'/login?next=https://evil.example.com' });
  }
  const secTxt = await fetchOnce(base + '/.well-known/security.txt');
  if(secTxt.status !== 200){
    findings.push({ id: `${target}::no-security-txt`, target, check:'no-security-txt', title:'Missing /.well-known/security.txt', severity:'Info', evidence:{ status: secTxt.status }, url: base+'/.well-known/security.txt' });
  }
  if(target.startsWith('http://')){
    findings.push({ id: `${target}::tls-weak`, target, check:'tls-weak', title:'Target is HTTP, not HTTPS', severity:'High', evidence:{ target }, url: target });
  }
  return { target, scanned_at: new Date().toISOString(), duration_ms: Date.now()-started, home_status: home.status, findings };
}
async function scanAll(targets){
  const norm = [...new Set(targets.map(t=>String(t).trim().replace(/\/$/, '')))];
  const results = [];
  for(const t of norm){ results.push(await scanTarget(t)); }
  return results;
}
module.exports = { scanTarget, scanAll, fetchOnce, isHtml, isRealEnv, isRealGitHead };

