// Out-of-band scanner — SAFE checks only on prod. No exploitation, no brute force, no password guessing.
const http = require('http');
const https = require('https');
const { URL } = require('url');

function fetchOnce(targetUrl, opts={}){
  return new Promise((resolve)=>{
    try{
      const u = new URL(targetUrl);
      const lib = u.protocol === 'https:' ? https : http;
      const req = lib.request({ hostname: u.hostname, port: u.port || (u.protocol==='https:'?443:80), path: u.pathname + u.search, method: opts.method || 'GET', headers: { 'user-agent': 'Sentinel-3.0-Scanner/1.0 (safe-check)', 'accept': '*/*', ...(opts.headers||{}) }, timeout: 10000 }, (res)=>{
        let body=''; res.on('data',c=>{ if(body.length<20000) body+=c; }); res.on('end',()=>resolve({ status: res.statusCode, headers: res.headers, body: body.slice(0,20000), url: targetUrl }));
      });
      req.on('timeout', ()=>{ req.destroy(); resolve({ status: 0, headers:{}, body:'', url: targetUrl, error:'timeout' }); });
      req.on('error', (e)=>resolve({ status: 0, headers:{}, body:'', url: targetUrl, error: e.message }));
      req.end();
    }catch(e){ resolve({ status: 0, headers:{}, body:'', url: targetUrl, error: String(e) }); }
  });
}
function h(headers, name){ const v = headers[name.toLowerCase()]; return Array.isArray(v) ? v.join(', ') : (v||''); }

async function scanTarget(target){
  const findings = [];
  const started = Date.now();
  const base = target.replace(/\/$/, '');
  const home = await fetchOnce(base + '/');
  const evidence = { home_status: home.status, home_headers: Object.keys(home.headers||{}), server: h(home.headers,'server'), powered: h(home.headers,'x-powered-by') };
  // 1. Security headers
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
  // 2. Cookie flags on home / login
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
  // 3. Exposed paths — GET only, check status + body snippet, never exploit
  const exposed = [
    ['/.env', 'exposed-env', 'Exposed /.env — secrets readable', 'Critical'],
    ['/.git/HEAD', 'exposed-git', 'Exposed /.git/HEAD — source readable', 'Critical'],
    ['/admin', 'exposed-admin', 'Public /admin reachable — verify it is behind auth / allowlist', 'Medium'],
    ['/api/docs', 'exposed-docs', 'Public /api/docs or Swagger — leaks API shape', 'Low'],
    ['/swagger', 'exposed-docs', 'Public /swagger — leaks API shape', 'Low'],
  ];
  for(const [p, check, title, sev] of exposed){
    const r = await fetchOnce(base + p);
    if(r.status === 200 && r.body && r.body.length > 0 && !r.body.toLowerCase().includes('not found') && !r.body.toLowerCase().includes('workspace not found')){
      // For /admin /docs, 200 alone is not a vuln, it is exposure to verify — keep as Medium/Low, not Critical
      findings.push({ id: `${target}::${check}`, target, check, title, severity: sev, evidence:{ status:r.status, snippet: r.body.slice(0,300) }, url: base+p });
    }
  }
  // 4. Open-redirect header check — do NOT follow, just inspect Location
  const redir = await fetchOnce(base + '/login?next=https://evil.example.com');
  const loc = h(redir.headers, 'location');
  if(loc && loc.includes('evil.example.com')){
    findings.push({ id: `${target}::open-redirect`, target, check:'open-redirect', title:'Open redirect: /login?next= redirects to external evil.example.com', severity:'Medium', evidence:{ location: loc, status: redir.status }, url: base+'/login?next=https://evil.example.com' });
  }
  // 5. security.txt
  const secTxt = await fetchOnce(base + '/.well-known/security.txt');
  if(secTxt.status !== 200){
    findings.push({ id: `${target}::no-security-txt`, target, check:'no-security-txt', title:'Missing /.well-known/security.txt', severity:'Info', evidence:{ status: secTxt.status }, url: base+'/.well-known/security.txt' });
  }
  // 6. TLS hint
  if(target.startsWith('http://')){
    findings.push({ id: `${target}::tls-weak`, target, check:'tls-weak', title:'Target is HTTP, not HTTPS', severity:'High', evidence:{ target }, url: target });
  }
  return { target, scanned_at: new Date().toISOString(), duration_ms: Date.now()-started, home_status: home.status, findings };
}
async function scanAll(targets){
  const results = [];
  for(const t of targets){ results.push(await scanTarget(t)); }
  return results;
}
module.exports = { scanTarget, scanAll, fetchOnce };
