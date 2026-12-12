// Sentinel 3.0 Phase 1 — separate service, port 8081. No Lite proxy logic here.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const { scanAll } = require('./lib/scanner');
const { llmTriage } = require('./lib/triage');
const { readJson, writeJson, appendAudit } = require('./lib/store');
const { INTEL } = require('./lib/threatIntel');

const PORT = process.env.PORT || 8081;
const KEY = process.env.SENTINEL_KEY || 'change-me-in-coolify';
function targetsFromEnv(){ return (process.env.SCAN_TARGETS || 'https://resiliencesynch.au,https://rch.resiliencesynch.au,https://sentinel-test.resiliencesynch.au').split(',').map(s=>s.trim()).filter(Boolean); }
function send(res, code, obj){ res.writeHead(code, {'content-type':'application/json'}); res.end(JSON.stringify(obj,null,2)); }
function auth(req){
  const u = new URL(req.url, 'http://x');
  const q = u.searchParams.get('key');
  const h = req.headers['x-sentinel-key'];
  return q === KEY || h === KEY;
}
async function doScan(targets){
  const started = Date.now();
  const results = await scanAll(targets);
  const raw = results.flatMap(r=>r.findings.map(f=>({...f, scanned_at: r.scanned_at})));
  const triaged = await llmTriage(raw);
  const prev = readJson('findings.json', { findings: [], scans: [] });
  const byId = new Map(prev.findings.map(f=>[f.id, f]));
  for(const f of triaged){ byId.set(f.id, {...byId.get(f.id), ...f, last_seen: new Date().toISOString()}); }
  const findings = [...byId.values()];
  const scan = { id: 'scan-'+Date.now(), at: new Date().toISOString(), targets, total_findings: triaged.length, critical: triaged.filter(f=>f.severity==='Critical').length, high: triaged.filter(f=>f.severity==='High').length, duration_ms: Date.now()-started };
  const scans = [...prev.scans, scan].slice(-50);
  writeJson('findings.json', { findings, scans, updated_at: new Date().toISOString() });
  appendAudit({ type:'SCAN', scan, findings_new: triaged.length });
  return { scan, findings: triaged, intel: INTEL };
}
const server = http.createServer(async (req, res)=>{
  try{
    const u = new URL(req.url, 'http://x');
    const p = u.pathname;
    if(p === '/' || p === '/dashboard'){
      const html = fs.readFileSync(path.join(__dirname,'public','dashboard.html'),'utf8');
      res.writeHead(200, {'content-type':'text/html'}); res.end(html); return;
    }
    if(p === '/api/v1/health'){ send(res, 200, { ok:true, service:'sentinel-3.0-phase1', version:'1.0.0', time:new Date().toISOString(), lite_proxy_touched:false }); return; }
    if(p === '/api/v1/summary'){
      const data = readJson('findings.json', {findings:[], scans:[]});
      const f = data.findings;
      const risk = Math.min(100, f.reduce((s,x)=> s + ({Critical:25, High:15, Medium:7, Low:2, Info:0}[x.severity]||0), 0));
      send(res, 200, { risk_score: risk, total: f.length, critical: f.filter(x=>x.severity==='Critical').length, high: f.filter(x=>x.severity==='High').length, medium: f.filter(x=>x.severity==='Medium').length, low: f.filter(x=>x.severity==='Low').length, scans: data.scans.slice(-10), intel: INTEL, updated_at: data.updated_at || null }); return;
    }
    if(p === '/api/v1/findings'){ const d = readJson('findings.json', {findings:[]}); send(res, 200, { findings: d.findings }); return; }
    if(p === '/api/v1/assets'){ const d = readJson('findings.json', {findings:[]}); const assets = [...new Set(d.findings.map(f=>f.target))]; send(res, 200, { assets, targets_configured: targetsFromEnv() }); return; }
    if(p === '/api/v1/intel'){ send(res, 200, { intel: INTEL }); return; }
    if(p === '/api/v1/scan' && req.method === 'POST'){
      if(!auth(req)){ send(res, 401, { error:'unauthorized — provide ?key= or X-Sentinel-Key' }); return; }
      let body=''; req.on('data',c=>body+=c); req.on('end', async ()=>{
        let targets = targetsFromEnv();
        try{ const j = JSON.parse(body||'{}'); if(Array.isArray(j.targets) && j.targets.length) targets = j.targets; }catch{}
        const out = await doScan(targets);
        send(res, 200, out);
      }); return;
    }
    send(res, 404, { error:'not_found', path:p });
  }catch(e){ send(res, 500, { error: String(e) }); }
});
server.listen(PORT, '0.0.0.0', ()=> console.log(`[sentinel-3.0-phase1] listening ${PORT} — separate service, Lite proxy untouched`));
// Auto-scan on boot + interval (out-of-band)
(async ()=>{ try{ await doScan(targetsFromEnv()); }catch(e){ console.error('boot scan failed', e.message); } })();
setInterval(async ()=>{ try{ await doScan(targetsFromEnv()); }catch(e){ console.error('interval scan failed', e.message); } }, (parseInt(process.env.SCAN_INTERVAL_MIN||'60',10))*60*1000);
