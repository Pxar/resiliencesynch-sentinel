// Sentinel 3.0 Phase 1.2 + Phase 2 server
// Fixes: re-scan REPLACES findings for scanned targets (old false positives purged)
// Adds: /api/clear, /api/virtual-patches, /api/fix-prs, /api/history, key via env + localStorage on client
const express = require('express');
const fs = require('fs');
const path = require('path');
const { scanAll } = require('./lib/scanner');
const phase2 = require('./lib/phase2');
const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));
const DATA = process.env.SENTINEL_DATA || path.join(__dirname, 'data');
if(!fs.existsSync(DATA)) fs.mkdirSync(DATA, { recursive: true });
const FINDINGS = path.join(DATA, 'findings.json');
const HISTORY = path.join(DATA, 'history.json');
const PATCHES = path.join(DATA, 'patches.json');
const PRS = path.join(DATA, 'prs.json');
function read(p, d){ try{ return JSON.parse(fs.readFileSync(p,'utf8')); }catch{ return d; } }
function write(p, v){ fs.writeFileSync(p, JSON.stringify(v, null, 2)); }
function requireKey(req,res,next){
  const key = req.query.key || req.headers['x-sentinel-key'] || (req.body && req.body.key);
  const expected = process.env.SENTINEL_DASHBOARD_KEY || process.env.SENTINEL_KEY || 'sentinel-dev-key';
  if(key !== expected) return res.status(401).json({ error: 'Invalid key. Enter the key from Coolify env SENTINEL_DASHBOARD_KEY.' });
  next();
}
function severityWeight(s){ return { Critical: 40, High: 25, Medium: 10, Low: 3, Info: 0 }[s] || 0; }
function riskFrom(findings){ let r = 0; for(const f of findings) r += severityWeight(f.severity); return Math.min(100, r); }

app.get('/api/status', (req,res)=>{ res.json({ ok:true, version:'3.0 Phase 1.2 + Phase 2', mode: process.env.SENTINEL_MODE || 'monitor', dataDir: DATA }); });
app.get('/api/findings', requireKey, (req,res)=>{ const f = read(FINDINGS, []); res.json({ findings: f, risk: riskFrom(f), counts: { Critical: f.filter(x=>x.severity==='Critical').length, High: f.filter(x=>x.severity==='High').length, Medium: f.filter(x=>x.severity==='Medium').length, Low: f.filter(x=>x.severity==='Low').length, Info: f.filter(x=>x.severity==='Info').length, total: f.length } }); });
app.get('/api/history', requireKey, (req,res)=>{ res.json({ history: read(HISTORY, []) }); });
app.delete('/api/findings', requireKey, (req,res)=>{ write(FINDINGS, []); write(HISTORY, []); res.json({ ok:true, cleared: true }); });
app.post('/api/scan', requireKey, async (req,res)=>{
  try{
    const targets = req.body.targets || (process.env.SCAN_TARGETS ? process.env.SCAN_TARGETS.split(',') : ['https://rch.resiliencesynch.au','https://resiliencesynch.au','https://sentinel-test.resiliencesynch.au','https://yarravalleyinstitute.au','https://shoppingmate.app']);
    const norm = [...new Set(targets.map(t=>String(t).trim().replace(/\/$/,'')))];
    const results = await scanAll(norm);
    // FIX: REPLACE findings for these targets, don't append. Old false positives are purged.
    let all = read(FINDINGS, []);
    all = all.filter(f => !norm.includes(String(f.target||'').replace(/\/$/,'')));
    const fresh = [];
    for(const r of results){ for(const f of r.findings){ fresh.push({ ...f, last_seen: new Date().toISOString(), scan_id: Date.now().toString() }); } }
    all = [...all, ...fresh];
    write(FINDINGS, all);
    const hist = read(HISTORY, []);
    hist.push({ at: new Date().toISOString(), risk: riskFrom(all), counts: { Critical: all.filter(x=>x.severity==='Critical').length, High: all.filter(x=>x.severity==='High').length, Medium: all.filter(x=>x.severity==='Medium').length, Low: all.filter(x=>x.severity==='Low').length, total: all.length }, scanned: norm });
    write(HISTORY, hist.slice(-50));
    // Phase 2: auto-generate virtual patches + fix PR drafts from fresh findings
    const patches = phase2.patchesFor(fresh, read(PATCHES, []));
    write(PATCHES, patches);
    const prs = phase2.prsFor(fresh, read(PRS, []));
    write(PRS, prs);
    res.json({ ok:true, scanned: norm, findings: fresh.length, risk: riskFrom(all), patches: patches.length, prs: prs.length });
  }catch(e){ res.status(500).json({ error: String(e) }); }
});
app.get('/api/virtual-patches', requireKey, (req,res)=>{ res.json({ patches: read(PATCHES, []) }); });
app.post('/api/virtual-patches/:id/toggle', requireKey, (req,res)=>{
  const patches = read(PATCHES, []); const p = patches.find(x=>x.id===req.params.id);
  if(!p) return res.status(404).json({ error:'Patch not found' });
  p.enabled = !p.enabled; p.updated_at = new Date().toISOString(); write(PATCHES, patches);
  res.json({ ok:true, patch: p });
});
app.get('/api/fix-prs', requireKey, (req,res)=>{ res.json({ prs: read(PRS, []) }); });
app.post('/api/fix-prs/:id/approve', requireKey, (req,res)=>{
  const prs = read(PRS, []); const p = prs.find(x=>x.id===req.params.id);
  if(!p) return res.status(404).json({ error:'PR not found' });
  p.status = 'approved'; p.approved_at = new Date().toISOString(); write(PRS, prs);
  res.json({ ok:true, pr: p, note: 'Approved. Apply the patch in your repo / Cloudflare â€” Sentinel never auto-merges without approval.' });
});
const PORT = process.env.PORT || 8081;
app.listen(PORT, ()=> console.log('Sentinel 3.0 Phase 1.2 + Phase 2 on ' + PORT));

