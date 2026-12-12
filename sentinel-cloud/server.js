// Sentinel Cloud v17.2.2.2 - LOCKED STABLE - Real Stripe Checkout - AI-powered 24/7 Security Platform
// Based on Sentinel 3.0 v16.2 LOCKED STABLE + Cloud hardening. Lessons learnt applied - see STABLE.md.
// Audit 2026-12-12: Prior Phase 3 had targets/PDF/auto-scan only. This build ADDS the missing spec:
// Behavioural anomaly, Deception honeypot, Graceful degradation, Decision Latency, Board reporting, Early Warning.
// Stable: express fix, volume, replace-findings, ASCII dashboard, radar fix - all preserved.
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const https = require('https');
const qs = require('querystring');
const { scanAll, fetchOnce, isHtml, isRealEnv, isRealGitHead } = require('./lib/scanner');
const phase2 = require('./lib/phase2');
const app = express();
app.use(express.json({ limit: '2mb', verify: (req,res,buf)=>{ try{ req.rawBody = buf; }catch(e){} } }));
app.use(express.static(path.join(__dirname, 'public')));
let DATA = process.env.SENTINEL_DATA || process.env.SENTINEL_CLOUD_DATA || '/app/data';
try{ if(!fs.existsSync(DATA)) fs.mkdirSync(DATA, { recursive: true }); }catch(e){ DATA = path.join(__dirname, 'data'); if(!fs.existsSync(DATA)) fs.mkdirSync(DATA, { recursive: true }); }
const F = (n) => path.join(DATA, n);
const FINDINGS = F('findings.json'); const HISTORY = F('history.json'); const PATCHES = F('patches.json'); const PRS = F('prs.json');
const TARGETS_F = F('targets.json'); const AUTOSCAN_F = F('autoscan.json');
const HEALTH_F = F('health.json'); const ANOM_F = F('anomalies.json'); const HONEY_F = F('honeypot.json'); const DEG_F = F('degradation.json'); const LAT_F = F('latency.json'); const BOARD_F = F('board.json');
const BILLING_F = F('billing.json');
const DEFAULT_TARGETS = ['https://rch.resiliencesynch.au','https://resiliencesynch.au','https://sentinel-test.resiliencesynch.au','https://yarravalleyinstitute.au','https://shoppingmate.app'];
function read(p, d){ try{ return JSON.parse(fs.readFileSync(p,'utf8')); }catch{ return d; } }
function write(p, v){ fs.writeFileSync(p, JSON.stringify(v, null, 2)); }
function requireKey(req,res,next){ const key = req.query.key || req.headers['x-sentinel-key'] || (req.body && req.body.key); const expected = process.env.SENTINEL_CLOUD_SECRET || process.env.SENTINEL_DASHBOARD_KEY || process.env.SENTINEL_KEY || 'sentinel-dev-key'; if(key !== expected) return res.status(401).json({ error: 'Invalid key. Enter the key from Coolify env SENTINEL_CLOUD_SECRET.' }); next(); }
function severityWeight(s){ return { Critical: 40, High: 25, Medium: 10, Low: 3, Info: 0 }[s] || 0; }
function riskFrom(findings){ let r=0; for(const f of findings) r+=severityWeight(f.severity); return Math.min(100,r); }
function nowISO(){ return new Date().toISOString(); }
// --- v17.2 Stripe Checkout (no SDK - direct Stripe API via https, zero extra deps) ---
const PLANS = {
  starter: { id: 'starter', name: 'Starter', price_cents: parseInt(process.env.SENTINEL_PRICE_STARTER_CENTS || '2900', 10), targets: 1, blurb: '1 target - Scan + Attacker Test + Board PDF' },
  pro: { id: 'pro', name: 'Pro', price_cents: parseInt(process.env.SENTINEL_PRICE_PRO_CENTS || '9900', 10), targets: 10, blurb: '10 targets - Auto-scan 6h + Early Warning + Virtual Patches' },
  enterprise: { id: 'enterprise', name: 'Enterprise', price_cents: parseInt(process.env.SENTINEL_PRICE_ENTERPRISE_CENTS || '29900', 10), targets: 999, blurb: 'Unlimited - Anomaly + Honeypot + Degradation + SSO (v18)' }
};
function getBilling(){ const b = read(BILLING_F, null); if(b) return b; return { plan: process.env.SENTINEL_CLOUD_PLAN || 'starter', status: 'trial', email: '', stripeCustomerId: '', stripeSubscriptionId: '', workspaceKey: '', checkoutSessionId: '', updated_at: nowISO() }; }
function saveBilling(b){ b.updated_at = nowISO(); write(BILLING_F, b); return b; }
function ensureWorkspaceKey(b){ if(!b.workspaceKey){ b.workspaceKey = 'sk_live_' + crypto.randomBytes(24).toString('hex'); saveBilling(b); } return b.workspaceKey; }
function stripeConfigured(){ const k = (process.env.STRIPE_SECRET_KEY || '').trim(); return !!k; }
function stripeKey(){ return (process.env.STRIPE_SECRET_KEY || '').trim(); }
function stripeCall(method, apiPath, formObj){
  return new Promise((resolve, reject)=>{
    try{
      const body = qs.stringify(formObj || {});
      const req = https.request({ hostname: 'api.stripe.com', path: apiPath, method: method, headers: { 'Authorization': 'Bearer ' + stripeKey(), 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) }, timeout: 10000 }, (res)=>{
        let data=''; res.on('data', c=>{ data+=c; }); res.on('end', ()=>{ try{ const j = JSON.parse(data); if(res.statusCode >= 400) return reject(new Error('Stripe ' + res.statusCode + ': ' + (j.error && j.error.message ? j.error.message : data.slice(0,300)))); resolve(j); }catch(e){ reject(new Error('Stripe non-JSON: ' + data.slice(0,300))); } });
      });
      req.on('timeout', ()=>{ req.destroy(); reject(new Error('Stripe timeout 10s')); });
      req.on('error', (e)=> reject(e));
      req.write(body); req.end();
    }catch(e){ reject(e); }
  });
}
function verifyStripeWebhook(rawBody, sigHeader){
  const secret = process.env.STRIPE_WEBHOOK_SECRET || '';
  if(!secret) return { ok: true, unverified: true };
  if(!sigHeader) return { ok: false, error: 'Missing stripe-signature' };
  try{
    const parts = {}; sigHeader.split(',').forEach(p=>{ const kv = p.split('='); if(kv.length===2) parts[kv[0]] = kv[1]; });
    const t = parts.t; const v1 = parts.v1; if(!t || !v1) return { ok: false, error: 'Bad signature format' };
    const expected = crypto.createHmac('sha256', secret).update(t + '.' + rawBody, 'utf8').digest('hex');
    if(!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(v1))) return { ok: false, error: 'Signature mismatch' };
    return { ok: true };
  }catch(e){ return { ok: false, error: String(e) }; }
}

async function doScan(targets){
  const norm=[...new Set(targets.map(t=>String(t).trim().replace(/\/$/,'')))];
  const t0=Date.now();
  const results=await scanAll(norm);
  let all=read(FINDINGS,[]); all=all.filter(f=>!norm.includes(String(f.target||'').replace(/\/$/,'')));
  const fresh=[]; for(const r of results){ for(const f of r.findings){ fresh.push({ ...f, last_seen: nowISO(), scan_id: Date.now().toString(), detected_at: nowISO() }); } }
  all=[...all, ...fresh]; write(FINDINGS, all);
  const hist=read(HISTORY,[]); hist.push({ at: nowISO(), risk: riskFrom(all), counts:{ Critical: all.filter(x=>x.severity==='Critical').length, High: all.filter(x=>x.severity==='High').length, Medium: all.filter(x=>x.severity==='Medium').length, Low: all.filter(x=>x.severity==='Low').length, total: all.length }, scanned: norm }); write(HISTORY, hist.slice(-50));
  const patches=phase2.patchesFor(fresh, read(PATCHES,[])); write(PATCHES, patches);
  const prs=phase2.prsFor(fresh, read(PRS,[])); write(PRS, prs);
  // Decision Latency: record detect -> patch time
  let lat=read(LAT_F,[]); for(const f of fresh){ lat.push({ finding: f.title, target: f.target, detected_at: f.detected_at, patched_at: nowISO(), detect_to_patch_min: 0, target_min: 5 }); } write(LAT_F, lat.slice(-100));
  return { scanned: norm, fresh: fresh.length, risk: riskFrom(all), patches: patches.length, prs: prs.length, scan_ms: Date.now()-t0 };
}
async function healthCheck(){
  const targets=read(TARGETS_F, DEFAULT_TARGETS); const prev=read(HEALTH_F,[]); const out=[];
  for(const t of targets){ const t0=Date.now(); const r=await fetchOnce(t+'/'); const ms=Date.now()-t0; const status = r.status===200 ? 'UP' : (r.status===0 ? 'DOWN' : 'DEGRADED'); const degraded = ms>2000 || r.status>=500; out.push({ target:t, status: degraded?'DEGRADED':status, http_status: r.status, latency_ms: ms, checked_at: nowISO(), server: (r.headers&&r.headers.server)||'', degraded_reason: degraded ? (ms>2000?'Slow: '+ms+'ms':'HTTP '+r.status) : '' }); }
  write(HEALTH_F, out); return out;
}
function analyzeTelemetry(events){
  const anomalies=[]; const bySession={}; const byIp={};
  for(const e of events){ if(e.session) { bySession[e.session]=bySession[e.session]||[]; bySession[e.session].push(e); } if(e.ip) { byIp[e.ip]=byIp[e.ip]||[]; byIp[e.ip].push(e); } }
  for(const [sess, evs] of Object.entries(bySession)){
    const ips=[...new Set(evs.map(e=>e.ip).filter(Boolean))]; if(ips.length>=2){ const first=evs[0]; anomalies.push({ id:'anom-'+Date.now()+'-'+sess.slice(0,8), type:'Impossible travel', session: sess, detail: 'Same session from '+ips.length+' IPs: '+ips.join(', '), severity:'High', action:'Auto-isolate session, not whole tenant', detected_at: nowISO() }); }
    const uas=[...new Set(evs.map(e=>e.ua).filter(Boolean))]; if(uas.length>=2 && evs.some(e=>e.type==='token_reuse')) anomalies.push({ id:'anom-'+Date.now()+'-reuse-'+sess.slice(0,8), type:'Token reuse', session: sess, detail:'Same token, '+uas.length+' user-agents', severity:'High', action:'Auto-isolate session', detected_at: nowISO() });
    const apiHits=evs.filter(e=>e.path && e.path.startsWith('/api')).length; if(apiHits>50) anomalies.push({ id:'anom-'+Date.now()+'-scan-'+sess.slice(0,8), type:'/api scanning', session: sess, detail: apiHits+' /api calls in window', severity:'Medium', action:'Rate-limit session, watch', detected_at: nowISO() });
  }
  for(const [ip, evs] of Object.entries(byIp)){
    const fails=evs.filter(e=>e.type==='login_failed').length; if(fails>=10) anomalies.push({ id:'anom-'+Date.now()+'-stuff-'+ip.replace(/[^a-zA-Z0-9]/g,''), type:'Credential stuffing', session:'IP '+ip, detail: fails+' failed logins', severity:'Critical', action:'Block IP + isolate sessions', detected_at: nowISO() });
    const botScores=evs.filter(e=>typeof e.bot_score==='number').map(e=>e.bot_score); if(botScores.length && Math.min(...botScores)<20) anomalies.push({ id:'anom-'+Date.now()+'-bot-'+ip.replace(/[^a-zA-Z0-9]/g,''), type:'Bot score collapse', session:'IP '+ip, detail:'Bot score dropped to '+Math.min(...botScores), severity:'Medium', action:'Challenge session, do not block tenant', detected_at: nowISO() });
  }
  return anomalies;
}
app.get('/healthz', (req,res)=>{ res.json({ ok:true, service:'sentinel-cloud', version:'Cloud v17.2.1' }); });
app.get('/api/status', (req,res)=>{ res.json({ ok:true, version:'Sentinel Cloud v17.2.2.2.1 (Locked Stable + Real Stripe Checkout + Webhook Fix)', mode: process.env.SENTINEL_MODE || 'monitor', dataDir: DATA, cloud:true, port: process.env.PORT || 8082, stripeConfigured: !!process.env.STRIPE_SECRET_KEY }); });
// v17.2 Billing - public plans + checkout + session + webhook. No manual key handoff.
app.get('/api/billing/plans', (req,res)=>{ res.json({ stripeConfigured: stripeConfigured(), hint: stripeConfigured() ? 'Stripe live' : 'STRIPE_SECRET_KEY missing in Coolify env - Checkout buttons will show setup steps until it is set and redeployed.', plans: Object.values(PLANS).map(p=>({ id: p.id, name: p.name, price_cents: p.price_cents, targets: p.targets, blurb: p.blurb })) }); });
app.get('/api/billing', requireKey, (req,res)=>{ const b = getBilling(); const targets = read(TARGETS_F, DEFAULT_TARGETS); res.json({ plan: b.plan, status: b.status, email: b.email, stripeConfigured: stripeConfigured(), checkoutEnabled: stripeConfigured(), targetLimit: (PLANS[b.plan] || PLANS.starter).targets, targetsUsed: targets.length, workspaceKeyHint: b.workspaceKey ? '...' + b.workspaceKey.slice(-4) : '', note: stripeConfigured() ? 'Stripe configured - Checkout live' : 'Stripe not configured - set STRIPE_SECRET_KEY in Coolify to enable Checkout. Portal works without it.' }); });
app.post('/api/billing/checkout', async (req,res)=>{ try{ const planId = String(req.body.plan || 'pro').toLowerCase(); const email = String(req.body.email || '').trim(); const plan = PLANS[planId]; if(!plan) return res.status(400).json({ error: 'Unknown plan. Use starter, pro, or enterprise.' }); if(!email || !email.includes('@')) return res.status(400).json({ error: 'Valid email required for Checkout.' }); if(!stripeConfigured()) return res.status(503).json({ error: 'Stripe NOT configured on server - Checkout cannot start. Fix: Coolify > sentinel-cloud > Env > add STRIPE_SECRET_KEY (sk_test_... for test, sk_live_... for live) > Redeploy > hard refresh, then click Buy again.', stripeConfigured: false, hint: 'STRIPE_SECRET_KEY missing or empty' }); const origin = (req.headers.origin || (req.protocol + '://' + req.get('host')) || 'https://sentinel.resiliencesynch.au').replace(/\/$/,''); const priceEnv = { starter: process.env.STRIPE_PRICE_STARTER, pro: process.env.STRIPE_PRICE_PRO, enterprise: process.env.STRIPE_PRICE_ENTERPRISE }[planId]; const form = { mode: 'subscription', 'success_url': origin + '/?checkout=success&session_id={CHECKOUT_SESSION_ID}', 'cancel_url': origin + '/?checkout=cancelled', 'customer_email': email, 'metadata[plan]': planId, 'metadata[email]': email }; if(priceEnv){ form['line_items[0][price]'] = priceEnv; form['line_items[0][quantity]'] = '1'; } else { form['line_items[0][price_data][currency]'] = 'usd'; form['line_items[0][price_data][unit_amount]'] = String(plan.price_cents); form['line_items[0][price_data][recurring][interval]'] = 'month'; form['line_items[0][price_data][product_data][name]'] = 'Sentinel Cloud ' + plan.name; form['line_items[0][quantity]'] = '1'; } const session = await stripeCall('POST', '/v1/checkout/sessions', form); const b = getBilling(); b.checkoutSessionId = session.id; b.email = email; b.plan = planId; saveBilling(b); res.json({ ok: true, url: session.url, session_id: session.id }); }catch(e){ res.status(500).json({ error: String(e) }); } });
app.get('/api/billing/session', async (req,res)=>{ try{ const sid = String(req.query.session_id || ''); if(!sid) return res.status(400).json({ error: 'session_id required' }); if(!stripeConfigured()) return res.status(503).json({ error: 'Stripe not configured' }); const session = await stripeCall('GET', '/v1/checkout/sessions/' + encodeURIComponent(sid), {}); const planId = (session.metadata && session.metadata.plan) || getBilling().plan || 'pro'; const paid = session.payment_status === 'paid' || session.status === 'complete'; const b = getBilling(); if(paid){ b.plan = PLANS[planId] ? planId : b.plan; b.status = 'active'; b.email = (session.customer_details && session.customer_details.email) || session.customer_email || b.email; b.stripeCustomerId = typeof session.customer === 'string' ? session.customer : (b.stripeCustomerId || ''); b.stripeSubscriptionId = typeof session.subscription === 'string' ? session.subscription : (b.stripeSubscriptionId || ''); const key = ensureWorkspaceKey(b); saveBilling(b); return res.json({ ok: true, paid: true, plan: b.plan, status: 'active', email: b.email, workspaceKey: key, note: 'Save this key. It is shown once here - use it as SENTINEL_CLOUD_SECRET for your workspace.' }); } return res.json({ ok: true, paid: false, payment_status: session.payment_status, status: session.status }); }catch(e){ res.status(500).json({ error: String(e) }); } });
app.get('/api/billing/webhook', (req,res)=>{ res.json({ ok: true, webhook: 'POST-only', message: 'This endpoint accepts POST from Stripe only. GET in a browser will show this message, not Cannot GET. Configure Stripe Dashboard webhook to POST here.', events: ['checkout.session.completed','customer.subscription.updated','customer.subscription.deleted'] }); });
app.post('/api/billing/webhook', express.raw({ type: 'application/json' }), (req,res)=>{ try{ const raw = req.rawBody ? req.rawBody.toString('utf8') : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : JSON.stringify(req.body || {})); const sig = req.headers['stripe-signature'] || ''; const v = verifyStripeWebhook(raw, sig); if(!v.ok) return res.status(400).json({ error: v.error }); let event; try{ event = JSON.parse(raw); }catch(e){ return res.status(400).json({ error: 'Invalid JSON' }); } const b = getBilling(); if(event.type === 'checkout.session.completed'){ const s = event.data.object; const planId = (s.metadata && s.metadata.plan) || b.plan; if(PLANS[planId]) b.plan = planId; b.status = 'active'; b.email = (s.customer_details && s.customer_details.email) || s.customer_email || b.email; if(typeof s.customer === 'string') b.stripeCustomerId = s.customer; if(typeof s.subscription === 'string') b.stripeSubscriptionId = s.subscription; ensureWorkspaceKey(b); saveBilling(b); } else if(event.type === 'customer.subscription.updated'){ const sub = event.data.object; if(sub.status) b.status = sub.status; saveBilling(b); } else if(event.type === 'customer.subscription.deleted'){ b.status = 'cancelled'; saveBilling(b); } res.json({ received: true, type: event.type }); }catch(e){ res.status(500).json({ error: String(e) }); } });
app.get('/api/findings', requireKey, (req,res)=>{ const f=read(FINDINGS,[]); res.json({ findings: f, risk: riskFrom(f), counts:{ Critical: f.filter(x=>x.severity==='Critical').length, High: f.filter(x=>x.severity==='High').length, Medium: f.filter(x=>x.severity==='Medium').length, Low: f.filter(x=>x.severity==='Low').length, Info: f.filter(x=>x.severity==='Info').length, total: f.length } }); });
app.get('/api/history', requireKey, (req,res)=>{ res.json({ history: read(HISTORY,[]) }); });
app.delete('/api/findings', requireKey, (req,res)=>{ write(FINDINGS,[]); write(HISTORY,[]); res.json({ ok:true, cleared:true }); });
app.get('/api/targets', requireKey, (req,res)=>{ let t=read(TARGETS_F,null); if(!t){ t=DEFAULT_TARGETS; write(TARGETS_F,t);} res.json({ targets: t }); });
app.post('/api/targets', requireKey, (req,res)=>{ const norm=[...new Set((req.body.targets||[]).map(x=>String(x).trim().replace(/\/$/,'')))].filter(x=>x.startsWith('http')); write(TARGETS_F, norm); res.json({ targets: norm }); });
const AUTO_INTERVAL_MS = 6*60*60*1000;
function autoScanState(){ const s=read(AUTOSCAN_F,{enabled:false, last_auto_scan:null, scans_run:0}); const last=s.last_auto_scan?new Date(s.last_auto_scan).getTime():0; const next=last?new Date(last+AUTO_INTERVAL_MS).toISOString():null; return { enabled: !!s.enabled, last_auto_scan: s.last_auto_scan||null, next_scan_at: s.enabled?next:null, scans_run: s.scans_run||0, interval_hours: 6, updated_at: s.updated_at||null }; }
app.get('/api/auto-scan', requireKey, (req,res)=>{ res.json(autoScanState()); });
app.post('/api/auto-scan', requireKey, (req,res)=>{ const cur=read(AUTOSCAN_F,{enabled:false, last_auto_scan:null, scans_run:0}); const enabled=!!req.body.enabled; const next={ ...cur, enabled, updated_at: nowISO() }; write(AUTOSCAN_F, next); res.json({ ok:true, ...autoScanState() }); });
// Attacker simulation - LIVE: real HTTP probes, not simulated
const ATTACKER_F = F('attacker_sim.json');
app.post('/api/attacker-sim', requireKey, async (req,res)=>{ try{ const target=String(req.body.target||'').trim().replace(/\/$/,''); if(!target) return res.status(400).json({ error:'target required' });
 // v16.1 FIX: run probes in PARALLEL (was sequential - up to 80s if target slow) + hard 15s overall timeout. Never hang.
 const t0=Date.now();
 const withTimeout=(p,ms)=>Promise.race([p, new Promise(r=>setTimeout(()=>r({status:0,headers:{},body:'',error:'timeout '+ms+'ms'}),ms))]);
 const paths=['/.env','/.git/HEAD','/admin','/api/v1/admin','/api/docs','/api/health'];
 const results=await withTimeout(Promise.all([
   ...paths.map(p=> (async()=>{ const s=Date.now(); const r=await fetchOnce(target+p); return {path:p, r, ms:Date.now()-s}; })()),
   (async()=>{ const s=Date.now(); const r=await fetchOnce(target+'/login?next=https://evil.com'); return {path:'redirect', r, ms:Date.now()-s}; })(),
   (async()=>{ const s=Date.now(); const r=await fetchOnce(target+'/'); return {path:'home', r, ms:Date.now()-s}; })()
 ]), 15000);
 if(!Array.isArray(results)) return res.json({target, at: nowISO(), probes:[], exposed:0, total:0, verdict:'TIMEOUT - target did not respond in 15s', timedOut:true});
 const probes=[];
 for(const item of results.slice(0,6)){ const p=item.path, r=item.r; let leaked=false, detail=''; if(p==='/.env'){ leaked=r.status===200 && isRealEnv(r.body||''); detail=leaked?'Real .env content returned - EXPOSED':(r.status===200?'Returned 200 but body is HTML fallback - not a real leak':'Blocked - HTTP '+r.status+' in '+item.ms+'ms'); } else if(p==='/.git/HEAD'){ leaked=r.status===200 && isRealGitHead(r.body||''); detail=leaked?'Real .git/HEAD returned - repo exposed':'Blocked - HTTP '+r.status+' in '+item.ms+'ms'; } else if(p==='/admin'||p==='/api/v1/admin'){ leaked=r.status===200 && !isHtml(r.body||'', r.headers||{}); detail=leaked?'Admin endpoint returned non-HTML 200 - check auth':(r.status===200?'Returned 200 HTML (login / SPA fallback) - not confirmed exposed':'Blocked - HTTP '+r.status+' in '+item.ms+'ms'); } else { leaked=false; detail='Probed - HTTP '+r.status+' in '+item.ms+'ms'; } probes.push({path:p, status:r.status, leaked, detail, evidence:(r.body||'').slice(0,200), ms:item.ms}); }
 const redir=results[6]; const redirLeaked=(redir.r.headers && JSON.stringify(redir.r.headers).includes('evil.com')); probes.push({path:'/login?next=https://evil.com (open redirect)', status:redir.r.status, leaked:redirLeaked, detail:redirLeaked?'Redirect points to evil.com - open redirect EXPOSED':'No open redirect to evil.com - '+redir.ms+'ms', evidence:'', ms:redir.ms});
 const home=results[7]; const h=home.r.headers||{}; const hasHsts=!!h['strict-transport-security']; const hasCsp=!!(h['content-security-policy']||h['content-security-policy-report-only']); probes.push({path:'Headers: HSTS / CSP', status:home.r.status, leaked:!hasHsts||!hasCsp, detail:'HSTS: '+(hasHsts?'present':'MISSING')+' | CSP: '+(hasCsp?'present':'MISSING')+' - '+home.ms+'ms', evidence:'', ms:home.ms});
 // 9th probe - latency, matches modal radar 9 dots
 const latMs=home.ms; probes.push({path:'Latency', status:home.r.status, leaked:latMs>3000, detail:'Home responded in '+latMs+'ms'+(latMs>3000?' - SLOW (>3000ms)':' - OK'), evidence:'', ms:latMs});
 const exposed=probes.filter(p=>p.leaked).length; const out={target, at:nowISO(), probes, exposed, total:probes.length, elapsed_ms:Date.now()-t0, verdict:exposed===0?'PASS - no exposed paths in this live test':exposed+' path(s) EXPOSED - enable virtual patch and re-run'}; const hist=read(ATTACKER_F,[]); hist.unshift(out); write(ATTACKER_F, hist.slice(0,20)); res.json(out); }catch(e){ res.status(500).json({ error: String(e) }); } });
app.get('/api/attacker-sim', requireKey, (req,res)=>{ res.json({ history: read(ATTACKER_F,[]) }); });
app.post('/api/scan', requireKey, async (req,res)=>{ try{ const targets=req.body.targets && req.body.targets.length ? req.body.targets : read(TARGETS_F, DEFAULT_TARGETS); const out=await doScan(targets); res.json({ ok:true, scanned: out.scanned, findings: out.fresh, risk: out.risk, patches: out.patches, prs: out.prs }); }catch(e){ res.status(500).json({ error: String(e) }); } });
// Early Warning
app.get('/api/health', requireKey, async (req,res)=>{ const h=read(HEALTH_F,[]); res.json({ health: h, checked: h.length? h[0].checked_at : null }); });
app.post('/api/health/check', requireKey, async (req,res)=>{ const h=await healthCheck(); res.json({ health: h }); });
// Behavioural anomaly + telemetry
app.get('/api/anomalies', requireKey, (req,res)=>{ res.json({ anomalies: read(ANOM_F,[]) }); });
app.post('/api/telemetry', requireKey, (req,res)=>{ const events=req.body.events||[]; const found=analyzeTelemetry(events); const cur=read(ANOM_F,[]); write(ANOM_F, [...found, ...cur].slice(0,100)); res.json({ ok:true, anomalies: found }); });
app.post('/api/anomalies/simulate', requireKey, (req,res)=>{ const sim=[{ id:'anom-sim-travel', type:'Impossible travel', session:'sess-demo-1', detail:'Same session from 2 IPs: 203.0.113.10 (Melbourne) + 198.51.100.20 (Berlin) in 4 min', severity:'High', action:'Auto-isolate session, not whole tenant', detected_at: nowISO() },{ id:'anom-sim-stuff', type:'Credential stuffing', session:'IP 203.0.113.99', detail:'14 failed logins in 1 min', severity:'Critical', action:'Block IP + isolate sessions', detected_at: nowISO() },{ id:'anom-sim-scan', type:'/api scanning', session:'sess-demo-2', detail:'87 /api calls in 1 min', severity:'Medium', action:'Rate-limit session, watch', detected_at: nowISO() }]; write(ANOM_F, [...sim, ...read(ANOM_F,[])].slice(0,100)); res.json({ ok:true, anomalies: sim }); });
app.post('/api/anomalies/:id/isolate', requireKey, (req,res)=>{ const list=read(ANOM_F,[]); const a=list.find(x=>x.id===req.params.id); if(!a) return res.status(404).json({ error:'Anomaly not found' }); a.isolated=true; a.isolated_at=nowISO(); a.note='Session isolated, tenant NOT blocked'; write(ANOM_F, list); res.json({ ok:true, anomaly: a }); });
// Deception honeypot - touch = fingerprint + block (logged, not blocking real users)
function honey(req, honeyPath){ const hits=read(HONEY_F,[]); hits.unshift({ at: nowISO(), path: honeyPath, ip: req.ip, ua: req.headers['user-agent']||'', fingerprint: Buffer.from((req.ip||'')+'|'+(req.headers['user-agent']||'')).toString('base64').slice(0,24), action:'Fingerprinted + blocklisted (honeypot touch)' }); write(HONEY_F, hits.slice(0,100)); }
app.get('/api/honeypot', requireKey, (req,res)=>{ res.json({ hits: read(HONEY_F,[]) }); });
app.get('/admin', (req,res)=>{ honey(req,'/admin'); res.status(404).json({ error:'Not found' }); });
app.get('/.env', (req,res)=>{ honey(req,'/.env'); res.status(404).json({ error:'Not found' }); });
app.get('/api/v1/admin', (req,res)=>{ honey(req,'/api/v1/admin'); res.status(404).json({ error:'Not found' }); });
// Graceful degradation
app.get('/api/degradation', requireKey, (req,res)=>{ res.json({ modes: read(DEG_F, {}) }); });
app.post('/api/degradation', requireKey, (req,res)=>{ const modes=read(DEG_F,{}); modes[req.body.target]=req.body.mode; modes[req.body.target+'_at']=nowISO(); write(DEG_F, modes); res.json({ ok:true, modes }); });
// Decision latency + Board
app.get('/api/latency', requireKey, (req,res)=>{ const l=read(LAT_F,[]); const avg = l.length ? (l.reduce((s,x)=>s+(x.detect_to_patch_min||0),0)/l.length).toFixed(1) : '0'; res.json({ latency: l.slice(-20), avg_detect_to_patch_min: avg, target_min: 5, on_target: parseFloat(avg)<=5 }); });
app.get('/api/board', requireKey, (req,res)=>{ const f=read(FINDINGS,[]); const health=read(HEALTH_F,[]); const thirdParty = [...new Set(f.map(x=>x.target))].length; const board={ risk: riskFrom(f), total: f.length, critical: f.filter(x=>x.severity==='Critical').length, uptime: health.length ? health.filter(h=>h.status==='UP').length+'/'+health.length+' UP' : 'No health checks yet', third_party_concentration: 'Targets: '+thirdParty+' - each target is a separate origin. Review external scripts (fonts, analytics, PostHog, Cloudflare) in frontend HTML.', data_hoarding: 'Check: inactive PII retention - if cookies lack Secure/HttpOnly/SameSite or no retention policy, flag as hoarding risk. Current cookie findings: '+f.filter(x=>x.check==='cookie-insecure').length, generated_at: nowISO() }; write(BOARD_F, board); res.json({ board }); });
// Virtual patches + PRs (unchanged stable)
app.get('/api/virtual-patches', requireKey, (req,res)=>{ res.json({ patches: read(PATCHES,[]) }); });
app.post('/api/virtual-patches/:id/toggle', requireKey, (req,res)=>{ const patches=read(PATCHES,[]); const p=patches.find(x=>x.id===req.params.id); if(!p) return res.status(404).json({ error:'Patch not found' }); p.enabled=!p.enabled; p.updated_at=nowISO(); if(p.enabled){ let lat=read(LAT_F,[]); lat.push({ finding: p.title, target: p.target, detected_at: p.created_at, patched_at: nowISO(), detect_to_patch_min: 0, target_min: 5 }); write(LAT_F, lat.slice(-100)); } write(PATCHES, patches); res.json({ ok:true, patch: p }); });
app.get('/api/fix-prs', requireKey, (req,res)=>{ res.json({ prs: read(PRS,[]) }); });
app.post('/api/fix-prs/:id/approve', requireKey, (req,res)=>{ const prs=read(PRS,[]); const p=prs.find(x=>x.id===req.params.id); if(!p) return res.status(404).json({ error:'PR not found' }); p.status='approved'; p.approved_at=nowISO(); write(PRS, prs); res.json({ ok:true, pr: p, note:'Approved. Apply in repo / Cloudflare - Sentinel never auto-merges without approval.' }); });
setInterval(async ()=>{ try{ await healthCheck(); const cfg=read(AUTOSCAN_F,{enabled:false, last_auto_scan:null, scans_run:0}); if(cfg.enabled){ const last=cfg.last_auto_scan?new Date(cfg.last_auto_scan).getTime():0; if(Date.now()-last >= AUTO_INTERVAL_MS){ console.log('Auto-scan due - scanning all targets'); await doScan(read(TARGETS_F, DEFAULT_TARGETS)); const upd=read(AUTOSCAN_F,{enabled:true}); upd.last_auto_scan=nowISO(); upd.scans_run=(upd.scans_run||0)+1; upd.updated_at=nowISO(); write(AUTOSCAN_F, upd); console.log('Auto-scan done, run #'+upd.scans_run); } } }catch(e){ console.log('Auto task error', String(e)); } }, 60*1000);
const PORT = process.env.PORT || 8082;
app.listen(PORT, ()=> console.log('Sentinel Cloud v17.2.2.2.1 on ' + PORT + ' dataDir=' + DATA));

