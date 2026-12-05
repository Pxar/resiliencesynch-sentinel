(function(){
  // Sentinel 2.0.4 fix — overrides broken simulate() / runPentest() with versions
  // that always show a result, always refresh the feed, and never fail silently.
  // Loaded as a separate <script src> so it runs even if the main script has a syntax error.
  function esc(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
  function toast(msg, ok){
    let t = document.getElementById('sentinelToast');
    if(!t){
      t = document.createElement('div');
      t.id='sentinelToast';
      t.style.cssText='position:fixed;top:16px;right:16px;z-index:9999;max-width:420px;padding:12px 14px;border-radius:10px;font-size:13px;line-height:1.4;box-shadow:0 8px 30px rgba(0,0,0,.35);color:#fff;background:#0f172a;border:1px solid #334155';
      document.body.appendChild(t);
    }
    t.style.background = ok===false ? '#7f1d1d' : '#065f46';
    t.textContent = msg;
    t.style.display='block';
    clearTimeout(t._h);
    t._h=setTimeout(()=>{ t.style.display='none'; }, 6000);
  }
  async function fetchJSON(url, opts){
    const r = await fetch(url, opts);
    let data={};
    try{ data = await r.json(); }catch(e){}
    return { status:r.status, ok:r.ok, data };
  }
  function sevClass(s){ return 'sev sev-'+(s||'low'); }

  async function refreshFeedFallback(){
    try{
      const ev = await fetchJSON('/api/v1/security/events?limit=60');
      const list = Array.isArray(ev.data) ? ev.data : (ev.data.events||[]);
      const feed = document.getElementById('feed');
      if(feed && Array.isArray(list)){
        feed.innerHTML = list.map(e=>'<div class="item"><div><span class="'+sevClass(e.severity)+'">'+esc(e.severity)+'</span> <b>'+esc(e.type)+'</b> <span style="color:#94A3B8;font-size:11px">'+esc(new Date(e.ts).toLocaleString())+'</span></div><p>'+esc(e.detail||'')+'</p><p style="color:#94A3B8">IP '+esc(e.ip||'')+' &bull; '+esc((e.geo&&e.geo.city)||'')+' '+esc((e.geo&&e.geo.country)||'')+' &bull; '+esc(e.action||'')+' &bull; '+esc(e.path||'')+'</p></div>').join('') || '<div class="small">No events yet.</div>';
      }
      const st = await fetchJSON('/api/v1/security/status');
      if(st.data){
        const set=(id,val)=>{ const el=document.getElementById(id); if(el && val!=null) el.textContent=val; };
        set('mode', st.data.mode);
        set('kTotal', st.data.stats && st.data.stats.total);
        set('kBlocked', st.data.stats && st.data.stats.blocked);
        set('kChall', st.data.stats && st.data.stats.challenged);
        set('kKev', st.data.intel && st.data.intel.kevCount);
      }
    }catch(e){ console.warn('Sentinel 2.0.4 refresh fallback failed', e); }
  }

  // ---- Simulate — replaces window.simulate ----
  window.simulate = async function(kind){
    kind = kind || 'sqli';
    const out = document.getElementById('simOut');
    const label = { sqli:'SQLi', bola:'BOLA', bot:'AI Bot', brute:'Stuffing', pin:'PIN Brute', xss:'XSS', scan:'Port Scan' }[kind] || kind;
    if(out) out.textContent = '⏳ Simulating '+label+'...';
    toast('⏳ Simulating '+label+'...', true);
    // Disable simulate buttons briefly so double-clicks don't flood
    const btns = Array.from(document.querySelectorAll('button[onclick*="simulate("]'));
    btns.forEach(b=>{ b.disabled=true; });
    try{
      const r = await fetchJSON('/api/v1/security/simulate-attack', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ kind }) });
      if(!r.ok) throw new Error('HTTP '+r.status+' '+(r.data && (r.data.error||r.data.rule||JSON.stringify(r.data).slice(0,200))||''));
      const ev = r.data || {};
      const msg = '✅ Simulated '+label+' — '+(ev.type||'BLOCK')+' event added at top of feed.';
      if(out) out.textContent = msg;
      toast(msg, true);
      // Refresh via the app's own function if it works, then always do a manual feed refresh
      try{ if(typeof window.refreshAll==='function') await window.refreshAll(); }catch(e){ console.warn('refreshAll failed, using fallback', e); }
      await refreshFeedFallback();
    }catch(e){
      const msg = '❌ Simulate '+label+' failed: '+e.message;
      if(out) out.textContent = msg;
      toast(msg, false);
      console.error('Sentinel 2.0.4 simulate failed', e);
    }finally{
      btns.forEach(b=>{ b.disabled=false; });
    }
  };

  // ---- Pentest — replaces window.runPentest ----
  function pentestOutEl(){
    let el = document.getElementById('pentestOut') || document.getElementById('pentestResult') || document.getElementById('pentestResults') || document.getElementById('pentestRunOut');
    if(el) return el;
    // Create one right after the Run button if the page has no output div
    const runBtn = document.querySelector('button[onclick*="runPentest"]');
    el = document.createElement('div');
    el.id='pentestOut';
    el.className='small';
    el.style.cssText='margin-top:10px;padding:12px;border:1px solid #334155;border-radius:10px;background:#0f172a';
    if(runBtn && runBtn.parentNode) runBtn.parentNode.insertBefore(el, runBtn.nextSibling);
    else document.body.appendChild(el);
    return el;
  }
  window.runPentest = async function(){
    const out = pentestOutEl();
    const runBtn = document.querySelector('button[onclick*="runPentest"]');
    const scopeEl = document.getElementById('pentestScope');
    const modeEl = document.getElementById('pentestMode');
    const scope = scopeEl ? scopeEl.value : 'sentinel';
    const mode = modeEl ? modeEl.value : 'white-box';
    out.innerHTML = '⏳ <b>Running pentest...</b> scope='+esc(scope)+' mode='+esc(mode)+'<br>This takes 10–30s. Do not click again.';
    toast('⏳ Running pentest... 10–30s', true);
    if(runBtn) runBtn.disabled=true;
    try{
      const ctrl = new AbortController();
      const timer = setTimeout(()=>ctrl.abort(), 120000);
      let r;
      try{ r = await fetchJSON('/api/v1/pentest/run', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ scope, mode }), signal: ctrl.signal }); }
      finally{ clearTimeout(timer); }
      if(!r.ok) throw new Error('HTTP '+r.status+' '+((r.data&&(r.data.error||JSON.stringify(r.data).slice(0,300)))||''));
      const run = (r.data && r.data.run) || r.data || {};
      const findings = run.findings || [];
      const summary = run.summary || {};
      out.innerHTML =
        '<div style="font-size:16px"><b>Pentest complete — Grade '+esc(run.grade||'?')+' ('+esc(run.score!=null?run.score:'?')+'/100)</b> — '+esc(run.verdict||'')+'</div>'
        + '<div style="margin-top:6px">Run: '+esc(run.id||'')+' • Scope: '+esc(run.scope||scope)+' • Mode: '+esc(run.mode||mode)+'</div>'
        + '<div style="margin-top:6px">Proven exploits (fail): <b>'+esc(summary.fail!=null?summary.fail:'?')+'</b> • Need human review: <b>'+esc(summary.needsHuman!=null?summary.needsHuman:'?')+'</b> • Total findings: <b>'+esc(findings.length)+'</b></div>'
        + (findings.length ? '<div style="margin-top:10px"><b>Findings:</b><br>'+findings.map(f=> '• <b>'+esc(f.title||f.id||'')+'</b> — '+esc(f.severity||'')+' • '+esc(f.status||f.validation&&f.validation.status||'needs review')+'<br><span style="color:#94A3B8">'+esc((f.detail||f.description||'').slice(0,300))+'</span>').join('<br>')+'</div>' : '<div style="margin-top:8px">No findings returned.</div>')
        + '<div style="margin-top:10px;color:#94A3B8">Tip: use Retest / Report buttons on this run, or run again. The run also appears in the event feed.</div>';
      toast('✅ Pentest complete — Grade '+(run.grade||'?')+' ('+(run.score!=null?run.score:'?')+'/100)', true);
      try{ if(typeof window.refreshAll==='function') await window.refreshAll(); }catch(e){}
      await refreshFeedFallback();
      // Try to refresh any pentest-runs list the page already renders
      try{ if(typeof window.loadPentestRuns==='function') await window.loadPentestRuns(); }catch(e){}
    }catch(e){
      const msg = e.name==='AbortError' ? 'Pentest timed out after 120s — check server logs, then try again.' : '❌ Pentest failed: '+e.message;
      out.innerHTML = esc(msg) + '<br><span style="color:#94A3B8">Check Console (F12) and server logs: docker logs '+esc('sentinel')+' — then try again.</span>';
      toast(msg, false);
      console.error('Sentinel 2.0.4 runPentest failed', e);
    }finally{
      if(runBtn) runBtn.disabled=false;
    }
  };

  // Make sure the buttons are clickable even if the old handler was broken:
  // window.simulate / window.runPentest above already replace the onclick targets,
  // so no re-binding is needed. Just log so Console proves the fix loaded.
  console.log('%cSentinel 2.0.4 fix loaded — simulate() + runPentest() overridden', 'color:#22c55e;font-weight:bold');
  // Also surface a tiny badge so you can see the fix is live without opening Console
  document.addEventListener('DOMContentLoaded', ()=>{
    let b=document.getElementById('sentinelFixBadge');
    if(!b){
      b=document.createElement('div');
      b.id='sentinelFixBadge';
      b.textContent='Sentinel 2.0.4 fix active';
      b.style.cssText='position:fixed;bottom:10px;right:10px;z-index:9999;font-size:11px;padding:6px 8px;border-radius:999px;background:#065f46;color:#fff;opacity:.9';
      document.body.appendChild(b);
    }
  });
  // If DOM already loaded, add badge immediately
  if(document.readyState!=='loading'){
    let b=document.getElementById('sentinelFixBadge');
    if(!b){
      b=document.createElement('div');
      b.id='sentinelFixBadge';
      b.textContent='Sentinel 2.0.4 fix active';
      b.style.cssText='position:fixed;bottom:10px;right:10px;z-index:9999;font-size:11px;padding:6px 8px;border-radius:999px;background:#065f46;color:#fff;opacity:.9';
      document.body.appendChild(b);
    }
  }
})();
