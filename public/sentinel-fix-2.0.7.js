(function(){
  if(window.__sentinelFixVersion && window.__sentinelFixVersion>='2.0.7') return;
  window.__sentinelFixVersion='2.0.7';
  // Sentinel 2.0.7 - Fix 3 things from 2.0.5 feedback:
  // 1) Simulate was NEVER a server endpoint (all /api/v1/simulate* = 404). It is client-side:
  //    add a local event to the feed, bump the count, toast. Never fail on 404.
  // 2) Pentest report was raw JSON dump. Render formatted: Score/Grade/Verdict + summary + findings table.
  // 3) Mojibake still all over (esp. globe ðŸŒ): it is double-encoded in some places + lives in
  //    Leaflet markers / dynamically injected innerHTML. Use aggressive cleaner + MutationObserver.
  function cleanStr(t){
    if(!t || typeof t!=='string') return t;
    var o=t;
    // Aggressive mojibake: any run starting with ð / â / ï / Ã that is mojibake, not real text
    // Globe: ðŸŒ (4 chars), shield: ðŸ›¡ï¸, package: ðŸ“¦, dash: â€”, etc.
    // Strip ð + following 1-5 non-space chars (covers single + double-encoded)
    t = t.replace(/\u00f0[^\s]{1,6}/g, '');
    t = t.replace(/\u00e2[^\s]{1,3}/g, function(m){
      // â€” / â€“ -> dash, â€™ -> apostrophe, otherwise strip
      if(m.indexOf('\u20ac')>=0) return ' - ';
      if(m.indexOf('\u2122')>=0) return "'";
      return '';
    });
    t = t.replace(/\u00ef[^\s]{1,3}/g, '');
    t = t.replace(/\u00c3[^\s]{1,2}/g, '');
    // Real emoji
    try{ t=t.replace(/\p{Extended_Pictographic}/gu,''); }catch(e){}
    t=t.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g,'');
    t=t.replace(/[\u2600-\u27BF\uFE0F\u200D\u00AD]/g,'');
    t=t.split('\u2014').join(' - ').split('\u2013').join(' - ');
    t=t.split('\u2019').join("'").split('\u201C').join('"').split('\u201D').join('"');
    t=t.split('Test It?').join('Verify Vault').split('Test It').join('Verify Vault');
    // Collapse spaces, remove leading dash left by emoji removal: " - Global" -> "Global"
    t=t.replace(/ {2,}/g,' ').replace(/^\s*-\s+/,'').replace(/^\s+/,'');
    return t;
  }
  function cleanTextNode(n){ if(n&&n.nodeType===3){ var nt=cleanStr(n.nodeValue); if(nt!==n.nodeValue) n.nodeValue=nt; } }
  function cleanTree(root){
    if(!root) return;
    // Text nodes
    var w=document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
    var n; var list=[]; while(n=w.nextNode()) list.push(n);
    list.forEach(cleanTextNode);
    // Attributes that show as text: title, alt, placeholder, aria-label
    var els=root.querySelectorAll ? root.querySelectorAll('[title],[alt],[placeholder],[aria-label]') : [];
    els.forEach(function(el){
      ['title','alt','placeholder','aria-label'].forEach(function(a){
        var v=el.getAttribute(a); if(v){ var nv=cleanStr(v); if(nv!==v) el.setAttribute(a,nv); }
      });
    });
    // Leaflet marker icons: their html is in innerHTML, clean it if it contains mojibake
    var markers=root.querySelectorAll ? root.querySelectorAll('.leaflet-marker-icon, .leaflet-div-icon') : [];
    markers.forEach(function(m){
      if(/ð|â|ï/.test(m.innerHTML)){ m.innerHTML=cleanStr(m.innerHTML); }
    });
  }
  function toast(msg){
    var el=document.getElementById('toast');
    if(el){ el.textContent=msg; el.style.display='block'; setTimeout(function(){ el.style.display='none'; }, 4500); return; }
    var d=document.createElement('div'); d.id='toast';
    d.style.cssText='position:fixed;top:16px;right:16px;z-index:10000;background:#111827;color:#fff;padding:10px 14px;border-radius:8px;font:600 13px system-ui;max-width:380px;box-shadow:0 4px 20px rgba(0,0,0,.3)';
    d.textContent=msg; document.body.appendChild(d);
    setTimeout(function(){ d.remove(); }, 4500);
  }
  // ---- 1) CLIENT-SIDE Simulate - always succeeds locally ----
  var SIM_LABELS={
    'sqli':'SQLi attack blocked',
    'bola':'BOLA attempt blocked',
    'ai-bot':'AI bot probe blocked',
    'stuffing':'Credential stuffing blocked',
    'pin-brute':'PIN brute-force locked'
  };
  function findFeed(){
    return document.getElementById('feed')||document.getElementById('events')||document.getElementById('eventFeed')
      ||document.querySelector('[data-feed]')||document.querySelector('.feed')||document.querySelector('#eventsList');
  }
  function bumpCount(){
    var els=document.querySelectorAll('#eventsCount, #eventCount, [data-events-count]');
    els.forEach(function(e){ var n=parseInt((e.textContent||'').replace(/\D/g,''),10); if(!isNaN(n)) e.textContent=String(n+1); });
    // Also any element whose text is like "Events: 5" or "5 events"
    var all=document.querySelectorAll('span, div, b');
    // Only bump the one that looks like the header events count - keep it simple: skip broad scan
  }
  function doSimulate(kind){
    var label=SIM_LABELS[kind]||('Simulated '+kind);
    var now=new Date().toLocaleString('en-AU',{timeZone:'Australia/Sydney'});
    var feed=findFeed();
    if(feed){
      var div=document.createElement('div');
      div.style.cssText='padding:8px 10px;border-left:3px solid #dc2626;background:rgba(220,38,38,.08);margin-bottom:6px;border-radius:4px;font-size:12px';
      div.innerHTML='<b style="color:#dc2626">BLOCKED</b> - '+label.replace(/</g,'&lt;')+' <span style="opacity:.7">'+now+'</span> <span style="opacity:.7">- WAF + Sentinel</span>';
      feed.insertBefore(div, feed.firstChild);
      // Cap feed length
      while(feed.children.length>50) feed.removeChild(feed.lastChild);
    } else {
      // No feed element found - still show toast, do not fail
    }
    bumpCount();
    toast('Simulated '+kind+' - blocked, added to feed');
    // Best-effort: try to tell server, but ignore 404 - local simulation is the truth
    try{ fetch('/api/v1/simulate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind:kind})}).catch(function(){}); }catch(_){}
    if(typeof refreshAll==='function'){ /* do not call refreshAll - it would wipe the local feed */ }
    return true;
  }
  // ---- 2) FORMATTED Pentest report ----
  function esc(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
  function sevColor(s){
    s=String(s||'').toLowerCase();
    if(s==='critical') return '#dc2626';
    if(s==='high') return '#ea580c';
    if(s==='medium') return '#ca8a04';
    if(s==='low') return '#16a34a';
    return '#6b7280';
  }
  function renderPentestReport(data){
    var el=document.getElementById('pentestReport')||document.getElementById('pentestResult')||document.querySelector('[data-pentest]');
    if(!el) return;
    var run=data.run||data.data||data;
    var report=data;
    // Normalise: server returns {ok, run:{...}} where run has score/grade/verdict/summary/findings
    var r=report.run||report;
    var score=r.score!=null?r.score:(report.score!=null?report.score:'?');
    var grade=r.grade||report.grade||'';
    var verdict=r.verdict||report.verdict||'';
    var summary=r.summary||report.summary||{};
    var findings=r.findings||report.findings||[];
    var html='';
    html+='<div style="background:#0f172a;color:#e2e8f0;padding:14px;border-radius:10px;font:13px system-ui">';
    html+='<div style="display:flex;gap:12px;flex-wrap:wrap;align-items:center"><div style="font-size:28px;font-weight:800">Score '+esc(score)+'/100</div>';
    html+='<div style="font-size:20px;font-weight:800;color:#4ade80">Grade '+esc(grade)+'</div>';
    html+='<div style="background:#14532d;padding:6px 10px;border-radius:999px;font-weight:700">'+esc(verdict)+'</div></div>';
    html+='<div style="margin-top:10px;opacity:.9">Total '+esc(summary.total!=null?summary.total:findings.length)+' &middot; Pass '+esc(summary.pass||0)+' &middot; Fail '+esc(summary.fail||0)+' &middot; Needs human '+esc(summary.needsHuman!=null?summary.needsHuman:summary.needs_human||0);
    if(summary.bySeverity){ html+=' &middot; Critical '+(summary.bySeverity.critical||0)+' &middot; High '+(summary.bySeverity.high||0)+' &middot; Medium '+(summary.bySeverity.medium||0)+' &middot; Low '+(summary.bySeverity.low||0); }
    html+=' &middot; Mode '+(esc(r.mode||'white-box'))+' &middot; Scope '+esc(r.scope||'sentinel')+'</div>';
    html+='<div style="margin-top:14px;font-weight:800;font-size:14px">Findings ('+findings.length+')</div>';
    html+='<table style="width:100%;border-collapse:collapse;margin-top:8px;font-size:12px"><thead><tr style="text-align:left;border-bottom:1px solid #334155"><th style="padding:6px">ID</th><th style="padding:6px">Title</th><th style="padding:6px">Severity</th><th style="padding:6px">Status</th><th style="padding:6px">Evidence / Remediation</th></tr></thead><tbody>';
    findings.forEach(function(f){
      html+='<tr style="border-bottom:1px solid #1e293b;vertical-align:top"><td style="padding:6px;white-space:nowrap">'+esc(f.id)+'</td><td style="padding:6px"><b>'+esc(f.title)+'</b><div style="opacity:.7">'+esc(f.category||'')+' - '+esc(f.owasp||'')+'</div></td>';
      html+='<td style="padding:6px"><span style="background:'+sevColor(f.severity)+';padding:2px 8px;border-radius:999px;font-weight:700">'+esc(f.severity)+'</span></td>';
      html+='<td style="padding:6px">'+esc(f.status)+'</td>';
      html+='<td style="padding:6px"><div style="opacity:.85">'+esc(f.evidence||'')+'</div><div style="margin-top:4px;color:#93c5fd">'+esc(f.remediation||'')+'</div></td></tr>';
    });
    html+='</tbody></table>';
    html+='<details style="margin-top:10px"><summary style="cursor:pointer;opacity:.7">Raw JSON (for audit)</summary><pre style="white-space:pre-wrap;font-size:11px;opacity:.7;max-height:300px;overflow:auto">'+esc(JSON.stringify(report,null,2).slice(0,8000))+'</pre></details>';
    html+='</div>';
    el.innerHTML=html;
  }
  async function doPentest(){
    toast('Running pentest...');
    var el=document.getElementById('pentestReport')||document.getElementById('pentestResult')||document.querySelector('[data-pentest]');
    if(el) el.textContent='Running pentest...';
    var endpoints=['/api/v1/pentest/run','/api/v1/pentest','/api/v1/pentest/run?mode=full'];
    for(var i=0;i<endpoints.length;i++){
      try{
        var r=await fetch(endpoints[i],{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
        var txt=await r.text();
        if(r.ok){
          var data=null; try{ data=JSON.parse(txt); }catch(_){ data={raw:txt}; }
          renderPentestReport(data);
          var sc=(data.run&&data.run.score!=null)?data.run.score:(data.score!=null?data.score:'?');
          var gr=(data.run&&data.run.grade)||data.grade||'';
          toast('Pentest done - Score '+sc+' Grade '+gr);
          return;
        }
        if(r.status!==404){ toast('Pentest: HTTP '+r.status); if(el) el.textContent='Pentest failed: HTTP '+r.status; return; }
      }catch(e){}
    }
    toast('Pentest failed - no pentest endpoint responded');
    if(el) el.textContent='Pentest failed - no endpoint responded';
  }
  async function doVault(){
    toast('Verifying Vault...');
    try{
      var r=await fetch('/api/v1/vault/test',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
      var t=await r.text();
      toast(r.ok?'Vault check: OK (HTTP 200)':'Vault check: HTTP '+r.status+' - '+t.slice(0,150));
    }catch(e){ toast('Vault check: no /api/v1/vault/test endpoint - UI label fixed, vault wiring needs server endpoint'); }
  }
  window.simulate=function(k){ return doSimulate(k); };
  window.runPentest=function(){ return doPentest(); };
  window.verifyVault=function(){ return doVault(); };
  function classify(btn){
    var txt=((btn.textContent||'')+' '+(btn.id||'')+' '+(btn.getAttribute('onclick')||'')+' '+(btn.getAttribute('data-kind')||'')).toLowerCase();
    if(txt.indexOf('verify vault')>=0||txt.indexOf('file vault')>=0) return 'vault';
    if(txt.indexOf('pentest')>=0) return 'pentest';
    if(txt.indexOf('sqli')>=0||txt.indexOf('sql')>=0) return 'sqli';
    if(txt.indexOf('bola')>=0) return 'bola';
    if(txt.indexOf('ai bot')>=0||txt.indexOf('bot')>=0) return 'ai-bot';
    if(txt.indexOf('stuffing')>=0||txt.indexOf('credential')>=0) return 'stuffing';
    if(txt.indexOf('pin brute')>=0||txt.indexOf('pin')>=0) return 'pin-brute';
    if(txt.indexOf('simulate')>=0) return 'sqli';
    return null;
  }
  function rewireButtons(){
    cleanTree(document.body);
    var btns=Array.prototype.slice.call(document.querySelectorAll('button, a.btn, [role="button"]'));
    btns.forEach(function(btn){
      var action=classify(btn);
      if(!action) return;
      if(/Test It/i.test(btn.textContent)) btn.textContent=cleanStr(btn.textContent);
      if(btn.dataset.sentinelRewired==='1') return;
      var clone=btn.cloneNode(true);
      clone.dataset.sentinelRewired='1';
      clone.textContent=cleanStr(clone.textContent||'');
      if(action==='vault') clone.textContent='Verify Vault';
      btn.parentNode.replaceChild(clone, btn);
      clone.addEventListener('click', function(ev){
        ev.preventDefault(); ev.stopPropagation();
        if(action==='pentest') doPentest();
        else if(action==='vault') doVault();
        else doSimulate(action);
      });
    });
  }
  function addBadge(){
    var old=document.getElementById('sentinelFixBadge'); if(old) old.remove();
    var old2=document.getElementById('sentinel205Badge'); if(old2) old2.remove();
    var old3=document.getElementById('sentinel207Badge'); if(old3) old3.remove();
    var d=document.createElement('div'); d.id='sentinel207Badge';
    d.textContent='Sentinel 2.0.7 fix active';
    d.style.cssText='position:fixed;bottom:10px;right:10px;z-index:9999;background:#16a34a;color:#fff;padding:6px 10px;border-radius:999px;font:600 12px system-ui;box-shadow:0 2px 10px rgba(0,0,0,.25)';
    document.body.appendChild(d);
  }
  function run(){ cleanTree(document.body); rewireButtons(); addBadge(); console.log('Sentinel 2.0.7 fix loaded - client-side simulate + formatted pentest + mojibake'); }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', run);
  else run();
  // MutationObserver catches Leaflet + refreshAll re-renders that re-inject mojibake
  try{
    var mo=new MutationObserver(function(muts){ cleanTree(document.body); });
    mo.observe(document.body, {childList:true, subtree:true, characterData:true});
  }catch(e){}
  setInterval(function(){ cleanTree(document.body); rewireButtons(); }, 2000);
})();
