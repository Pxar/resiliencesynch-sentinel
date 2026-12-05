(function(){
  // Sentinel 2.0.5 - GLOBAL mojibake fix + UNIVERSAL button rewire
  // Why buttons still did nothing on 2.0.4: overriding window.simulate()/runPentest() only helps
  // if buttons call those via onclick="...". If the main script attached listeners with
  // addEventListener() in a closure, the override never reaches the button. Fix: clone every
  // button (cloning drops all old listeners) and bind a fresh working handler by button text/id.
  function cleanStr(t){
    if(!t) return t;
    t = t.replace(/\u00f0\u0178[\s\S]{2}/g, '');
    t = t.replace(/\u00f0[\s\S]{1,3}/g, function(m){ return (m.charCodeAt(0)===0x00F0) ? '' : m; });
    t = t.split('\u00e2\u20ac\u201d').join(' - ');
    t = t.split('\u00e2\u20ac\u201c').join(' - ');
    t = t.split('\u00e2\u20ac').join(' - ');
    t = t.split('\u00e2\u20ac\u2122').join("'");
    t = t.split('\u00ef\u00b8\u008f').join('').split('\u00ef\u00b8').join('');
    try { t = t.replace(/\p{Extended_Pictographic}/gu, ''); } catch(e){}
    t = t.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, '');
    t = t.replace(/[\u2600-\u27BF\uFE0F\u200D]/g, '');
    t = t.split('\u2014').join(' - ').split('\u2013').join(' - ');
    t = t.split('\u2019').join("'").split('\u201C').join('"').split('\u201D').join('"');
    t = t.split('Verify Vault').join('Verify Vault').split('Verify Vault').join('Verify Vault');
    t = t.replace(/ {2,}/g, ' ').replace(/^\s+/, '');
    return t;
  }
  function cleanTree(root){
    if(!root) return;
    var w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
    var n; var list=[]; while(n=w.nextNode()) list.push(n);
    list.forEach(function(node){ var nt=cleanStr(node.nodeValue); if(nt!==node.nodeValue) node.nodeValue=nt; });
  }
  function toast(msg){
    var el = document.getElementById('toast');
    if(el){ el.textContent=msg; el.style.display='block'; setTimeout(function(){ el.style.display='none'; }, 4500); return; }
    var d=document.createElement('div'); d.id='toast';
    d.style.cssText='position:fixed;top:16px;right:16px;z-index:10000;background:#111827;color:#fff;padding:10px 14px;border-radius:8px;font:600 13px system-ui;max-width:360px;box-shadow:0 4px 20px rgba(0,0,0,.3)';
    d.textContent=msg; document.body.appendChild(d);
    setTimeout(function(){ d.remove(); }, 4500);
  }
  // ---- Working API calls (tried in order, never silent) ----
  async function doSimulate(kind){
    toast('Simulating '+kind+'...');
    var tried=[];
    var endpoints=[
      {url:'/api/v1/simulate', body:{kind:kind}},
      {url:'/api/v1/events/simulate', body:{kind:kind}},
      {url:'/api/v1/events', body:{type:kind, kind:kind}},
      {url:'/api/v1/simulate/'+kind, body:{}}
    ];
    for(var i=0;i<endpoints.length;i++){
      var e=endpoints[i];
      try{
        var r=await fetch(e.url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(e.body)});
        var txt=await r.text();
        tried.push(e.url+'='+r.status);
        if(r.ok){ toast('Simulated '+kind+' - check feed (HTTP 200)'); if(typeof refreshAll==='function') try{ refreshAll(); }catch(_){} return; }
        if(r.status!==404) { toast('Simulate '+kind+': HTTP '+r.status+' - '+txt.slice(0,150)); return; }
      }catch(err){ tried.push(e.url+'=ERR'); }
    }
    toast('Simulate '+kind+' failed - tried: '+tried.join(', '));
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
          var data=null; try{ data=JSON.parse(txt); }catch(_){}
          var score=(data&&data.score)||(data&&data.data&&data.data.score)||'?';
          var grade=(data&&data.grade)||(data&&data.data&&data.data.grade)||'';
          toast('Pentest done - Score '+score+' Grade '+grade);
          if(el) el.innerHTML='<b>PENTEST REPORT</b><pre style="white-space:pre-wrap;font-size:11px">'+txt.slice(0,6000).replace(/</g,'&lt;')+'</pre>';
          if(typeof refreshAll==='function') try{ refreshAll(); }catch(_){}
          return;
        }
        if(r.status!==404){ toast('Pentest: HTTP '+r.status+' - '+txt.slice(0,150)); if(el) el.textContent='Pentest failed: HTTP '+r.status; return; }
      }catch(err){}
    }
    toast('Pentest failed - no pentest endpoint responded');
    if(el) el.textContent='Pentest failed - no endpoint responded';
  }
  async function doVault(){
    toast('Verifying Vault...');
    try{
      var r=await fetch('/api/v1/vault/test',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
      var t=await r.text();
      toast(r.ok ? 'Vault check: OK (HTTP 200)' : 'Vault check: HTTP '+r.status+' - '+t.slice(0,150));
    }catch(e){ toast('Vault check: no /api/v1/vault/test endpoint - UI label fixed, vault wiring needs server endpoint'); }
  }
  // Expose working functions so console / onclick can use them too
  window.simulate = function(kind){ return doSimulate(kind); };
  window.runPentest = function(){ return doPentest(); };
  window.runPentestTest = window.runPentest;
  window.verifyVault = function(){ return doVault(); };

  function classify(btn){
    var txt=((btn.textContent||'')+' '+(btn.id||'')+' '+(btn.getAttribute('onclick')||'')+' '+(btn.getAttribute('data-kind')||'')).toLowerCase();
    if(txt.indexOf('verify vault')>=0 || txt.indexOf('file vault')>=0) return 'vault';
    if(txt.indexOf('pentest')>=0) return 'pentest';
    if(txt.indexOf('sqli')>=0 || txt.indexOf('sql')>=0) return 'sqli';
    if(txt.indexOf('bola')>=0) return 'bola';
    if(txt.indexOf('ai bot')>=0 || txt.indexOf('bot')>=0) return 'ai-bot';
    if(txt.indexOf('stuffing')>=0 || txt.indexOf('credential')>=0) return 'stuffing';
    if(txt.indexOf('pin brute')>=0 || txt.indexOf('pin')>=0) return 'pin-brute';
    if(txt.indexOf('simulate')>=0) return 'sqli';
    return null;
  }
  function rewireButtons(){
    // Clean mojibake first so classification sees clean text
    cleanTree(document.body);
    var btns = Array.prototype.slice.call(document.querySelectorAll('button, a.btn, [role="button"]'));
    btns.forEach(function(btn){
      var action = classify(btn);
      if(!action) return;
      // Rename Verify Vault -> Verify Vault in the button itself
      if(/Verify Vault/i.test(btn.textContent)) btn.textContent = cleanStr(btn.textContent);
      if(btn.dataset.sentinelRewired==='1') return;
      // Clone to DROP all old dead listeners from the main script
      var clone = btn.cloneNode(true);
      clone.dataset.sentinelRewired='1';
      // Preserve cleaned text on the clone
      clone.textContent = cleanStr(clone.textContent||'');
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
    var d=document.createElement('div'); d.id='sentinel205Badge';
    d.textContent='Sentinel 2.0.5 fix active';
    d.style.cssText='position:fixed;bottom:10px;right:10px;z-index:9999;background:#16a34a;color:#fff;padding:6px 10px;border-radius:999px;font:600 12px system-ui;box-shadow:0 2px 10px rgba(0,0,0,.25)';
    document.body.appendChild(d);
  }
  function run(){ cleanTree(document.body); rewireButtons(); addBadge(); console.log('Sentinel 2.0.5 fix loaded - buttons rewired'); }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', run);
  else run();
  // Re-run after the 5s refreshAll re-renders (which would otherwise restore dead buttons)
  setInterval(function(){ cleanTree(document.body); rewireButtons(); }, 1500);
})();
