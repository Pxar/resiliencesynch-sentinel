// Sentinel 3.0 Phase 2 â€” Virtual Patching + Fix PR drafts (approval-gated, never auto-merge)
function idFor(prefix, target, check){ return prefix + '-' + Buffer.from(target + '|' + check).toString('base64').replace(/[^a-zA-Z0-9]/g,'').slice(0,16); }
function patchesFor(findings, existing){
  const map = new Map(existing.map(p=>[p.id,p]));
  for(const f of findings){
    let patch = null;
    if(f.check==='exposed-env') patch = { rule: 'Block /.env in Cloudflare WAF + Traefik: (http.request.uri.path contains "/.env") -> Block', action: 'Block /.env at edge', where: 'Cloudflare WAF + Traefik middleware' };
    else if(f.check==='exposed-git') patch = { rule: 'Block /.git/* in Cloudflare WAF + Traefik', action: 'Block /.git/* at edge', where: 'Cloudflare WAF + Traefik middleware' };
    else if(f.check==='missing-hsts') patch = { rule: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload', action: 'Add HSTS header', where: 'Cloudflare SSL > HSTS + Traefik secure headers' };
    else if(f.check==='missing-csp') patch = { rule: 'Add Content-Security-Policy-Report-Only first, then enforce', action: 'Add CSP Report-Only', where: 'Traefik / frontend headers' };
    else if(f.check==='open-redirect') patch = { rule: 'Allowlist /login?next= to same-origin only', action: 'Validate next param', where: 'Frontend login handler' };
    if(!patch) continue;
    const id = idFor('vp', f.target, f.check);
    if(!map.has(id)) map.set(id, { id, target: f.target, check: f.check, title: f.title, severity: f.severity, ...patch, enabled: false, status: 'draft', created_at: new Date().toISOString() });
  }
  return [...map.values()];
}
function prsFor(findings, existing){
  const map = new Map(existing.map(p=>[p.id,p]));
  for(const f of findings){
    let pr = null;
    if(f.check==='exposed-env') pr = { title: 'Block /.env at edge + verify no real .env in web root', files: ['Cloudflare WAF rule: block /.env', 'Traefik middleware: block /.env'], diff: 'Cloudflare: (http.request.uri.path contains "/.env") -> Block\nTraefik: headers / middleware to return 404 for /.env' };
    else if(f.check==='exposed-git') pr = { title: 'Block /.git/* at edge + ensure .git not deployed', files: ['Cloudflare WAF rule: block /.git/*', 'CI: add .git to deploy ignore'], diff: 'Cloudflare: (http.request.uri.path contains "/.git/") -> Block' };
    else if(f.check==='missing-hsts') pr = { title: 'Enable HSTS (Cloudflare + Traefik)', files: ['Cloudflare SSL > HSTS > Enable', 'Traefik secure headers: stsSeconds=31536000'], diff: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' };
    else if(f.check==='missing-csp') pr = { title: 'Add CSP in Report-Only, test login + Switch workspace, then enforce', files: ['Traefik / frontend headers: CSP-Report-Only'], diff: "Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" };
    else if(f.check==='open-redirect') pr = { title: 'Fix open redirect on /login?next=', files: ['Frontend: login handler â€” allowlist next to same-origin'], diff: 'if (!next.startsWith("/")) next = "/dashboard"; // never allow https://evil' };
    if(!pr) continue;
    const id = idFor('pr', f.target, f.check);
    if(!map.has(id)) map.set(id, { id, target: f.target, check: f.check, ...pr, severity: f.severity, status: 'draft', created_at: new Date().toISOString() });
  }
  return [...map.values()];
}
module.exports = { patchesFor, prsFor };

