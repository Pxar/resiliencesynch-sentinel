// AI Triage — deterministic by default, LLM when LLM_API_KEY is set.
// Same output shape either way, so dashboard never depends on LLM availability.
const https = require('https');

const FIXES = {
  'missing-hsts': { fix: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload. In Traefik: traefik.http.middlewares.secure.headers.stsSeconds=31536000. In Cloudflare: SSL > HSTS > Enable.", effort: 'Low — config only' },
  'missing-csp': { fix: "Add Content-Security-Policy. Start in Report-Only, then enforce. Example: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'. Test login + Switch workspace after enabling — CSP can block inline scripts.", effort: 'Medium — test login after' },
  'missing-xframe': { fix: "Add X-Frame-Options: DENY or SAMEORIGIN, or frame-ancestors in CSP. Prevents clickjacking on login.", effort: 'Low' },
  'missing-content-type': { fix: "Add X-Content-Type-Options: nosniff. Prevents MIME sniffing.", effort: 'Low' },
  'server-leak': { fix: "Remove Server / X-Powered-By headers. In Traefik: headers.customResponseHeaders Server='' . Do not leak version numbers — attackers fingerprint from them.", effort: 'Low' },
  'exposed-env': { fix: "CRITICAL: /.env is publicly readable. Remove it from web root, rotate every secret in it immediately (DB, JWT, API keys), add to .gitignore, block /.env in Traefik/Cloudflare. Treat all secrets in that file as compromised.", effort: 'Critical — rotate secrets now' },
  'exposed-git': { fix: "CRITICAL: /.git/HEAD is publicly readable. Remove .git from web root, rotate secrets, block /.git in Traefik/Cloudflare. Attackers can reconstruct source.", effort: 'Critical — remove .git' },
  'exposed-admin': { fix: "Check /admin is not publicly exposed. Put it behind SSO / IP allowlist / Cloudflare Access. If it must be public, ensure it has MFA and rate limiting.", effort: 'Medium' },
  'exposed-docs': { fix: "Check /api/docs / /swagger is not publicly exposed in prod. Put behind auth or disable in prod. Docs leak API shape to AI recon agents.", effort: 'Low' },
  'cookie-insecure': { fix: "Set cookies with Secure, HttpOnly, SameSite=Lax or Strict. Secure requires HTTPS. HttpOnly prevents JS reading session cookies. SameSite prevents CSRF.", effort: 'Low' },
  'open-redirect': { fix: "Validate redirect targets against an allow-list (only resiliencesynch.au subdomains). Never redirect to arbitrary ?next= URLs. Open redirects fuel phishing.", effort: 'Medium' },
  'no-security-txt': { fix: "Add /.well-known/security.txt with contact + policy. Low risk, helps researchers report vulns to you before attackers find them.", effort: 'Low' },
  'tls-weak': { fix: "Check TLS config: TLS 1.2+ only, strong ciphers, valid cert, HSTS. In Cloudflare: SSL > Full (Strict), TLS 1.2 minimum.", effort: 'Low' },
};

function scoreFor(severity){
  return { Critical: 10, High: 8, Medium: 5, Low: 2, Info: 0 }[severity] ?? 0;
}
function triageFinding(raw){
  const meta = FIXES[raw.check] || { fix: 'Review the evidence and apply least-privilege + secure defaults. See OWASP ASVS for this control.', effort: 'Review' };
  return {
    ...raw,
    severity: raw.severity,
    cvss_like: scoreFor(raw.severity),
    fix: meta.fix,
    effort: meta.effort,
    triage: raw.severity === 'Critical' ? 'CONFIRMED by evidence — act now. Treat secrets as compromised if exposed.' : raw.severity === 'High' ? 'Likely exploitable — validate on sentinel-test, then patch.' : 'Harden — low exploitability alone, but helps AI recon chain.',
    ai_source: process.env.LLM_API_KEY ? 'llm' : 'deterministic',
    status: 'open',
  };
}
async function llmTriage(findings){
  if(!process.env.LLM_API_KEY) return findings.map(triageFinding);
  // Optional LLM pass — if it fails, fall back to deterministic, never block the scan.
  try{
    const body = JSON.stringify({ model: process.env.LLM_MODEL || 'gpt-4o-mini', messages: [
      {role:'system', content:'You are a security triage analyst. For each finding, return JSON array with {id, severity, triage, fix}. Do not invent findings. Be concise. Prioritise exploitability.'},
      {role:'user', content: JSON.stringify(findings.slice(0,30))},
    ], temperature: 0 });
    const url = new URL((process.env.LLM_BASE_URL || 'https://api.openai.com/v1') + '/chat/completions');
    const res = await new Promise((resolve, reject)=>{
      const req = https.request({hostname:url.hostname, path:url.pathname, method:'POST', headers:{'content-type':'application/json','authorization':'Bearer '+process.env.LLM_API_KEY}}, (r)=>{ let d=''; r.on('data',c=>d+=c); r.on('end',()=>resolve({status:r.statusCode, body:d})); });
      req.on('error', reject); req.write(body); req.end();
    });
    if(res.status !== 200) return findings.map(triageFinding);
    const parsed = JSON.parse(res.body);
    const text = parsed.choices?.[0]?.message?.content || '[]';
    const arr = JSON.parse(text.replace(/```json|```/g,'').trim());
    const byId = new Map(arr.map(a=>[a.id, a]));
    return findings.map(f=>{
      const base = triageFinding(f);
      const llm = byId.get(f.id);
      if(!llm) return base;
      return { ...base, severity: llm.severity || base.severity, triage: llm.triage || base.triage, fix: llm.fix || base.fix, ai_source: 'llm' };
    });
  }catch{ return findings.map(triageFinding); }
}
module.exports = { triageFinding, llmTriage, FIXES };
