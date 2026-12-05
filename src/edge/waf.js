/**
 * WAF — inspects URL, query, headers, body for OWASP Top 10 / API Top 10 patterns.
 * Returns { block, rule, severity, detail, sample }.
 * In production, Cloudflare WAF is the outer ring; this is the inner, app-aware ring
 * that knows ResilienceSynch routes, tenant shapes, and emergency-link patterns.
 *
 * 1.3.3 FIX — Referer/Origin + SSRF payload-only (see wafInspect)
 * 1.3.2 FIX — SSRF false positive that blocked ALL localhost traffic:
 * The old code scanned ALL headers, including `Host: localhost:8080`.
 * The SSRF rule matches `localhost:\d+`, so EVERY request to localhost —
 * health, status, events, hotspots, dashboard API calls — was blocked as SSRF.
 * That is why /api/v1/health returned blocked_by_waf/SSRF and the dashboard
 * showed dashes for every stat.
 *
 * Fix: transport headers (Host, X-Forwarded-For, etc.) are NOT payload.
 * They are excluded from the scan. SSRF is still caught when an attacker
 * puts a cloud-metadata / loopback URL in the URL, query, or body, e.g.
 *   GET /api/proxy?url=http://169.254.169.254/latest
 *   POST /api/fetch { "url": "http://localhost:6379/admin" }
 */
const RULES = [
  { id: 'SQL_INJECTION', severity: 'high', re: /(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b.*\bwhere\b|'\s*or\s+1\s*=\s*1|\"\s*or\s+1\s*=\s*1|--\s*$|\bdrop\s+table\b|\binsert\s+into\b|\bdelete\s+from\b)/i, detail: 'SQL injection pattern' },
  { id: 'XSS', severity: 'high', re: /(<script|javascript\s*:|onerror\s*=|onload\s*=|<img[^>]+onerror|document\.cookie|eval\s*\()/i, detail: 'Cross-site scripting pattern' },
  { id: 'PATH_TRAVERSAL', severity: 'high', re: /(\.\.\/|\.\.\\|%2e%2e%2f|%252e%252e)/i, detail: 'Path traversal' },
  { id: 'SSRF', severity: 'high', re: /(169\.254\.169\.254|metadata\.google\.internal|localhost:\d+|127\.0\.0\.1|0\.0\.0\.0|file:\/\/\/)/i, detail: 'SSRF / cloud metadata access' },
  { id: 'COMMAND_INJECTION', severity: 'critical', re: /(;\s*(cat|ls|wget|curl|bash|sh)\b|\|\s*(cat|bash|sh)\b|`[^`]*`|\$\([^)]*\))/i, detail: 'Command injection' },
  { id: 'LDAP_INJECTION', severity: 'medium', re: /(\*\)|\(\|\()/i, detail: 'LDAP injection pattern' },
  { id: 'SCANNER', severity: 'medium', re: /(\.env|wp-admin|phpmyadmin|\.git\/config|aws\/credentials|server-status|actuator\/env)/i, detail: 'Scanner probing sensitive paths' },
  { id: 'PROTO_POLLUTION', severity: 'medium', re: /(__proto__|constructor\[|prototype)/i, detail: 'Prototype pollution' },
];

// Transport headers — describe HOW the request arrived, not attacker payload. Never scanned.
const TRANSPORT_HEADERS = new Set(['host', ':authority',
  // 1.3.3: browser echoes the app's own URL here on every dashboard API call:
  // Referer: http://localhost:8080/  Origin: http://localhost:8080
  // Both contain localhost:PORT and tripped the SSRF rule on every /v1/security/* call.
  'referer', 'referrer', 'origin',
  'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'cf-connecting-ip', 'cf-ipcountry', 'true-client-ip', 'forwarded', 'via', 'connection', 'content-length',
  'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'sec-fetch-user', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform',
  'accept', 'accept-language', 'accept-encoding', 'cache-control', 'pragma']);

export function wafInspect(req) {
  const headers = { ...(req.headers || {}) };
  for (const h of TRANSPORT_HEADERS) delete headers[h];
  const hayPayload = [
    req.originalUrl || req.url || '',
    JSON.stringify(req.query || {}),
    JSON.stringify(req.body || {}),
  ].join('\n').slice(0, 20000);
  const hayAll = [hayPayload, JSON.stringify(headers)].join('\n').slice(0, 20000);
  for (const r of RULES) {
    // 1.3.3: SSRF is ONLY meaningful in payload — a URL the server might fetch.
    // Headers never cause the server to fetch anything, and Referer/Origin/Host
    // echo the app's own origin. Scanning them for SSRF only creates false positives.
    const hay = r.id === 'SSRF' ? hayPayload : hayAll;
    if (r.re.test(hay)) {
      const m = hay.match(r.re);
      return { block: true, rule: r.id, severity: r.severity, detail: r.detail, sample: (m?.[0] || '').slice(0, 120) };
    }
  }
  const len = Number(req.headers['content-length'] || 0);
  if (len > 10 * 1024 * 1024) return { block: true, rule: 'PAYLOAD_TOO_LARGE', severity: 'medium', detail: 'Payload exceeds 10MB', sample: `${len} bytes` };
  return { block: false };
}

export function securityHeadersMiddleware(req, res, next) {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
}
