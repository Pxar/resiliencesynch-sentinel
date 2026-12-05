// Sentinel 2.1.0 - Reverse-proxy middleware (add to server.js)
// Requires Node 18+. No extra deps - uses native http/https + fetch.
// Env:
//   SENTINEL_UPSTREAM - e.g. https://resiliencesynch.au  (when set, proxy is ENABLED)
//   SENTINEL_MODE - enforce | monitor (default enforce)
//   SENTINEL_PROXY_PREFIX - path prefix to proxy, default "/" (all non-API traffic)
// Behaviour:
//   - /api/v1/*, /sentinel-fix-*.js, static /public/* stay on Sentinel (do NOT proxy)
//   - Everything else: inspect (block SQLi/XSS/SSRF patterns in URL/body), then forward to upstream,
//     return upstream response with sensitive headers stripped.
//   - In monitor mode, log but do not block. In enforce mode, block malicious.
//   - GET /api/v1/proxy/status returns {enabled, upstream, mode}
// Add this near the top of server.js after express setup:
//   const proxy = require('./proxy.js'); app.use(proxy.middleware);
const http = require('http');
const https = require('https');
const { URL } = require('url');

const UPSTREAM = process.env.SENTINEL_UPSTREAM || '';
const MODE = (process.env.SENTINEL_MODE || 'enforce').toLowerCase();
const BLOCK_PATTERNS = [
  /(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b)/i,
  /<script/i, /javascript:/i, /onerror\s*=/i,
  /(\.\.\/|\.\.\\|%2e%2e)/i,
  /(169\.254\.169\.254|metadata\.google)/i,
];

function isMalicious(url, body) {
  const hay = (url + ' ' + (body||'')).slice(0, 8000);
  return BLOCK_PATTERNS.some(p => p.test(hay));
}
function isSentinelPath(path) {
  return path.startsWith('/api/v1/') || path.startsWith('/sentinel-fix-') || path.startsWith('/public/') || path === '/' || path.startsWith('/health');
}
function middleware(req, res, next) {
  if (!UPSTREAM) return next();
  if (isSentinelPath(req.path || req.url)) return next();
  // Inspect
  let bodyChunks = [];
  req.on('data', c => bodyChunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(bodyChunks).toString('utf8');
    if (isMalicious(req.url, body)) {
      console.log('[Sentinel proxy] BLOCKED', req.method, req.url, 'mode', MODE);
      // Log to feed if you have a log function - here we just return 403
      if (MODE === 'enforce') return res.status(403).json({ blocked: true, reason: 'Sentinel WAF: malicious pattern', mode: MODE });
      // monitor: continue, but log
    }
    // Forward to upstream
    let target;
    try { target = new URL(UPSTREAM); } catch(e) { return res.status(502).json({ error: 'Bad SENTINEL_UPSTREAM' }); }
    const isHttps = target.protocol === 'https:';
    const lib = isHttps ? https : http;
    const upstreamPath = target.pathname.replace(/\/$/, '') + req.url;
    const opts = {
      hostname: target.hostname, port: target.port || (isHttps ? 443 : 80),
      path: upstreamPath, method: req.method,
      headers: { ...req.headers, host: target.host, 'x-forwarded-by': 'ResilienceSynch-Sentinel', 'x-sentinel-mode': MODE },
    };
    delete opts.headers['content-length'];
    const preq = lib.request(opts, (pres) => {
      const headers = { ...pres.headers };
      delete headers['server']; delete headers['x-powered-by'];
      res.writeHead(pres.statusCode, headers);
      pres.pipe(res);
    });
    preq.on('error', (e) => res.status(502).json({ error: 'Upstream unreachable', detail: String(e.message||e) }));
    if (body) preq.write(body);
    preq.end();
  });
}
function statusHandler(req, res) {
  res.json({ enabled: !!UPSTREAM, upstream: UPSTREAM || null, mode: MODE });
}
module.exports = { middleware, statusHandler, isMalicious };
