// Sentinel MINIMAL diagnostic - Express middleware, NOT a standalone server.
// server.js does: app.use(proxyMiddleware) - this file must export a function (req,res,next)
// Zero checks, zero rewrites, zero audit, zero rate limit. Just forward and pass through.
// Use with SENTINEL_UPSTREAM=http://frontend:80 so Host=rch goes direct to Docker, no Traefik loop.
// If UPSTREAM is https://origin..., Host must be origin to avoid Traefik looping rch -> Sentinel -> rch.
// This version handles both: if upstream is frontend:80, keep Host=rch. If upstream is origin, use Host=origin + X-Forwarded-Host=rch.
const http = require('http');
const https = require('https');
const { URL } = require('url');
const UPSTREAM = process.env.SENTINEL_UPSTREAM || 'http://frontend:80';
module.exports = function minimalProxy(req, res, next) {
  try {
    const target = new URL(UPSTREAM);
    const isHttps = target.protocol === 'https:';
    const lib = isHttps ? https : http;
    const isFrontendDirect = target.hostname === 'frontend' || target.hostname.endsWith(':80') || UPSTREAM.includes('frontend:');
    const browserHost = req.headers.host || '';
    // For direct Docker frontend, preserve rch Host so backend knows tenant. For origin via Traefik, use origin Host to avoid loop.
    const upstreamHost = isFrontendDirect ? browserHost : target.host;
    const upstreamPath = (target.pathname.replace(/\/$/, '') + req.url).replace('//','/');
    const headers = { ...req.headers, host: upstreamHost, 'x-forwarded-host': browserHost, 'x-forwarded-proto': 'https', 'x-forwarded-port': '443' };
    delete headers['connection'];
    const upReq = lib.request({ hostname: target.hostname, port: target.port || (isHttps?443:80), path: upstreamPath, method: req.method, headers }, (upRes) => {
      res.writeHead(upRes.statusCode, upRes.headers);
      upRes.pipe(res);
    });
    upReq.on('error', (e) => {
      console.error('[minimal] upstream error', req.method, req.url, e.message);
      if (!res.headersSent) res.writeHead(502, {'content-type':'application/json'});
      res.end(JSON.stringify({error:'minimal_upstream_error', detail:e.message, upstream: UPSTREAM}));
    });
    req.pipe(upReq);
  } catch(e) {
    console.error('[minimal] error', e);
    if (!res.headersSent) res.writeHead(500, {'content-type':'application/json'});
    res.end(JSON.stringify({error:'minimal_error', detail:String(e)}));
  }
};
