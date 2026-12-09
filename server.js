// Sentinel Lite 1.0 server - minimal Express wrapper.
// No global helmet, no global json/urlencoded, no cookieParser, no WAF, no bot, no anomaly, no geo.
// Those all added latency and duplicated Cloudflare. Body parsing is ONLY for /sentinel/api/*, never for proxied routes.
// Proxied routes are streamed by proxy-lite.js, never buffered.
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { middleware as sentinelMiddleware } from './proxy-lite.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', true);

// Health: fast, no proxy, no audit
app.get('/health', (req, res) => res.json({ ok: true, version: 'sentinel-lite-1.0', time: new Date().toISOString() }));

// Dashboard API body parsing ONLY here. Proxied routes never hit this.
app.use('/sentinel', express.json({ limit: '10kb' }));
app.use('/sentinel', express.urlencoded({ extended: true, limit: '10kb' }));

// SOC static page, if present. Not in proxied path.
app.use(express.static(path.join(__dirname, 'public'), { index: false, maxAge: '1h' }));

// Everything else goes to Lite proxy, streaming.
app.use(sentinelMiddleware);

const PORT = process.env.PORT || 8080;
app.listen(PORT, () => {
  console.log(`Sentinel Lite 1.0 running on :${PORT} - mode=${process.env.SENTINEL_MODE || 'monitor'} - upstream=${process.env.SENTINEL_UPSTREAM || 'http://frontend:80'}`);
});
