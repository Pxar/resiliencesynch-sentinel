/**
 * Sentinel Mount — how to wire Sentinel into the EXISTING ResilienceSynch app.
 *
 * Order matters. This must run BEFORE any existing route is registered.
 *
 *   import express from 'express';
 *   import { mountSentinel } from './integration/sentinelMount.js';
 *   import { wiredRoutes } from './integration/wiredRoutes.js';
 *   import { wrapLegacyRoutes } from './integration/legacyAdapter.js';
 *   import existingRoutes from './your-existing-routes.js'; // your current app
 *
 *   const app = express();
 *   mountSentinel(app);          // 1. Front door: WAF + bot + rate + anomaly + audit
 *   app.use('/api/v1', wiredRoutes); // 2. Real plan / crisis / evidence behind tenantGuard
 *   app.use('/api', wrapLegacyRoutes(existingRoutes)); // 3. Legacy routes wrapped, not deleted
 *
 * Additive only: no existing handler is deleted or renamed. Legacy routes keep
 * their URLs. Sentinel adds protection in front of them.
 */

import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import express from 'express';
import { randomUUID } from 'crypto';
import { wafInspect } from '../src/edge/waf.js';
import { botScore } from '../src/edge/botDetector.js';
import { rateLimitCheck } from '../src/edge/rateLimiter.js';
import { anomalyScore, recordBehaviour } from '../src/ai/anomaly.js';
import { geoLookup } from '../src/map/geo.js';
import { audit } from '../src/audit/auditLog.js';
import { notifyAdmin } from '../src/notify/notifier.js';

export const wiredStore = {
  baselines: new Map(),
  isolatedIPs: new Set(),
};

export function mountSentinel(app, opts = {}) {
  const MODE = opts.mode || process.env.SENTINEL_MODE || 'enforce';

  // Hardening headers — same as Sentinel standalone, no external CDN
  app.use(helmet({
    contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'", 'https://unpkg.com'], styleSrc: ["'self'", "'unsafe-inline'", 'https://unpkg.com'], imgSrc: ["'self'", 'data:', 'https://*.tile.openstreetmap.org', 'https://*.basemaps.cartocdn.com', 'https://server.arcgisonline.com'], connectSrc: ["'self'"] , frameAncestors: ["'none'"], baseUri: ["'self'"], formAction: ["'self'"] } },
    hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
    frameguard: { action: 'deny' },
    referrerPolicy: { policy: 'no-referrer' },
  }));
  app.use(cors({ origin: (o, cb) => cb(null, true), credentials: true }));
  app.use(express.json({ limit: '10mb' }));
  app.use(express.urlencoded({ extended: true }));
  app.use(cookieParser());

  // Fingerprint + Geo — runs before everything else
  app.use((req, res, next) => {
    req.id = randomUUID();
    req.start = Date.now();
    const ip = (req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']?.split(',')[0] || req.ip || '127.0.0.1').trim();
    req.clientIp = ip;
    req.geo = geoLookup(ip);
    const host = (req.headers.host || '').toLowerCase();
    req.tenantSlug = host.includes('resiliencesynch.au') && host.split('.')[0] !== 'www' && host.split('.')[0] !== 'resiliencesynch' ? host.split('.')[0] : null;
    next();
  });

  // Front-door pipeline for /api/* and /gateway/*
  app.use(['/api', '/gateway'], (req, res, next) => {
    const ip = req.clientIp;
    if (wiredStore.isolatedIPs.has(ip)) {
      audit({ id: req.id, ts: new Date().toISOString(), type: 'ISOLATED_IP', severity: 'high', action: 'BLOCK', ip, geo: req.geo, path: req.path, detail: 'Isolated IP dropped at door' });
      return res.status(403).json({ error: 'isolated', requestId: req.id });
    }
    const waf = wafInspect(req);
    if (waf.block) {
      audit({ id: req.id, ts: new Date().toISOString(), type: waf.rule, severity: waf.severity, action: MODE === 'enforce' ? 'BLOCK' : 'LOG', ip, geo: req.geo, path: req.path, detail: waf.detail });
      if (MODE === 'enforce') return res.status(403).json({ error: 'blocked_by_waf', rule: waf.rule, requestId: req.id });
    }
    const bot = botScore(req);
    if (bot.score >= 85) {
      if (MODE === 'enforce') return res.status(403).json({ error: 'bot_blocked', requestId: req.id });
    } else if (bot.score >= 55) {
      res.setHeader('X-Sentinel-Challenge', '1');
    }
    const rl = rateLimitCheck(req);
    if (!rl.allowed) return res.status(429).json({ error: 'rate_limited', retryAfter: rl.retryAfter, requestId: req.id });

    const anomaly = anomalyScore(req, wiredStore.baselines);
    recordBehaviour(req, wiredStore.baselines);
    if (anomaly.score >= 80 && MODE === 'enforce') {
      wiredStore.isolatedIPs.add(ip);
      setTimeout(() => wiredStore.isolatedIPs.delete(ip), 15 * 60 * 1000);
      const ev = { id: req.id, ts: new Date().toISOString(), type: 'BEHAVIOUR_ANOMALY', severity: 'high', action: 'ISOLATE', ip, geo: req.geo, path: req.path, detail: `Anomaly ${anomaly.score}: ${anomaly.reasons.join(', ')}` };
      audit(ev);
      notifyAdmin(ev).catch(() => {});
      return res.status(403).json({ error: 'isolated_anomaly', requestId: req.id });
    }
    next();
  });

  return { mode: MODE };
}
