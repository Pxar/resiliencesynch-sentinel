/**
 * server.wired.js — EXAMPLE of the existing ResilienceSynch app AFTER wiring.
 *
 * Copy the pattern into your real server.js / app.js. Do NOT copy this file
 * over your app blindly — it is a wiring example with the same order + imports.
 *
 * Order:
 *  1. mountSentinel(app) — front door, before anything else
 *  2. /api/v1/tenants/:tenantId — wired real routes (plan / crisis / evidence)
 *  3. /api/* legacy — wrapped, not deleted
 *  4. Sentinel security APIs (/api/v1/security/*) — SOC dashboard + intel + audit
 *  5. SPA fallback
 */

import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { mountSentinel } from './integration/sentinelMount.js';
import { wiredRoutes } from './integration/wiredRoutes.js';
import { wrapLegacyRoutes } from './integration/legacyAdapter.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 8080;

// 1. Front door
mountSentinel(app);

// 2. Wired real routes — plan, crisis room, evidence behind tenantGuard
app.use('/api/v1/tenants/:tenantId', wiredRoutes);

// 3. Legacy routes — YOUR existing app. Replace the line below with your real import.
//    Example: import legacyRouter from './routes/legacy.js';
//    The wrapper adds tenant context + RLS, but does not rename or delete handlers.
const legacyRouter = express.Router();
legacyRouter.get('/health', (req, res) => res.json({ status: 'ok', wired: true }));
legacyRouter.get('/legacy-plans/:id', (req, res) => {
  // This is an example legacy handler — in your app, this is your existing handler.
  // It now runs behind Sentinel WAF + bot + rate + anomaly, with req.tenant set.
  res.json({ legacy: true, id: req.params.id, tenant: req.tenant?.id || null, note: 'Legacy route still works, now protected. Migrate to /api/v1/tenants/:tenantId/plans/:planId when ready.' });
});
app.use('/api', wrapLegacyRoutes(legacyRouter));

// 4. Sentinel security APIs — re-use from server.js if you already run Sentinel standalone
//    If you run Sentinel as a separate service, skip this section and point the dashboard
//    at the Sentinel service URL. If you run one combined service, mount them here:
//    import { mountSecurityApis } from './integration/securityApis.js'; mountSecurityApis(app);

app.get('/api/v1/health', (req, res) => res.json({ status: 'protected', wired: true, mode: process.env.SENTINEL_MODE || 'enforce' }));

// 5. SPA fallback
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => {
  if (req.path.startsWith('/api')) return res.status(404).json({ error: 'not_found' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => console.log(`🛡️  ResilienceSynch (wired) on :${PORT} — Sentinel front door + wired plan/crisis/evidence + legacy wrapped`));
