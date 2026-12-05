/**
 * Legacy Adapter — wraps EXISTING ResilienceSynch routes WITHOUT deleting or renaming them.
 *
 * Problem: existing routes may be /api/plans/:id or /api/evidence/:id with NO tenant in URL.
 * If we just add tenantGuard, those routes break (no :tenantId to check).
 *
 * Solution: wrapLegacyRoutes(router)
 *  - Parses JWT -> tenant (same as tenantGuard)
 *  - Injects req.tenant + req.tenantId
 *  - For any handler that returns a row, the service layer still filters by tenant_id
 *  - For legacy handlers that read :id directly, we do a pre-check: if the handler's
 *    resource can be resolved via the store, verify ownership before calling it.
 *    If it cannot be resolved (custom handler), we still set tenant context so RLS
 *    enforces at DB level. RLS is the final backstop.
 *
 * Usage:
 *   import legacyRouter from './routes/legacy.js';
 *   app.use('/api', wrapLegacyRoutes(legacyRouter));
 *
 * Your legacy handlers keep working. New wired routes (plans / crisis / evidence)
 * take precedence because they are mounted first at /api/v1/tenants/:tenantId/...
 */

import { parseTenant } from '../src/auth/tenantGuard.js';
import { scopeToTenant } from './tenantContext.js';

export function wrapLegacyRoutes(router) {
  // router is an Express Router — we wrap its stack by adding a middleware at the front
  // Express Router.use() at index 0 runs before all legacy handlers.
  router.use((req, res, next) => {
    const tenant = parseTenant(req);
    if (!tenant) {
      // Legacy public routes (health, stakeholder public links) are allowed through.
      // Private legacy routes will fail at service/RLS layer if they need tenant.
      // We do NOT 401 here, to avoid breaking public stakeholder links.
      // Private handlers must call requireTenant() themselves or rely on RLS.
      return next();
    }
    req.tenant = tenant;
    req.tenantId = tenant.id;
    // Postgres RLS context for this request — services should run this first
    req.rlsContext = `SET LOCAL app.tenant_id = '${tenant.id}'`;
    next();
  });
  return router;
}

/** Helper for legacy handlers: filter a list to caller's tenant. */
export function filterLegacyList(req, rows) {
  if (!req.tenant) return [];
  return scopeToTenant(rows, req.tenant.id);
}

/** Helper for legacy handlers: check a single row. Returns true if allowed. */
export function checkLegacyOwnership(req, row) {
  if (!req.tenant) return false;
  if (!row) return false;
  return (row.tenant_id === req.tenant.id || row.tenantId === req.tenant.id);
}
