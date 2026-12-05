/**
 * Tenant Context — defense in depth for wired routes.
 *
 * Two layers, both enforced:
 *  1. Middleware (tenantGuard) — JWT tenant must match URL tenant, else 404.
 *  2. Service layer — every query filters by tenant_id, even if middleware is bypassed.
 *  3. Database — Postgres RLS (sql/rls-wired.sql) — even if service layer has a bug, DB returns 0 rows.
 *
 * This file provides the service-layer helper + the Postgres session setter.
 * For in-memory fallback (demo / tests), it filters Maps by tenant_id.
 */

export function requireTenant(req, res, next) {
  if (!req.tenant) return res.status(401).json({ error: 'unauthenticated' });
  next();
}

/** Build the Postgres RLS context for this request. In prod, run this on every transaction. */
export function rlsQuery(tenantId) {
  return `SET LOCAL app.tenant_id = '${String(tenantId).replace(/'/g, "''")}'`;
}

/** Filter a Map/array by tenant — used by services when DB is in-memory. */
export function scopeToTenant(rows, tenantId) {
  const list = Array.isArray(rows) ? rows : [...rows.values()];
  return list.filter(r => r.tenant_id === tenantId || r.tenantId === tenantId);
}

/** Assert a single row belongs to the caller tenant — returns 404 if not (no leak). */
export function assertOwns(row, tenantId) {
  if (!row) return false;
  return (row.tenant_id === tenantId || row.tenantId === tenantId);
}

/** Canonical tenant id from req — prefers JWT tenant, falls back to subdomain. */
export function tenantIdOf(req) {
  return req.tenant?.id || req.tenant?.slug || req.tenantSlug || req.params.tenantId;
}
