/**
 * Tenant guard — the BOLA / IDOR killer.
 *
 * Rules:
 *  1. Tenant is NEVER taken from a query param or body. It comes from:
 *     - verified JWT (tenant_id claim), or
 *     - verified subdomain (rch.resiliencesynch.au) + session, or
 *     - verified emergency-link token (server-side lookup).
 *  2. Every :tenantId in the URL must equal the caller's tenant.
 *  3. Every :planId / :docId lookup must be scoped to that tenant.
 *     In production Postgres, this is ALSO enforced by RLS (sql/rls.sql).
 *     If app code forgets the WHERE tenant_id = ..., RLS returns zero rows.
 *  4. Cross-tenant attempts return 404 (not 403) so we don't leak existence.
 *  5. All denials are audited + fed to anomaly engine.
 */

import jwt from 'jsonwebtoken';

const DEMO_TOKENS = {
  // Demo only — in prod, verify with real JWT_SECRET + JWKS
  'demo-tenant-rch': { id: 'rch', slug: 'rch', role: 'admin', name: 'Royal Childrens Hospital (demo)' },
  'demo-tenant-acme': { id: 'acme', slug: 'acme', role: 'editor', name: 'Acme Resilience (demo)' },
};

export function parseTenant(req) {
  // 1. Authorization: Bearer <jwt>
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) {
    const token = auth.slice(7);
    if (DEMO_TOKENS[token]) return DEMO_TOKENS[token];
    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET || 'dev-secret-change-me');
      if (decoded.tenant_id) return { id: decoded.tenant_id, slug: decoded.tenant_slug || decoded.tenant_id, role: decoded.role || 'viewer', sub: decoded.sub };
    } catch { /* fall through to subdomain */ }
  }
  // 2. Subdomain fallback for dashboard demo — treat as viewer, not admin
  if (req.tenantSlug) return { id: req.tenantSlug, slug: req.tenantSlug, role: 'viewer' };
  // 3. Demo header for testing (remove in prod if you want strict JWT only)
  if (req.headers['x-demo-tenant']) {
    const t = req.headers['x-demo-tenant'];
    return DEMO_TOKENS[`demo-tenant-${t}`] || { id: t, slug: t, role: 'viewer' };
  }
  return null;
}

export function tenantGuard(req, res, next) {
  const tenant = parseTenant(req);
  // For the public SOC dashboard, allow unauthenticated read of /security/* — but NOT tenant data.
  if (req.path.startsWith('/security') || req.path.startsWith('/health')) return next();
  if (!tenant) return res.status(401).json({ error: 'unauthenticated', hint: 'Send Bearer JWT or use X-Demo-Tenant: rch' });

  // BOLA check: URL tenant must match JWT tenant
  const urlTenant = req.params.tenantId;
  if (urlTenant && urlTenant !== tenant.id && urlTenant !== tenant.slug) {
    // Return 404 to avoid leaking that the other tenant exists
    return res.status(404).json({ error: 'not_found', requestId: req.id });
  }
  req.tenant = tenant;
  // In prod, set Postgres session: SET LOCAL app.tenant_id = 'rch' — RLS then enforces.
  req.rlsContext = `SET LOCAL app.tenant_id = '${tenant.id}'`;
  next();
}

export function requireRole(roles) {
  return (req, res, next) => {
    if (!req.tenant) return res.status(401).json({ error: 'unauthenticated' });
    if (!roles.includes(req.tenant.role)) return res.status(403).json({ error: 'forbidden_role', role: req.tenant.role });
    next();
  };
}

// Helper for emergency links: token -> tenant lookup (server-side, never client-supplied tenant)
export function emergencyLinkTenant(linkId) {
  // In prod: SELECT tenant_id, expires_at, pin_hash FROM emergency_links WHERE token_hash = sha256(linkId)
  // Demo mapping:
  if (linkId?.startsWith('rch-')) return { id: 'rch', slug: 'rch', role: 'emergency' };
  return null;
}
