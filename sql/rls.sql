-- ResilienceSynch Sentinel — Postgres Row-Level Security (RLS)
-- Apply to your Coolify managed Postgres: psql $DATABASE_URL -f sql/rls.sql
-- Principle: even if app code forgets WHERE tenant_id = ..., RLS returns zero rows.
-- Every table that holds tenant data MUST have tenant_id + RLS enabled.

-- 1. Enable RLS on core tables (create tables if you are bootstrapping fresh)
CREATE TABLE IF NOT EXISTS tenants (id TEXT PRIMARY KEY, slug TEXT UNIQUE, name TEXT, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS plans (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL REFERENCES tenants(id), title TEXT, content JSONB, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS evidence (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL REFERENCES tenants(id), filename TEXT, storage_key TEXT, scanned BOOLEAN DEFAULT false, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS emergency_links (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL REFERENCES tenants(id), token_hash TEXT UNIQUE NOT NULL, pin_hash TEXT, expires_at TIMESTAMPTZ NOT NULL, max_uses INT DEFAULT 1, uses INT DEFAULT 0, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS audit_log (id BIGSERIAL PRIMARY KEY, tenant_id TEXT, seq BIGINT, ts TIMESTAMPTZ, type TEXT, severity TEXT, action TEXT, ip INET, detail TEXT, prev_hash TEXT, hash TEXT);

-- 2. Session variable set by Sentinel on every request:
--    SET LOCAL app.tenant_id = 'rch';
--    (Sentinel does this in tenantGuard via req.rlsContext)

-- 3. RLS policies — deny by default, allow only own tenant
ALTER TABLE plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE emergency_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON plans;
CREATE POLICY tenant_isolation ON plans
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON evidence;
CREATE POLICY tenant_isolation ON evidence
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON emergency_links;
CREATE POLICY tenant_isolation ON emergency_links
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Audit: tenant can read own rows; service role (no tenant set) can write
DROP POLICY IF EXISTS tenant_audit_read ON audit_log;
CREATE POLICY tenant_audit_read ON audit_log FOR SELECT
  USING (tenant_id = current_setting('app.tenant_id', true) OR current_setting('app.tenant_id', true) = '');

-- 4. Force RLS even for table owners
ALTER TABLE plans FORCE ROW LEVEL SECURITY;
ALTER TABLE evidence FORCE ROW LEVEL SECURITY;
ALTER TABLE emergency_links FORCE ROW LEVEL SECURITY;

-- 5. Indexes for tenant-scoped queries
CREATE INDEX IF NOT EXISTS idx_plans_tenant ON plans(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_evidence_tenant ON evidence(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_links_token ON emergency_links(token_hash);

-- 6. Test: as tenant rch, you should NOT see acme rows
--    SET app.tenant_id = 'rch'; SELECT * FROM plans; -- only rch
--    SET app.tenant_id = 'acme'; SELECT * FROM plans; -- only acme
--    SET app.tenant_id = ''; SELECT * FROM plans; -- zero rows (deny by default)
