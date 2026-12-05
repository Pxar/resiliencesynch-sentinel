-- ResilienceSynch Sentinel — RLS for WIRED routes (extends sql/rls.sql)
-- Apply AFTER sql/rls.sql: psql $DATABASE_URL -f sql/rls.sql -f sql/rls-wired.sql
-- Covers: plans, assessments, crisis_rooms, crisis_messages, evidence, incidents, drills, board_reports, dependencies, stakeholder_links

CREATE TABLE IF NOT EXISTS assessments (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL, plan_id UUID NOT NULL REFERENCES plans(id) ON DELETE CASCADE, answers JSONB, score JSONB, updated_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS crisis_rooms (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL, plan_id UUID REFERENCES plans(id), title TEXT, severity TEXT, status TEXT DEFAULT 'active', declared_at TIMESTAMPTZ, resolved_at TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS crisis_messages (id BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, room_id UUID NOT NULL REFERENCES crisis_rooms(id) ON DELETE CASCADE, type TEXT, by_user TEXT, text TEXT, at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS incidents (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL, plan_id UUID REFERENCES plans(id), title TEXT, severity TEXT, status TEXT, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS drills (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL, plan_id UUID REFERENCES plans(id), title TEXT, type TEXT, scheduled_at TIMESTAMPTZ, status TEXT, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS board_reports (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL, title TEXT, content JSONB, period TEXT, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS dependencies (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL, plan_id UUID REFERENCES plans(id), system TEXT, process TEXT, criticality TEXT, rto TEXT, rpo TEXT, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS stakeholder_links (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT NOT NULL, room_id UUID REFERENCES crisis_rooms(id), token_hash TEXT UNIQUE NOT NULL, pin_hash TEXT, expires_at TIMESTAMPTZ NOT NULL, max_uses INT DEFAULT 5, uses INT DEFAULT 0, created_at TIMESTAMPTZ DEFAULT now());

-- Enable RLS on all wired tables
ALTER TABLE assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE crisis_rooms ENABLE ROW LEVEL SECURITY;
ALTER TABLE crisis_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE drills ENABLE ROW LEVEL SECURITY;
ALTER TABLE board_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE dependencies ENABLE ROW LEVEL SECURITY;
ALTER TABLE stakeholder_links ENABLE ROW LEVEL SECURITY;

-- One policy pattern for all: tenant_id must equal session tenant
DROP POLICY IF EXISTS tenant_isolation ON assessments;
CREATE POLICY tenant_isolation ON assessments USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS tenant_isolation ON crisis_rooms;
CREATE POLICY tenant_isolation ON crisis_rooms USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS tenant_isolation ON crisis_messages;
CREATE POLICY tenant_isolation ON crisis_messages USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS tenant_isolation ON incidents;
CREATE POLICY tenant_isolation ON incidents USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS tenant_isolation ON drills;
CREATE POLICY tenant_isolation ON drills USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS tenant_isolation ON board_reports;
CREATE POLICY tenant_isolation ON board_reports USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS tenant_isolation ON dependencies;
CREATE POLICY tenant_isolation ON dependencies USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS tenant_isolation ON stakeholder_links;
CREATE POLICY tenant_isolation ON stakeholder_links USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE assessments FORCE ROW LEVEL SECURITY;
ALTER TABLE crisis_rooms FORCE ROW LEVEL SECURITY;
ALTER TABLE crisis_messages FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
ALTER TABLE drills FORCE ROW LEVEL SECURITY;
ALTER TABLE board_reports FORCE ROW LEVEL SECURITY;
ALTER TABLE dependencies FORCE ROW LEVEL SECURITY;
ALTER TABLE stakeholder_links FORCE ROW LEVEL SECURITY;

CREATE INDEX IF NOT EXISTS idx_assessments_tenant_plan ON assessments(tenant_id, plan_id);
CREATE INDEX IF NOT EXISTS idx_crisis_tenant ON crisis_rooms(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_crisis_msg_room ON crisis_messages(room_id, at);
CREATE INDEX IF NOT EXISTS idx_evidence_tenant_plan ON evidence(tenant_id, plan_id);
CREATE INDEX IF NOT EXISTS idx_deps_tenant_plan ON dependencies(tenant_id, plan_id);
CREATE INDEX IF NOT EXISTS idx_links_token_hash ON stakeholder_links(token_hash);

-- Test:
-- SET app.tenant_id = 'rch'; SELECT * FROM crisis_rooms; -- only rch
-- SET app.tenant_id = 'acme'; SELECT * FROM crisis_rooms; -- only acme, never rch
-- SET app.tenant_id = ''; SELECT * FROM crisis_rooms; -- zero rows
