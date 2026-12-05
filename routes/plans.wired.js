/**
 * Wired Plans — REAL plan endpoints behind tenantGuard.
 * Replaces the demo GET /api/v1/tenants/:tenantId/plans/:planId in server.js
 *
 * Routes (all under /api/v1/tenants/:tenantId/):
 *  GET    /plans
 *  POST   /plans
 *  GET    /plans/:planId
 *  PUT    /plans/:planId
 *  DELETE /plans/:planId
 *  POST   /plans/:planId/activate
 *  GET    /plans/:planId/assessment   — 36-item assessment
 *  POST   /plans/:planId/assessment
 *  GET    /plans/:planId/dependencies — systems-process dependency map
 *  POST   /plans/:planId/dependencies
 *
 * Every handler:
 *  - tenantGuard already ran (JWT tenant == URL tenant, else 404)
 *  - service filters by tenant_id again (defense in depth)
 *  - audit logs create/update/delete/activate
 *  - returns 404 for cross-tenant or missing (no leak)
 */

import express from 'express';
import { tenantGuard, requireRole } from '../src/auth/tenantGuard.js';
import { db, newId, now } from '../services/store.js';
import { ASSESSMENT_ITEMS, scoreAssessment } from '../services/assessment.js';
import { audit } from '../src/audit/auditLog.js';

const router = express.Router({ mergeParams: true });
router.use(tenantGuard);

function own(req, row) { return row && row.tenant_id === req.tenant.id; }
function auditEv(req, type, detail) {
  audit({ id: req.id, ts: now(), type, severity: 'low', action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail, tenant: req.tenant.id });
}

router.get('/plans', (req, res) => {
  const list = [...db.plans.values()].filter(p => p.tenant_id === req.tenant.id);
  res.json({ tenantId: req.tenant.id, count: list.length, plans: list });
});

router.post('/plans', requireRole(['admin', 'editor']), (req, res) => {
  const { title, summary, sections } = req.body || {};
  if (!title) return res.status(400).json({ error: 'title_required' });
  const plan = { id: `plan-${newId().slice(0, 8)}`, tenant_id: req.tenant.id, title, summary: summary || '', sections: sections || [], status: 'draft', version: 1, created_at: now(), updated_at: now() };
  db.plans.set(plan.id, plan);
  auditEv(req, 'PLAN_CREATED', `Plan created: ${title} (${plan.id})`);
  res.status(201).json(plan);
});

router.get('/plans/:planId', (req, res) => {
  const plan = db.plans.get(req.params.planId);
  if (!own(req, plan)) return res.status(404).json({ error: 'not_found' });
  res.json(plan);
});

router.put('/plans/:planId', requireRole(['admin', 'editor']), (req, res) => {
  const plan = db.plans.get(req.params.planId);
  if (!own(req, plan)) return res.status(404).json({ error: 'not_found' });
  const updated = { ...plan, ...req.body, id: plan.id, tenant_id: plan.tenant_id, version: plan.version + 1, updated_at: now() };
  db.plans.set(plan.id, updated);
  auditEv(req, 'PLAN_UPDATED', `Plan updated: ${plan.title} v${updated.version}`);
  res.json(updated);
});

router.delete('/plans/:planId', requireRole(['admin']), (req, res) => {
  const plan = db.plans.get(req.params.planId);
  if (!own(req, plan)) return res.status(404).json({ error: 'not_found' });
  db.plans.delete(plan.id);
  auditEv(req, 'PLAN_DELETED', `Plan deleted: ${plan.title}`);
  res.json({ ok: true, deleted: plan.id });
});

router.post('/plans/:planId/activate', requireRole(['admin', 'editor']), (req, res) => {
  const plan = db.plans.get(req.params.planId);
  if (!own(req, plan)) return res.status(404).json({ error: 'not_found' });
  plan.status = 'active'; plan.updated_at = now();
  auditEv(req, 'PLAN_ACTIVATED', `Plan activated: ${plan.title}`);
  res.json(plan);
});

// 36-item assessment
router.get('/plans/:planId/assessment', (req, res) => {
  const plan = db.plans.get(req.params.planId);
  if (!own(req, plan)) return res.status(404).json({ error: 'not_found' });
  const saved = db.assessments.get(plan.id);
  res.json({ planId: plan.id, items: ASSESSMENT_ITEMS, answers: saved?.answers || {}, score: saved ? scoreAssessment(saved.answers) : null, updated_at: saved?.updated_at || null });
});

router.post('/plans/:planId/assessment', requireRole(['admin', 'editor']), (req, res) => {
  const plan = db.plans.get(req.params.planId);
  if (!own(req, plan)) return res.status(404).json({ error: 'not_found' });
  const answers = req.body?.answers || {};
  // Validate 1-5
  for (const [k, v] of Object.entries(answers)) if (v < 1 || v > 5) return res.status(400).json({ error: `invalid_score_${k}` });
  const score = scoreAssessment(answers);
  db.assessments.set(plan.id, { plan_id: plan.id, tenant_id: req.tenant.id, answers, score, updated_at: now() });
  auditEv(req, 'ASSESSMENT_SAVED', `Assessment saved for ${plan.title}: ${score.overall}/5 (${score.level})`);
  res.json({ planId: plan.id, score, answers });
});

// Dependencies — systems-process map
router.get('/plans/:planId/dependencies', (req, res) => {
  const plan = db.plans.get(req.params.planId);
  if (!own(req, plan)) return res.status(404).json({ error: 'not_found' });
  const deps = [...db.dependencies.values()].filter(d => d.tenant_id === req.tenant.id);
  res.json({ planId: plan.id, count: deps.length, dependencies: deps });
});

router.post('/plans/:planId/dependencies', requireRole(['admin', 'editor']), (req, res) => {
  const plan = db.plans.get(req.params.planId);
  if (!own(req, plan)) return res.status(404).json({ error: 'not_found' });
  const { system, process, criticality, rto, rpo } = req.body || {};
  if (!system || !process) return res.status(400).json({ error: 'system_and_process_required' });
  const dep = { id: `dep-${newId().slice(0, 8)}`, tenant_id: req.tenant.id, plan_id: plan.id, system, process, criticality: criticality || 'medium', rto: rto || '', rpo: rpo || '', created_at: now() };
  db.dependencies.set(dep.id, dep);
  res.status(201).json(dep);
});

export default router;
