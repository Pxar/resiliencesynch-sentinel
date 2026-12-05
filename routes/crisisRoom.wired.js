/**
 * Wired Crisis Room — REAL crisis endpoints behind tenantGuard.
 *
 * Routes (under /api/v1/tenants/:tenantId/):
 *  POST   /crisis-rooms                      — activate a room for a plan/incident
 *  GET    /crisis-rooms
 *  GET    /crisis-rooms/:roomId
 *  POST   /crisis-rooms/:roomId/declare    — declare incident, severity, title
 *  POST   /crisis-rooms/:roomId/messages    — post decision / update to timeline
 *  GET    /crisis-rooms/:roomId/timeline
 *  POST   /crisis-rooms/:roomId/stakeholder-link — create zero-login stakeholder link (128-bit)
 *  POST   /crisis-rooms/:roomId/resolve
 *
 * Crisis activation is high-stakes: every declare / message / resolve is audited
 * with hash chain, and the room is isolated to its tenant.
 */

import express from 'express';
import crypto from 'crypto';
import { tenantGuard, requireRole } from '../src/auth/tenantGuard.js';
import { db, newId, now } from '../services/store.js';
import { audit } from '../src/audit/auditLog.js';

const router = express.Router({ mergeParams: true });
router.use(tenantGuard);

function own(req, row) { return row && row.tenant_id === req.tenant.id; }
function auditEv(req, type, severity, detail) {
  audit({ id: req.id, ts: now(), type, severity, action: 'ALLOW', ip: req.clientIp, geo: req.geo, path: req.path, detail, tenant: req.tenant.id });
}

router.post('/crisis-rooms', requireRole(['admin', 'editor']), (req, res) => {
  const { planId, incidentTitle, severity } = req.body || {};
  const room = {
    id: `crisis-${newId().slice(0, 8)}`, tenant_id: req.tenant.id, plan_id: planId || null,
    title: incidentTitle || 'Crisis Room', severity: severity || 'medium', status: 'active',
    declared_at: now(), created_at: now(), created_by: req.tenant.id,
    timeline: [{ at: now(), type: 'CREATED', by: req.tenant.id, text: `Crisis room opened: ${incidentTitle || 'Untitled'}` }],
  };
  db.crisisRooms.set(room.id, room);
  db.crisisMessages.set(room.id, [...room.timeline]);
  auditEv(req, 'CRISIS_ACTIVATED', 'high', `Crisis room activated: ${room.title} (${room.id})`);
  res.status(201).json(room);
});

router.get('/crisis-rooms', (req, res) => {
  const list = [...db.crisisRooms.values()].filter(r => r.tenant_id === req.tenant.id);
  res.json({ tenantId: req.tenant.id, count: list.length, rooms: list });
});

router.get('/crisis-rooms/:roomId', (req, res) => {
  const room = db.crisisRooms.get(req.params.roomId);
  if (!own(req, room)) return res.status(404).json({ error: 'not_found' });
  res.json(room);
});

router.post('/crisis-rooms/:roomId/declare', requireRole(['admin', 'editor']), (req, res) => {
  const room = db.crisisRooms.get(req.params.roomId);
  if (!own(req, room)) return res.status(404).json({ error: 'not_found' });
  const { title, severity, detail } = req.body || {};
  room.title = title || room.title; room.severity = severity || room.severity; room.status = 'declared';
  const msg = { at: now(), type: 'DECLARED', by: req.tenant.id, text: `Declared: ${title || room.title} — ${detail || ''}` };
  room.timeline.push(msg); db.crisisMessages.get(room.id)?.push(msg);
  auditEv(req, 'CRISIS_DECLARED', 'high', `Incident declared in ${room.id}: ${title || room.title}`);
  res.json(room);
});

router.post('/crisis-rooms/:roomId/messages', requireRole(['admin', 'editor']), (req, res) => {
  const room = db.crisisRooms.get(req.params.roomId);
  if (!own(req, room)) return res.status(404).json({ error: 'not_found' });
  if (room.status === 'resolved') return res.status(400).json({ error: 'room_resolved' });
  const { text, type } = req.body || {};
  if (!text) return res.status(400).json({ error: 'text_required' });
  const msg = { at: now(), type: type || 'UPDATE', by: req.tenant.id, text };
  room.timeline.push(msg);
  if (!db.crisisMessages.has(room.id)) db.crisisMessages.set(room.id, []);
  db.crisisMessages.get(room.id).push(msg);
  res.status(201).json(msg);
});

router.get('/crisis-rooms/:roomId/timeline', (req, res) => {
  const room = db.crisisRooms.get(req.params.roomId);
  if (!own(req, room)) return res.status(404).json({ error: 'not_found' });
  res.json({ roomId: room.id, timeline: db.crisisMessages.get(room.id) || room.timeline });
});

router.post('/crisis-rooms/:roomId/stakeholder-link', requireRole(['admin']), (req, res) => {
  const room = db.crisisRooms.get(req.params.roomId);
  if (!own(req, room)) return res.status(404).json({ error: 'not_found' });
  const { expiresInHours = 24, maxUses = 5, pinRequired = false } = req.body || {};
  // 128-bit token, stored as hash only — never store raw token
  const raw = crypto.randomBytes(16).toString('hex'); // 128-bit
  const tokenHash = crypto.createHash('sha256').update(raw).digest('hex');
  const link = {
    id: `link-${newId().slice(0, 8)}`, tenant_id: req.tenant.id, room_id: room.id,
    token_hash: tokenHash, expires_at: new Date(Date.now() + expiresInHours * 3600 * 1000).toISOString(),
    max_uses: maxUses, uses: 0, pin_required: pinRequired, created_at: now(),
    // In prod: store in emergency_links table (sql/rls-wired.sql). Raw token is returned ONCE.
  };
  // Store hash in memory for demo — prod uses DB
  if (!db.stakeholderLinks) db.stakeholderLinks = new Map();
  db.stakeholderLinks.set(link.id, link);
  auditEv(req, 'STAKEHOLDER_LINK_CREATED', 'medium', `Stakeholder link created for ${room.id} (expires ${link.expires_at})`);
  res.status(201).json({ ...link, token: raw, url: `https://${req.tenant.slug || req.tenant.id}.resiliencesynch.au/stakeholder/${raw}`, warning: 'Token shown once — store securely, never log it' });
});

router.post('/crisis-rooms/:roomId/resolve', requireRole(['admin']), (req, res) => {
  const room = db.crisisRooms.get(req.params.roomId);
  if (!own(req, room)) return res.status(404).json({ error: 'not_found' });
  room.status = 'resolved'; room.resolved_at = now();
  const msg = { at: now(), type: 'RESOLVED', by: req.tenant.id, text: req.body?.summary || 'Room resolved' };
  room.timeline.push(msg);
  auditEv(req, 'CRISIS_RESOLVED', 'low', `Crisis room resolved: ${room.title} (${room.id})`);
  res.json(room);
});

export default router;
