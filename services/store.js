/**
 * Shared store for wired routes — in-memory with Postgres-ready shape.
 *
 * In production, replace these Maps with Postgres tables (see sql/rls-wired.sql).
 * Every row has tenant_id. Every service function filters by tenant_id.
 * This is the same shape as RLS: if app code forgets the filter, RLS still denies.
 *
 * Tables covered: plans, assessments, crisis_rooms, crisis_messages, evidence,
 * incidents, drills, board_reports, dependencies
 */

import { randomUUID } from 'crypto';

export const db = {
  plans: new Map(), // id -> plan
  assessments: new Map(), // planId -> assessment
  crisisRooms: new Map(), // id -> room
  crisisMessages: new Map(), // roomId -> [messages]
  evidence: new Map(), // id -> evidence
  incidents: new Map(),
  drills: new Map(),
  boardReports: new Map(),
  dependencies: new Map(), // id -> { tenant_id, system, process, criticality }
  audit: [], // mirrored to auditLog.js
};

export function newId() { return randomUUID(); }
export function now() { return new Date().toISOString(); }

// Seed one realistic plan for demo tenant rch — so wired routes are not empty on first load
export function seedWired() {
  if (db.plans.size) return;
  const planId = 'plan-rch-001';
  db.plans.set(planId, {
    id: planId, tenant_id: 'rch', title: 'RCH — Tertiary Hospital Continuity Plan', status: 'active', version: 3,
    created_at: now(), updated_at: now(),
    summary: 'Covers ED, ICU, theatres, pathology, imaging, EMR, PAS, pharmacy, power, HVAC.',
    sections: ['Governance', 'BIA', 'Risk', 'Incident Response', 'Recovery', 'Comms', 'Testing'],
    maturity: { un: 3.2, iso22301: 3.4, icorOrca: 3.1, cisc: 3.0 },
    dependencies: ['EMR', 'PAS', 'Pathology LIS', 'Imaging PACS', 'Pharmacy', 'Power', 'Network'],
  });
  db.evidence.set('ev-rch-001', { id: 'ev-rch-001', tenant_id: 'rch', plan_id: planId, filename: 'BIA-2026.pdf', mime: 'application/pdf', scanned: true, size: 184200, created_at: now(), storage_key: 'rch/evidence/BIA-2026.pdf' });
  db.dependencies.set('dep-emr', { id: 'dep-emr', tenant_id: 'rch', system: 'EMR', process: 'Emergency Department Triage', criticality: 'critical', rto: '15m', rpo: '0' });
  db.dependencies.set('dep-pas', { id: 'dep-pas', tenant_id: 'rch', system: 'PAS', process: 'Patient Admission', criticality: 'high', rto: '1h', rpo: '15m' });
}
seedWired();
