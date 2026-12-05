/**
 * Immutable Audit Log — append-only, hash-chained, tamper-evident.
 * Every sensitive action is logged: plan edits, crisis activations, role changes,
 * link generations, exports, BYOK stores, isolates, autofix approvals.
 *
 * Chain: each entry = SHA256(prevHash + canonical JSON). If anyone edits an old
 * entry, verifyAuditChain() fails. In prod, also ship to WORM storage (S3 Object Lock
 * / append-only Postgres) + external SIEM.
 *
 * Required for APRA CPS 230 + ISO 27001.
 */

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(__dirname, '../../data');
const LOG_FILE = path.join(DATA_DIR, 'audit.jsonl');

let chain = [];
let lastHash = 'GENESIS';

function ensureDir() {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {}
}

export function audit(event) {
  ensureDir();
  const entry = {
    seq: chain.length + 1,
    ts: event.ts || new Date().toISOString(),
    prevHash: lastHash,
    type: event.type,
    severity: event.severity,
    action: event.action,
    ip: event.ip,
    geo: event.geo,
    path: event.path,
    detail: event.detail,
    tenant: event.tenant,
    eventId: event.id,
  };
  const canonical = JSON.stringify(entry);
  const hash = crypto.createHash('sha256').update(lastHash + canonical).digest('hex');
  entry.hash = hash;
  lastHash = hash;
  chain.push(entry);
  if (chain.length > 5000) chain = chain.slice(-5000);
  try { fs.appendFileSync(LOG_FILE, JSON.stringify(entry) + '\n'); } catch {}
  return entry;
}

export function getAudit(limit = 100) {
  return chain.slice(-limit).reverse();
}

export function verifyAuditChain() {
  let prev = 'GENESIS';
  for (const e of chain) {
    const { hash, ...rest } = e;
    const canonical = JSON.stringify(rest);
    const expected = crypto.createHash('sha256').update(prev + canonical).digest('hex');
    if (expected !== hash) return { ok: false, brokenAt: e.seq };
    prev = hash;
  }
  return { ok: true, entries: chain.length, lastHash: prev };
}
