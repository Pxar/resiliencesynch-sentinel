/**
 * Rate limiting — token-bucket per IP + per user + per endpoint.
 * Special: auth, password-reset, emergency PIN have strict buckets + exponential backoff.
 * Production: use Redis. Here: in-memory with periodic sweep (solo-operator friendly).
 */

const buckets = new Map(); // key -> { tokens, last }
const PIN = new Map(); // linkId -> { fails, lockedUntil, lastFail }

function bucket(key, capacity, refillPerSec) {
  const now = Date.now() / 1000;
  let b = buckets.get(key);
  if (!b) { b = { tokens: capacity, last: now }; buckets.set(key, b); }
  const elapsed = now - b.last;
  b.tokens = Math.min(capacity, b.tokens + elapsed * refillPerSec);
  b.last = now;
  if (b.tokens < 1) return { allowed: false, retryAfter: Math.ceil((1 - b.tokens) / refillPerSec) };
  b.tokens -= 1;
  return { allowed: true };
}

export function rateLimitCheck(req) {
  const ip = req.clientIp;
  const path = req.path || '';
  // Global per-IP
  let r = bucket(`ip:${ip}`, 300, 5); // 300 burst, 5/sec sustained
  if (!r.allowed) return { allowed: false, retryAfter: r.retryAfter, reason: 'global per-IP' };
  // Auth — strict
  if (path.includes('/auth/login') || path.includes('/auth/reset')) {
    r = bucket(`auth:${ip}`, 10, 0.08); // 10 burst, ~5/min
    if (!r.allowed) return { allowed: false, retryAfter: r.retryAfter, reason: 'auth endpoint' };
  }
  // Emergency / public links — strictest
  if (path.includes('/emergency') || path.includes('/stakeholder')) {
    r = bucket(`public:${ip}`, 20, 0.3);
    if (!r.allowed) return { allowed: false, retryAfter: r.retryAfter, reason: 'public/emergency link' };
  }
  // AI gateway — expensive, per-user
  if (path.includes('/ai/')) {
    const user = req.headers['x-user-id'] || ip;
    r = bucket(`ai:${user}`, 30, 0.5);
    if (!r.allowed) return { allowed: false, retryAfter: r.retryAfter, reason: 'AI gateway' };
  }
  return { allowed: true };
}

/**
 * PIN attempts — exponential backoff, lock after 5 fails.
 * check: store is the main store, linkId is the emergency link, isCorrect is boolean.
 */
export function pinAttemptCheck(store, linkId, isCorrect) {
  const now = Date.now();
  let rec = store.pinAttempts.get(linkId);
  if (!rec) { rec = { fails: 0, lockedUntil: 0 }; store.pinAttempts.set(linkId, rec); }
  if (now < rec.lockedUntil) {
    return { allowed: false, ok: false, fails: rec.fails, retryAfter: Math.ceil((rec.lockedUntil - now) / 1000), reason: `locked after ${rec.fails} fails` };
  }
  if (isCorrect) { rec.fails = 0; rec.lockedUntil = 0; return { allowed: true, ok: true, fails: 0 }; }
  rec.fails += 1;
  if (rec.fails >= 5) {
    // Exponential: 1m, 5m, 15m, 60m
    const backoff = [60, 300, 900, 3600][Math.min(rec.fails - 5, 3)] * 1000;
    rec.lockedUntil = now + backoff;
    return { allowed: false, ok: false, fails: rec.fails, retryAfter: Math.ceil(backoff / 1000), reason: `locked after ${rec.fails} fails` };
  }
  // Small delay grows with fails
  const delay = Math.min(2 ** rec.fails, 16);
  return { allowed: true, ok: false, fails: rec.fails, retryAfter: delay, reason: 'invalid PIN' };
}

setInterval(() => {
  // Sweep stale buckets every 5 min
  const now = Date.now() / 1000;
  for (const [k, b] of buckets) if (now - b.last > 3600) buckets.delete(k);
}, 5 * 60 * 1000).unref?.();
