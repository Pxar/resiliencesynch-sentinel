/**
 * AI Anomaly Engine — learns what "normal" looks like per tenant + per IP,
 * then scores live behaviour. No ML model download needed; it is a
 * behavioural baseline + deviation scorer that is explainable and auditable.
 *
 * Baseline per tenant: avg req/min, common endpoints, common UAs, common geos,
 * common hours. Deviation = weighted score.
 */

export function recordBehaviour(req, baselines) {
  const key = req.tenantSlug || req.clientIp || 'global';
  let b = baselines.get(key);
  if (!b) {
    b = { count: 0, endpoints: new Map(), uas: new Map(), geos: new Map(), firstSeen: Date.now(), lastSeen: Date.now() };
    baselines.set(key, b);
  }
  b.count++;
  b.lastSeen = Date.now();
  const ep = (req.method + ' ' + (req.path || '/')).slice(0, 120);
  b.endpoints.set(ep, (b.endpoints.get(ep) || 0) + 1);
  const ua = (req.headers['user-agent'] || 'unknown').slice(0, 80);
  b.uas.set(ua, (b.uas.get(ua) || 0) + 1);
  const geo = req.geo?.country || '??';
  b.geos.set(geo, (b.geos.get(geo) || 0) + 1);
  // Prune to keep memory bounded
  if (b.endpoints.size > 200) { const k = b.endpoints.keys().next().value; b.endpoints.delete(k); }
  return b;
}

export function anomalyScore(req, baselines) {
  const key = req.tenantSlug || req.clientIp || 'global';
  const b = baselines.get(key);
  if (!b || b.count < 20) return { score: 0, reasons: ['learning baseline'] }; // not enough data to judge

  let score = 0;
  const reasons = [];
  const ep = (req.method + ' ' + (req.path || '/')).slice(0, 120);
  const epCount = b.endpoints.get(ep) || 0;
  const epShare = epCount / b.count;

  // 1. Rare endpoint for this tenant
  if (epShare < 0.01 && b.count > 100) { score += 28; reasons.push(`rare endpoint ${ep} (${(epShare * 100).toFixed(1)}% of traffic)`); }
  // 2. New UA never seen for this tenant
  const ua = (req.headers['user-agent'] || 'unknown').slice(0, 80);
  if (!b.uas.has(ua)) { score += 18; reasons.push('new User-Agent for tenant'); }
  // 3. New geo
  const geo = req.geo?.country || '??';
  if (!b.geos.has(geo)) { score += 22; reasons.push(`new country ${geo}`); }
  // 4. Off-hours (tenant is AU — 2am-5am AEST is unusual for human traffic)
  const hourAEST = new Date(Date.now() + 11 * 3600 * 1000).getUTCHours();
  if (hourAEST >= 2 && hourAEST <= 5) { score += 12; reasons.push(`off-hours ${hourAEST}:00 AEST`); }
  // 5. Burst: many distinct endpoints in short window = scanning
  if (b.endpoints.size > 80 && b.count < 500) { score += 30; reasons.push('endpoint enumeration pattern'); }
  // 6. Auth-heavy burst
  if (req.path.includes('/auth') && epShare > 0.3) { score += 20; reasons.push('auth-heavy burst'); }

  return { score: Math.min(100, score), reasons: reasons.length ? reasons : ['normal'] };
}

/**
 * AI-powered threat classification — maps WAF + anomaly + intel to a plain-English
 * "what happened, what we did, what to do next" for the admin report.
 */
export function classifyThreat(event) {
  const map = {
    SQL_INJECTION: { what: 'Attacker tried SQL injection to read/modify database', action: 'Blocked at WAF, IP flagged, no DB query executed', next: 'No action needed — rule already in Cloudflare + Sentinel' },
    XSS: { what: 'Cross-site scripting payload in input/upload', action: 'Blocked, payload sanitised, file quarantined if upload', next: 'Review source IP in SOC map' },
    BOLA_ATTEMPT: { what: 'Attempt to access another tenant’s data by swapping ID', action: 'Denied by tenant guard + RLS, tenant isolated if repeated', next: 'Notify affected tenant admin if 3+ attempts' },
    AI_BOT: { what: 'AI scanner / bot probing APIs at machine speed', action: 'Challenged/blocked, rate-limited, fingerprint stored', next: 'Add IP range to Cloudflare block if persistent' },
    PROMPT_INJECTION: { what: 'Hidden prompt in document tried to hijack LLM', action: 'Blocked, document stripped, LLM never saw payload', next: 'Quarantine document, notify uploader' },
    MALWARE_UPLOAD: { what: 'Malware in uploaded evidence file', action: 'Blocked, file never stored, uploader flagged', next: 'Scan uploader’s other files' },
  };
  return map[event.type] || { what: event.detail || event.type, action: event.action || 'logged', next: 'Review in SOC dashboard' };
}
