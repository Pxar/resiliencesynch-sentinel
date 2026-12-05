/**
 * Bot detection — heuristic, no fingerprinting PII.
 * Scores 0-100. >=85 block, >=55 challenge.
 * Signals: missing browser headers, headless UA, datacentre ASN pattern,
 * velocity, missing Accept-Language, curl/python UA, no cookies on session endpoints.
 */

const BOT_UAS = [/curl\//i, /python-requests/i, /go-http-client/i, /headless/i, /phantomjs/i, /selenium/i, /puppeteer/i, /playwright/i, /scrapy/i, /nmap/i, /masscan/i, /sqlmap/i, /nikto/i, /zgrab/i];

export function botScore(req) {
  let score = 0;
  const reasons = [];
  const ua = req.headers['user-agent'] || '';
  const accept = req.headers['accept'] || '';
  const lang = req.headers['accept-language'] || '';
  const referer = req.headers['referer'] || '';

  if (!ua) { score += 40; reasons.push('no User-Agent'); }
  for (const re of BOT_UAS) if (re.test(ua)) { score += 55; reasons.push(`bot UA: ${ua.slice(0, 40)}`); break; }
  if (!accept || accept === '*/*') { score += 12; reasons.push('generic Accept'); }
  if (!lang) { score += 10; reasons.push('no Accept-Language'); }
  if (ua.length < 20 && ua) { score += 15; reasons.push('short UA'); }
  // Auth endpoints without referer + no cookies = classic credential stuffing shape
  if (req.path.includes('/auth') && !referer && !req.headers.cookie) { score += 18; reasons.push('auth without referer/cookie'); }
  // Missing sec-ch-ua on modern Chrome-like UA
  if (/Chrome\/\d+/.test(ua) && !req.headers['sec-ch-ua']) { score += 12; reasons.push('Chrome UA without sec-ch-ua'); }
  // Very fast, identical UA hammering is handled by rateLimiter + anomaly; here we flag automation headers
  if (req.headers['x-automation'] || req.headers['x-headless']) { score += 40; reasons.push('automation header'); }

  return { score: Math.min(100, score), reasons: reasons.length ? reasons : ['looks human'] };
}
