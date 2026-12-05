/**
 * Geo + Hotspots — for the global SOC map.
 * Production: MaxMind GeoLite2. Here: fast IP-range heuristic + known
 * datacentre / scanner ranges, so the map works with zero keys.
 */

const RANGES = [
  { prefix: '185.220.', country: 'NL', city: 'Amsterdam', lat: 52.37, lng: 4.89 },
  { prefix: '45.155.', country: 'RU', city: 'Moscow', lat: 55.75, lng: 37.61 },
  { prefix: '103.75.', country: 'IN', city: 'Mumbai', lat: 19.07, lng: 72.87 },
  { prefix: '196.251.', country: 'ZA', city: 'Johannesburg', lat: -26.20, lng: 28.04 },
  { prefix: '91.240.', country: 'DE', city: 'Berlin', lat: 52.52, lng: 13.40 },
  { prefix: '203.0.113.', country: 'AU', city: 'Sydney', lat: -33.86, lng: 151.20 },
  { prefix: '198.51.100.', country: 'US', city: 'Ashburn', lat: 39.04, lng: -77.46 },
  { prefix: '192.0.2.', country: 'US', city: 'New York', lat: 40.71, lng: -74.00 },
];

export function geoLookup(ip = '') {
  const clean = String(ip || '').trim();
  for (const r of RANGES) if (clean.startsWith(r.prefix)) return { country: r.country, city: r.city, lat: r.lat, lng: r.lng };
  // AU-local + fallback: hash IP to a plausible lat/lng so map never looks empty in demo
  if (clean.startsWith('127.') || clean === '::1' || clean.startsWith('::ffff:127.')) return { country: 'AU', city: 'Melbourne', lat: -37.81, lng: 144.96 };
  // Deterministic hash spread
  let h = 0; for (const c of clean) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  const lat = -60 + (h % 12000) / 100;
  const lng = -180 + ((h >> 8) % 36000) / 100;
  return { country: '??', city: 'Unknown', lat, lng };
}

export function hotspotAggregate(events = []) {
  const byKey = new Map();
  for (const e of events.slice(0, 500)) {
    const g = e.geo || { country: '??', city: 'Unknown', lat: 0, lng: 0 };
    const key = `${g.country}|${g.city}|${Math.round(g.lat)}|${Math.round(g.lng)}`;
    let h = byKey.get(key);
    if (!h) { h = { country: g.country, city: g.city, lat: g.lat, lng: g.lng, count: 0, critical: 0, high: 0, types: {} }; byKey.set(key, h); }
    h.count++;
    if (e.severity === 'critical') h.critical++;
    if (e.severity === 'high') h.high++;
    h.types[e.type] = (h.types[e.type] || 0) + 1;
  }
  const hotspots = [...byKey.values()].sort((a, b) => b.count - a.count).slice(0, 30);
  return { hotspots, totalEvents: events.length, generatedAt: new Date().toISOString() };
}
