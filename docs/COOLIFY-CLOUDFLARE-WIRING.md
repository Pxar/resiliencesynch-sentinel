# Sentinel 2.1.0 — Wiring Sentinel in front of resiliencesynch.au
## Coolify + Cloudflare reverse-proxy

### Goal
All traffic to `resiliencesynch.au` goes **through** Sentinel, no bypass:
`Internet → Cloudflare → Sentinel (Coolify) → ResilienceSynch app (Coolify)`

### 1. Coolify — Sentinel app (already exists)
- App: `sentinel` (the one you have, now 2.1.0)
- **Remove public host ports** — Sentinel must NOT be directly public. Keep it internal-only.
- Env vars on Sentinel app:
  ```
  SENTINEL_UPSTREAM=https://resiliencesynch.au
  SENTINEL_MODE=enforce
  NODE_ENV=production
  ```
  - `SENTINEL_UPSTREAM` = the *internal* URL of the ResilienceSynch app if you have it, or the public URL as fallback.
  - Best: use Coolify internal hostname, e.g. `http://resiliencesynch-app:3000` — check your ResilienceSynch app's internal service name in Coolify → Services. If unsure, use `https://resiliencesynch.au` first, then switch to internal once verified.
  - `SENTINEL_MODE=monitor` for first 24h (log only, don't block), then `enforce`.
- Add route in Sentinel `server.js`:
  ```js
  const proxy = require('./proxy.js');
  app.get('/api/v1/proxy/status', proxy.statusHandler);
  app.use(proxy.middleware); // AFTER /api/v1 routes, BEFORE static fallback
  ```
  (2.1.0 patch includes `proxy.js` — copy it to project root.)
- Redeploy Sentinel, check:
  ```
  curl http://127.0.0.1:18080/api/v1/proxy/status
  # expect {"enabled":true,"upstream":"https://resiliencesynch.au","mode":"enforce"}
  ```

### 2. Coolify — ResilienceSynch app (lock it down)
- In Coolify → ResilienceSynch app → Domains: **remove the public domain** `resiliencesynch.au` from the app itself.
- Add an internal-only domain or leave it with no public domain — it should only be reachable from inside Coolify (Sentinel → app).
- Firewall / Coolify network: ensure the ResilienceSynch container is on the same Docker network as Sentinel (`sentinel-net` or Coolify's default). If they are on different networks, add both to a shared network:
  ```bash
  docker network ls
  docker network connect sentinel-net <resiliencesynch-container-name>
  ```
- Test from Sentinel container:
  ```bash
  docker exec <sentinel-container> curl -s http://<resiliencesynch-internal>:3000/api/v1/health | head -c 300
  ```

### 3. Coolify — Point the public domain at Sentinel
- In Coolify → Sentinel app → Domains: add `resiliencesynch.au` (and `www.resiliencesynch.au` if used).
- Coolify will issue TLS (Let's Encrypt) for that domain on the Sentinel app.
- In Coolify → Sentinel app → General: ensure the app's internal port is the one Sentinel listens on (e.g. 3000 / 18080 internal — whatever `server.js` uses). Do NOT expose host ports.

### 4. Cloudflare — DNS + SSL
- Cloudflare → DNS for `resiliencesynch.au`:
  - Type `A`, Name `@`, Content = Coolify server IP `203.29.243.9`, Proxy status **Proxied (orange cloud)** — so Cloudflare → Coolify → Sentinel.
  - Type `A`, Name `www`, same IP, Proxied.
- Cloudflare → SSL / TLS:
  - Mode: **Full (strict)** — Cloudflare → Coolify must be HTTPS with a valid cert (Coolify provides it).
  - Minimum TLS: 1.2, HSTS: on if you already use it.
- Cloudflare → Security → WAF: leave Cloudflare WAF on as first layer, Sentinel as second (defence in depth). Do NOT set Cloudflare to Bypass.
- Cloudflare → Rules: no bypass rule for `resiliencesynch.au` — all traffic must hit Sentinel.
- Wait for DNS propagation (up to 5 min with Proxied), then test:
  ```
  curl -I https://resiliencesynch.au
  # expect 200 via Sentinel, plus header x-sentinel-mode: enforce (if you expose it)
  ```

### 5. Verify no bypass
- `https://resiliencesynch.au/` → loads ResilienceSynch **through** Sentinel (check Sentinel feed: a request should appear / proxy log).
- `https://resiliencesynch.au/?q=<script>alert(1)</script>` → should be **403** from Sentinel in enforce mode, not from ResilienceSynch.
- Direct access to ResilienceSynch container IP:port from outside should **fail** (no public domain, firewall).
- Sentinel dashboard (private tunnel only): `http://localhost:18080/` → Proxy status = ENABLED.

### 6. Rollback (if something breaks)
1. In Coolify, move `resiliencesynch.au` domain back to ResilienceSynch app.
2. Set `SENTINEL_MODE=monitor` on Sentinel, redeploy.
3. In Cloudflare, keep Proxied — the change is Coolify domain only, DNS does not need to change.

### SOC 2 note
Wiring Sentinel in front is evidence for CC6.6 (boundary) + CC6.1 (logical access). Keep the deploy SHA + this guide + pentest reports as auditor evidence. Sentinel does NOT by itself make you SOC 2 certified.
