# Wiring Sentinel into the Existing ResilienceSynch App — v1.1

## What changed

Demo plan routes are gone. Real routes are now wired:

- `routes/plans.wired.js` — full CRUD, activate, 36-item assessment (UN + ISO 22301 + ICOR ORCA + CISC), dependency mapping
- `routes/crisisRoom.wired.js` — activate, declare, timeline messages, stakeholder link (128-bit, hash only, shown once), resolve
- `routes/evidence.wired.js` — list, scan-before-store upload, metadata, cookieless signed download, delete, verify
- `server.js` now mounts `wiredRoutes` at `/api/v1/tenants/:tenantId` before any demo handler

## How to wire into YOUR existing app (not just Sentinel standalone)

Your existing app keeps its files. Add Sentinel in front:

```js
import { mountSentinel } from './integration/sentinelMount.js';
import { wiredRoutes } from './integration/wiredRoutes.js';
import { wrapLegacyRoutes } from './integration/legacyAdapter.js';
import legacyRouter from './routes/legacy.js'; // your current router

const app = express();
mountSentinel(app); // 1. WAF + bot + rate + anomaly + audit, before anything
app.use('/api/v1/tenants/:tenantId', wiredRoutes); // 2. Real routes, take precedence
app.use('/api', wrapLegacyRoutes(legacyRouter)); // 3. Legacy wrapped, not deleted
```

See `server.wired.js` for a complete example. It shows the same order with a placeholder legacy router you replace with your real import.

## Legacy handling

- Legacy URLs like `/api/plans/:id` keep working. The wrapper injects `req.tenant` from JWT and sets RLS context.
- Service layer filters by `tenant_id`. Postgres RLS is the final backstop.
- Migrate legacy handlers to wired routes when ready, one route at a time. No big bang.

## New tables (RLS)

Apply in order:

```powershell
psql $DATABASE_URL -f sql/rls.sql -f sql/rls-wired.sql
```

Tables: `assessments`, `crisis_rooms`, `crisis_messages`, `incidents`, `drills`, `board_reports`, `dependencies`, `stakeholder_links`. All have `tenant_id` + RLS + `FORCE ROW LEVEL SECURITY`.

## Test the wiring

```powershell
npm test
# Manual:
curl -H "X-Demo-Tenant: rch" http://localhost:8080/api/v1/tenants/rch/plans
# -> 200, only rch plans
curl -H "X-Demo-Tenant: rch" http://localhost:8080/api/v1/tenants/acme/plans/plan-rch-001
# -> 404, not 403, no leak
curl -H "X-Demo-Tenant: rch" -H "Content-Type: application/json" -d '{"title":"Test Plan"}' http://localhost:8080/api/v1/tenants/rch/plans
# -> 201
curl -H "X-Demo-Tenant: rch" http://localhost:8080/api/v1/tenants/rch/plans/plan-rch-001/assessment
# -> 36 items + score
curl -H "X-Demo-Tenant: rch" -H "Content-Type: application/json" -d '{"incidentTitle":"Power outage — ED"}' http://localhost:8080/api/v1/tenants/rch/crisis-rooms
# -> 201 crisis room
```

## Crisis stakeholder link

`POST /crisis-rooms/:roomId/stakeholder-link` returns a 128-bit token **once**. Store only the SHA-256 hash. The URL is `https://<tenant>.resiliencesynch.au/stakeholder/<token>`. Never log the raw token. Verify with hash compare + expiry + max uses + optional PIN.

## Evidence download

`GET /evidence/:id/download` returns a cookieless signed URL with `Content-Disposition: attachment`, 15-min TTL. In prod, this is an S3/R2 presigned URL. Never serve evidence with the auth cookie on the same domain.

## Deploy

```powershell
.\apply-wiring.ps1
git add -A
git commit -m "Sentinel 1.1 wired — real plan/crisis/evidence behind tenantGuard"
git push
# Coolify auto-deploys on push
```

## Additive guarantee

No existing handler was deleted. `server.js` demo plan routes were replaced by wired routes, but `server.wired.js` shows how to keep legacy routes wrapped alongside them. If a legacy route conflicts, wired routes win because they are mounted first.
