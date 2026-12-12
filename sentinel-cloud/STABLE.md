# Sentinel Cloud v19 - LOCKED STABLE - Marketing Page + Client Login + Platform Admin Portal
Version: Sentinel Cloud v19 (Locked Stable + Marketing + Admin)
Locked: 2026-12-12
## Answer: How do paying clients login? (v19)
1. Checkout: Marketing page (/) or Portal Billing -> Buy plan -> enter work email -> Stripe Checkout -> success lands on /portal/?checkout=success -> workspace key shown ONCE -> save it.
2. Workspace key login: Marketing Login card or Portal key box -> paste sk_live_... -> Save key -> Portal works. Key saved in browser localStorage sentinel3_key.
3. SSO login: Marketing Login or Portal -> Login with Google / Microsoft -> consent -> back to /portal/?sso=success -> 24h session token saved as key. No key to remember.
4. Admin login (owner only): Portal -> paste master key SENTINEL_CLOUD_SECRET -> Admin Portal card appears. SSO / workspace keys NEVER see Admin.
## What v19 adds
MARKETING PAGE - public/index.html at / (no key required):
- Hero, Features (6), How it works 3 steps, Pricing dynamic from /api/billing/plans, Client Login (SSO + workspace key), FAQ (How do paying clients login? + Admin where? + Does Sentinel block? + authorised scope).
- Pricing Buy buttons always respond (same fix as v17.2.2). Checkout success goes to /portal, cancel goes to / (marketing).
- Login with key saves to same localStorage key as Portal (sentinel3_key) then redirects to /portal.
PORTAL - public/portal.html at /portal (was /):
- Backwards compat: /?sso=... /?checkout=... /?key=... /?session=... auto-redirect to /portal with same query. /app and /dashboard redirect to /portal. Old bookmarks with ?key still work.
- SSO callbacks now redirect to /portal/?sso=success. Stripe success_url now /portal/?checkout=success.
- Header has Marketing + Portal links.
PLATFORM ADMIN PORTAL - inside Portal, master key only:
- Endpoints: GET /api/admin/whoami, GET /api/admin/overview, GET /api/admin/users, POST /api/admin/users/:email/plan, POST /api/admin/users/:email/revoke (suspend + revoke sessions), POST /api/admin/users/:email/restore, GET/POST /api/admin/settings (siteName, supportEmail, maintenance), GET /api/admin/packages, POST /api/admin/packages/:id (price_cents, targets, blurb, enabled).
- Admin card: Overview (users total/active, targets, findings, Stripe, SSO, site), Users (plan change, suspend, restore, key last4, sessions count), Settings (site name, support email, maintenance), Packages (price, targets, blurb per plan - applies instantly to Marketing + Portal).
- requireAdmin checks key === SENTINEL_CLOUD_SECRET only. SSO / workspace keys get 403.
MULTI-CLIENT BILLING - users-billing.json:
- Before v19 billing.json was single-tenant (last Checkout overwrote). v19 upserts into users-billing.json array on /api/billing/session and webhook checkout.session.completed. Legacy billing.json kept for backwards compat (set to latest user).
- getUsers() migrates legacy billing.json (email + key) into users-billing.json on first read.
- effectivePlans() merges PLANS defaults + Admin package overrides in admin-settings.json. /api/billing/plans and Checkout use effectivePlans. Admin package changes apply instantly.
## Coolify env - no new required env
- Keep: SENTINEL_CLOUD_SECRET (master/admin), STRIPE_*, GOOGLE_*, MICROSOFT_*, SSO_BASE_URL.
- After v19: Redeploy Force Rebuild, hard refresh, test Marketing at / and Portal at /portal.
## Do not
- Do not share master key with clients - they get workspace key or SSO. Do not paste keys/secrets in chat. Do not run Deep Exploitation on unauthorised targets. Do not use .replace('</body>') on template-string files.
- Guards: portal.html 1 unescaped </script>, 3 escaped <\/script>; index.html 1 unescaped </script>.

