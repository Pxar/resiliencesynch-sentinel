# Sentinel Cloud v20 - LOCKED STABLE - Full-Stack Application Upgrade
Version: Sentinel Cloud v20 (Locked Stable + Full-Stack)
Locked: 2026-12-12
## Answer: Can Sentinel be upgraded to full-stack? Yes - v20 is that upgrade.
BEFORE (v19 and earlier): Single Node server.js + static HTML dashboard + JSON files, no layers, no teams/RBAC, no API keys, no webhooks, no audit, no per-target schedules, single global autoscan.
AFTER (v20): Real full-stack app, same Coolify deploy, no breaking change:
- BACKEND LAYERS: server.js = thin router + middleware, lib/scanner.js = scan engine, lib/phase2.js = patches/PRs, lib/deep.js = deep exploitation, lib/store.js = data layer (file-backed collections, Postgres-ready interface - all/insert/update/remove/get with same API as a DB table, so Postgres later is a drop-in swap, not a rewrite).
- FRONTEND: Portal = modular SPA-in-one-file - Marketing (/), Portal (/portal), Admin Portal, Full-Stack Platform card, all calling /api/v1/* + legacy /api/*.
- DATA: store collections in /app/data: teams.json, api-keys.json, webhooks.json, audit-log.json, schedules.json, notifications.json. Existing findings/history/billing/users files unchanged.
## Powerful features v20 enables (were impossible before)
1. TEAMS + RBAC: /api/v1/teams - Create team (Admin), add member email + role owner/admin/member/viewer, remove member, delete team. Roles: owner = master key, admin = manage users/packages/teams, member = scan/deep/targets, viewer = read-only (enforced via whoami + admin checks; full per-endpoint role gate in v21).
2. API KEYS: /api/v1/api-keys - Create sk_api_... with scope read/scan/admin, shown once, list masked (last 4), revoke, delete. Use as X-Sentinel-Key header for /api/v1/* - CI/CD and automation can now call Sentinel without a browser.
3. WEBHOOKS: /api/v1/webhooks - Add https URL + events [scan.done, finding.critical, deep.exploited, billing.paid], Test dispatch, Delete. Server auto-dispatches on scan.done + finding.critical with JSON {event, at, data}. Last delivery status saved.
4. AUDIT LOG: /api/v1/audit - Every team create, member add, API key create, scan, deep scan, admin change is logged {at, actor, action, target, details, ip}. Admin sees all (last 100), clients see only own actor.
5. SCHEDULES: /api/v1/schedules - Per-target schedule {target, interval_hours 1-168, enabled, next_run}. Server checks every 60s, runs doScan for due targets, updates next_run. Hands-free scans even when offline. Replaces single global 6h autoscan for per-target needs (global autoscan still works).
6. NOTIFICATIONS: /api/v1/notifications - Auto-created on Critical findings (finding.critical), list + unread count, Mark read. Portal shows top 5 + unread.
7. WHOAMI + HEALTH: GET /api/v1/whoami (actor, isAdmin, role), GET /api/v1/health (version, stack, collections, uptime) - for monitoring and CI.
## Portal - Full-Stack Platform card
- Teams: Create team, Add member to first team, list with roles.
- API Keys: Create (name + scope), Copy once, Revoke, list masked.
- Webhooks: Add URL, Test, Delete, last status.
- Schedules: Add target + hours, Toggle, Delete, next run.
- Notifications: Top 5 + unread + Mark read.
- Audit: Last 10 with actor/action/target/details.
## What v21 will add (not in v20)
- Postgres migration (swap lib/store.js file backend for SQL, no API change), React frontend split (Marketing / Portal / Admin as separate apps), per-endpoint RBAC enforcement, SSO team sync (Google Workspace groups), email/Slack notifications, public API docs + rate limits.
## Do not
- Do not share sk_api_ keys in chat - they are shown once. Do not paste master key to clients - give them workspace key, SSO, or team member invite. Do not deploy into Lite.
- Guards: portal.html 1 unescaped </script>, 3 escaped <\/script>; index.html 1 unescaped </script>.

