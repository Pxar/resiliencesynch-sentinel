# Sentinel Cloud v17.2.1 - LOCKED STABLE - Webhook + Dashboard Code-Leak Fix
Version: Sentinel Cloud v17.2.1 (Locked Stable + Real Stripe Checkout + Webhook Fix)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.
## What v17.2.1 fixes (v17.2 bugs, additive, no feature removal)
BUG 1 - GET /api/billing/webhook showed Cannot GET:
- Cause: webhook was POST-only. Visiting it in a browser is GET, so Express returned Cannot GET. That is normal for POST-only, but looks broken.
- Fix: Added GET /api/billing/webhook that returns JSON { ok:true, webhook:'POST-only', message:'Stripe POSTs here', events:[...] }. POST still does the real work. Test GET in browser should now show JSON, not Cannot GET. Do NOT expect GET to create a payment - Stripe always POSTs.
BUG 2 - After Monitoring section, rest of page showed raw code:
- Cause: v17.2 dashboard build injected a new <script>...</script> tag by replacing EVERY </body> in the file, including the 3 </body> inside PDF-export template strings (w.document.write(`... </body></html>`)). The injected </script> was UNESCAPED, so the browser closed the main <script> early and rendered all remaining JS as text. Screenshots show code from runPhase3Sim through exportAttackerPDF leaking as text.
- Fix: Removed all 4 injected <script> tags. Billing init now runs INSIDE the main script as loadBilling(); handleCheckoutReturn(); before its single closing </script>. No new script tag. Template strings keep escaped <\/script> only.
- Regression test for every future build: dashboard must have exactly 1 unescaped </script> (the main close) and 3 escaped <\/script> (PDF strings). If count is not 1 / 3, DO NOT SHIP.
BUG 3 (hidden, found while fixing 1) - Webhook signature would fail:
- Cause: Global express.json() ran before webhook, so req.body was already a parsed object. req.body.toString() gave [object Object], not raw JSON, so HMAC verify could never match when STRIPE_WEBHOOK_SECRET set.
- Fix: Global json now uses verify: (req,res,buf)=>{ req.rawBody = buf; }. Webhook uses req.rawBody first, Buffer second, JSON.stringify fallback last. Signature now verifies against the exact bytes Stripe sent.
## What v17.2 still does (unchanged)
- Real Stripe Checkout, Starter $29 / Pro $99 / Enterprise $299, via STRIPE_PRICE_* or SENTINEL_PRICE_*_CENTS, direct https to api.stripe.com, no new npm dep.
- POST /api/billing/checkout, GET /api/billing/session (returns workspaceKey once), POST /api/billing/webhook, GET /api/billing/plans, GET /api/billing.
- Target limit 402 enforced. Portal works without Stripe.
## Coolify env for v17.2.1
- Keep: SENTINEL_CLOUD_SECRET, STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET
- Stripe Dashboard webhook: POST https://sentinel.resiliencesynch.au/api/billing/webhook, events checkout.session.completed, customer.subscription.updated, customer.subscription.deleted
## Do not
- Do not paste Stripe secret or workspace key in chat. Do not deploy into Lite. Do not delete wildcard. Do not use .replace('</body>') on a file that contains template strings - it hits every occurrence.

