# Sentinel Cloud v17.2 - LOCKED STABLE - Real Stripe Checkout
Version: Sentinel Cloud v17.2 (Locked Stable + Real Stripe Checkout)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.
## What v17.2 adds (additive on v17 + v17.1 compose fix)
- Real Stripe Checkout, self-serve, no manual key handoff.
- Plans: Starter $29/mo 1 target, Pro $99/mo 10 targets, Enterprise $299/mo unlimited. Defaults via SENTINEL_PRICE_*_CENTS, or Stripe Price IDs via STRIPE_PRICE_STARTER / PRO / ENTERPRISE.
- Endpoints: GET /api/billing/plans (public), GET /api/billing (key), POST /api/billing/checkout (public, email+plan -> Checkout URL), GET /api/billing/session?session_id= (verifies payment, returns workspaceKey once), POST /api/billing/webhook (raw body, HMAC verify if STRIPE_WEBHOOK_SECRET set).
- After payment: billing.json stores plan=status active, email, stripeCustomerId, stripeSubscriptionId, workspaceKey sk_live_ + random 24 bytes. Portal shows key once with Copy + Use this key.
- Target limit enforced: POST /api/targets returns 402 if over plan limit. Starter 1, Pro 10, Enterprise 999.
- Webhook: checkout.session.completed -> active + key, subscription.updated -> status, subscription.deleted -> cancelled.
- Stripe via direct https to api.stripe.com, NO new npm dep. No SDK version drift. Timeout 10s. Errors returned as Stripe 4xx message.
- Portal works without Stripe: if STRIPE_SECRET_KEY empty, Checkout disabled, plans shown, billing status says Stripe not configured. No crash.
## Lessons learnt (do not regress)
- ASCII only, node --check on all JS, no missing modules, Dockerfile + compose both present.
- /api/status + /healthz + /api/billing/plans are PUBLIC (new users have no key yet). All other /api/* require key except checkout/session/webhook which are public by design.
- Webhook uses express.raw - must stay BEFORE json parsing for that route. Do not move it after global json.
- Never expose full workspaceKey in /api/billing - only hint last 4. Full key only via /api/billing/session after paid verification.
- Never auto-merge, never block whole tenant, monitor-first, approval-gated. Same guardrails as v17.
## Coolify env for v17.2
- Required: SENTINEL_CLOUD_SECRET (admin key, existing)
- For Checkout: STRIPE_SECRET_KEY (sk_live_... or sk_test_... for test), STRIPE_WEBHOOK_SECRET (whsec_... optional but recommended)
- Optional prices: SENTINEL_PRICE_STARTER_CENTS / PRO / ENTERPRISE, or STRIPE_PRICE_STARTER / PRO / ENTERPRISE (Price IDs from Stripe Dashboard)
- Stripe Dashboard: Create webhook -> https://sentinel.resiliencesynch.au/api/billing/webhook -> events checkout.session.completed, customer.subscription.updated, customer.subscription.deleted
## Do not
- Do not paste Stripe secret or workspace key in chat. Do not deploy into Lite. Do not delete wildcard.

