# Sentinel Cloud v17.2.2 - LOCKED STABLE - Checkout Buttons Always Respond
Version: Sentinel Cloud v17.2.2 (Locked Stable + Real Stripe Checkout + Buttons Fix)
Locked: 2026-12-12
## Bug fixed
- Buy Starter / Pro / Enterprise buttons did nothing when clicked.
- Root cause: Buttons rendered with disabled attribute when stripeConfigured was false: ${plans.stripeConfigured?'':'disabled'}. A disabled button fires no click, no error, no feedback - looks dead. Most likely STRIPE_SECRET_KEY not set in Coolify, or set but not redeployed, so stripeConfigured=false for all 3 plans.
- Second cause: startCheckout used alert() for missing email. If alert blocked / dismissed, it looked like nothing happened.
- Fix: Buttons NEVER disabled. They always call startCheckout(plan, btn). Button shows Creating Checkout... while fetching, then either redirects to Stripe or shows exact server error inline in billingStatus in red. Email missing shows inline red message + red border + focus, not just alert.
- Server: stripeConfigured() now trims whitespace. stripeKey() trimmed for Authorization. Checkout 503 now says exactly: Coolify > sentinel-cloud > Env > add STRIPE_SECRET_KEY > Redeploy > hard refresh, then click Buy again. Plans endpoint includes hint.
## How to tell which case you are in (after v17.2.2)
- Billing status says Stripe: LIVE -> Buttons should redirect to Stripe. If they show Checkout failed, copy the red message - it is the exact Stripe error.
- Billing status says Stripe: NOT CONFIGURED -> STRIPE_SECRET_KEY missing/empty in Coolify. Clicking Buy now shows setup steps instead of doing nothing. Set key + Redeploy + hard refresh.
- Billing status says Enter a valid work email first -> Enter email in the Work email box above the plans, then click Buy again.
## Do not
- Do not use disabled attribute on Checkout buttons. Do not use alert() as only error. Do not paste Stripe secret in chat. Do not deploy into Lite.

