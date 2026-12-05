# Sentinel 2.0.4 — Fix Simulate + Pentest Run silent failure

## What was wrong
Server is proven working:
- POST /api/v1/security/simulate-attack with {"kind":"sqli"} -> creates SQL_INJECTION event
- POST /api/v1/pentest/run with {} -> returns run with score/grade

Frontend buttons called the right endpoints, but:
- The old simulate() showed only a tiny #simOut line and did not reliably refresh the feed/map, so it looked like nothing happened.
- The old runPentest() had no loading state, no timeout, and no visible result container if the page's pentest output div was missing — a slow pentest (10-30s) looked like "nothing happens".
- Any fetch error was swallowed.

## What 2.0.4 does
- `public/sentinel-fix-2.0.4.js` — loaded as a SEPARATE script, so it runs even if the main script has an error. It overrides:
  - `window.simulate(kind)` — POSTs to /api/v1/security/simulate-attack, shows a toast (top-right) + #simOut text, disables buttons while running, then calls refreshAll() AND a manual feed refresh (events + status). Always shows success or the real HTTP error.
  - `window.runPentest()` — shows "Running pentest... 10-30s", disables Run, POSTs to /api/v1/pentest/run with scope/mode from #pentestScope/#pentestMode, 120s timeout, then renders Grade/Score/Verdict + summary + findings list into #pentestOut (creates it if missing), toasts, refreshes feed.
- Green badge bottom-right: "Sentinel 2.0.4 fix active" — proves the fix loaded. If you don't see it, hard-refresh.
- `server.js` — simulate-attack now accepts both {"kind":"sqli"} and {"type":"SQL_INJECTION"} (maps TYPE names to kinds), health version bumped to 2.0.4.

## Apply
In C:\dev\resiliencesynch-sentinel, copy this patch over the project (keep folder structure), then:

```powershell
.\apply-2.0.4.ps1
git add -A
git commit -m "Sentinel 2.0.4: fix Simulate + Pentest Run silent failure"
git push
```

Then in Coolify: Redeploy Sentinel.

## Verify (tunnel must be open: ssh -L 18080:127.0.0.1:18080 root@<server-IP>)
1. Open http://localhost:18080/ — hard-refresh Ctrl+Shift+R — see green badge bottom-right.
2. Click Simulate SQLi — toast top-right + #simOut "Simulated SQLi" + new event at top of feed. Check: `Invoke-RestMethod http://localhost:18080/api/v1/security/events | Select -First 1` should be the new event.
3. Click Pentest Run — shows "Running pentest... 10-30s", then Grade/Score/Verdict + findings. Do NOT click again while it says Running.
4. Open F12 Console — should show "Sentinel 2.0.4 fix loaded".

## If it still says nothing
Paste F12 Console (red lines) + the #simOut / #pentestOut text. Do NOT just say "nothing happens" — the toast + badge + Console now make the failure visible.
