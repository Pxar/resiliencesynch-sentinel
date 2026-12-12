# Sentinel 3.0 - LOCKED STABLE BUILD v16.1 (Hang Fix)
Version: 3.0 v16.1 (Locked Stable + Attacker Modal Hang Fix)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.
## v16.1 - Root cause of hang (from screenshot 04:48:07 stuck at 8/9)
- Server did attacker probes SEQUENTIALLY: 8 probes x up to 10s timeout each = up to 80s if target slow (RCH login spins / 429). Modal looked hung.
- Modal expected 9 probes, server returned 8. Progress showed 8/9 and never reached 9/9 until server returned.
- Client had NO timeout, NO elapsed timer, NO abort on Close. If server slow, modal hung forever.
## v16.1 FIX - Must not regress
- Server: probes run in PARALLEL via Promise.all, hard 15s overall timeout. Worst case 15s, typical 1-3s.
- Server: 9th probe added - Latency (home response ms) - matches modal 9 dots exactly.
- Server: each probe records ms, returns elapsed_ms, verdict.
- Client: progress is (i+1)/9, not i/9 - reaches 9/9 after animation.
- Client: 25s client timeout - shows TIMEOUT message + Re-run, never hangs. Elapsed timer updates every 1s while waiting.
- Client: Close aborts fetch + clears timer. Re-run works after timeout.
## Verified working (must not regress)
- All v16 features: pie legend swatches, live attacker modal, Space Grotesk, no Phase labels, virtual patches, Fix PRs, Early Warning, anomaly, honeypot, degradation, latency, board, auto-scan live 6h
## Do not
- Do not add non-ASCII, do not create workspace sentinel3, do not delete frontend wildcard
- Do not auto-merge without approval, do not block whole tenant for one session
- Do not fake live results

