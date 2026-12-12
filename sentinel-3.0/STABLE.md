# Sentinel 3.0 - LOCKED STABLE BUILD v16.2 (Hotfix)
Version: 3.0 v16.2 (Locked Stable + isHtml Headers Hotfix)
Locked: 2026-12-12 - Do not change stable files without a new versioned fix.
## v16.2 - Root cause of 05:22:29 Server error
- Server attacker-sim called isHtml(r.body||'') with NO headers arg.
- scanner.js h(headers, name) did headers[name] with headers=undefined -> TypeError: Cannot read properties of undefined (reading 'content-type')
- That threw inside the parallel probe loop, server returned 500, modal showed Server error and stopped.
## v16.2 FIX - Defence in depth
- scanner.js: h() returns '' if headers falsy. isHtml() defaults headers to {}.
- server.js: attacker-sim now calls isHtml(r.body||'', r.headers||{}) - passes headers explicitly.
- Client: server error now shows in verdict + results box with Re-run guidance, not just log.
## Verified working (must not regress)
- All v16.1: parallel probes, 15s server timeout, 9th latency probe, 25s client timeout, elapsed timer, abort on Close, pie legend, Space Grotesk, no Phase labels
## Do not
- Do not add non-ASCII, do not create workspace sentinel3, do not delete frontend wildcard
- Do not auto-merge without approval, do not block whole tenant for one session

