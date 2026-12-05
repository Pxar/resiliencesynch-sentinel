# Sentinel 1.3 — Fix the failed deploy

## What went wrong in 1.2 (all three errors, one root cause)

1. **`Cannot find module 'src/edge/waf.js'` + `Could not find 'tests/'`**
   The 1.2 zip shipped only top-level files + `public/index.html`.
   It was missing `src/`, `tests/`, `routes/`, `services/`, `integration/`, `sql/`, `docs/`.
   `server.js` imports `src/edge/waf.js` on line 1, so it could never start.
   This 1.3 zip is built from a verified file list — `tests/smoke.test.js`
   fails loudly if any file `server.js` imports is missing.

2. **`git add -A` committed `node_modules/` (856 files) + `.env`**
   There was no `.gitignore`. 1.3 ships one that excludes
   `node_modules/`, `.env`, `package-lock.json`, and `*_1.js` duplicates.

3. **`remote: Repository not found` on push**
   The GitHub repo `Pxar/resiliencesynch-sentinel` does not exist yet.
   Git cannot push to a repo that was never created. Create it first (below).

## Option A — Fresh folder (recommended, 5 minutes)

```powershell
# 1. Create the repo on GitHub FIRST (in your browser):
#    https://github.com/new  -> Owner: Pxar, Name: resiliencesynch-sentinel, Public, NO README
#    OR with the CLI (if gh is logged in):
#    gh repo create Pxar/resiliencesynch-sentinel --public --confirm

# 2. Extract THIS zip to a NEW folder (do NOT extract over the old one):
#    C:\Users\nyasa\Documents\GitHub\resiliencesynch-sentinel-1.3

# 3. In that new folder:
cd C:\Users\nyasa\Documents\GitHub\resiliencesynch-sentinel-1.3
Copy-Item .env.example .env   # then edit .env with your real secrets
npm install
npm test                      # MUST pass — if it fails, do not push
$env:PORT=8080; node server.js
# Open http://localhost:8080  -> real OpenStreetMap, Simulate SQLi / BOLA dots appear
# Ctrl+C to stop

# 4. Push
git init
git add -A
git status --short            # MUST NOT list node_modules/ or .env — if it does, stop
git commit -m "Sentinel 1.3 - complete build, real OSM map, wired routes"
git branch -M main
git remote add origin https://github.com/Pxar/resiliencesynch-sentinel.git
git push -u origin main
```

## Option B — Repair the existing folder

Only if you want to keep the existing git history:

```powershell
cd C:\Users\nyasa\Documents\GitHub\resiliencesynch-sentinel
# Extract THIS 1.3 zip OVER it (choose Replace All), then:
.\fix-repo.ps1
git push
```

## Verify after Coolify deploys

- `https://resiliencesynch.au/api/v1/health` returns `{ ok: true }`
- Dashboard loads a real map (streets, not shapes), Dark / Light / Satellite switch works
- Click **Simulate SQLi** and **Simulate BOLA** — dots land on real cities

## If `git push` still says Repository not found

- You are logged into GitHub as a different user, or the repo name/owner is misspelled.
  Check: open `https://github.com/Pxar/resiliencesynch-sentinel` in a browser while logged in.
  If it 404s, it does not exist — create it at https://github.com/new.
- If you created it under a different owner, use that URL:
  `git remote set-url origin https://github.com/<OWNER>/resiliencesynch-sentinel.git`
