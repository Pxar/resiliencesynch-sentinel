# Global Threat Map — Real OpenStreetMap (not polygons)

## What was wrong

The old dashboard drew continents as hand-coded SVG polygons. They looked like abstract shapes, not a real map, and had no streets, borders, or coastlines.

## What it is now

- **Leaflet 1.9.4** (open source, BSD) + **OpenStreetMap** tiles (ODbL, free)
- Real streets, borders, coastlines, city labels
- Hotspots are `L.circleMarker` at the real lat/lng from `geoLookup()` / `/api/v1/security/map/hotspots`
- Click a dot for city, count, critical/high, and attack types

## Layers (free / open)

Default is OpenStreetMap. Switcher chips in the dashboard:

- **OpenStreetMap** — `https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png`
- **Dark (CARTO)** — `https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png` — best for SOC dark theme
- **Light (CARTO)** — `https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png`
- **Satellite (Esri)** — `https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}`

All four are free for this use. Attribution is rendered by Leaflet in the bottom-right corner, as required by ODbL / CARTO / Esri.

## CSP

CSP was updated in three places to allow only these map hosts, nothing else:

- `server.js` — Helmet CSP
- `integration/sentinelMount.js` — same CSP for the wired app
- `cloudflare/worker.js` — edge CSP

Allowed:
- `script-src` / `style-src`: `https://unpkg.com` (Leaflet)
- `img-src` / `connect-src`: `*.tile.openstreetmap.org`, `*.basemaps.cartocdn.com`, `server.arcgisonline.com`

If you self-host Leaflet, move the files to `public/leaflet/` and remove `unpkg.com` from CSP. See `docs/MAP_SELFHOST.md` if you want zero external JS.

## Offline fallback

If `L` fails to load (no internet), the dashboard shows:
> OpenStreetMap tiles need internet. Check connection, then press Refresh.

The Live Feed on the right still works, because it does not need tiles.

## Usage

No config needed. Deploy as before. On load, `initSentinelMap()` creates the map at `[20, 10]`, zoom 2. `renderHotspotsLeaflet()` is called on every `refreshAll()` (every 5s) and after every Simulate button.

## OSM tile usage policy

OpenStreetMap's tile servers are for light use. For production SOC with many operators, use a tile provider with a key (e.g. MapTiler, Stadia, or your own tile server) or self-host tiles. The code is structured so you only change the `baseLayers` URLs in `public/index.html` — the hotspot logic does not change.
