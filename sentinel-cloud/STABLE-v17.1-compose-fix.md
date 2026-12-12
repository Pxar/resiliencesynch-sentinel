# Sentinel Cloud v17.1 - Compose Fix (additive, does not change v17 code)
- Root cause: Coolify app was created as Docker Compose type. It looks for docker-compose.yml in Base Directory (sentinel-cloud). v17 shipped only Dockerfile, so parser found 0 services -> Domains blocked.
- Fix: Added sentinel-cloud/docker-compose.yml with ONE non-database service sentinel-cloud (build from Dockerfile, expose 8082, volume sentinel_cloud_data:/app/data, env from Coolify).
- No code change to server.js / dashboard / scanner / phase2. v17 stable still locked.
- After push: Coolify -> Load Compose -> service appears -> Domains -> Add sentinel.resiliencesynch.au -> Deploy Force Rebuild.
- Do NOT define ports: in Compose - Coolify Traefik maps Domain -> service port 8082. We use expose: 8082 only.

