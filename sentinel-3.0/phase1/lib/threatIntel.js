// Threat intel stub — Phase 1 uses a curated list. Phase 2 will fetch CISA KEV / NVD / GitHub Advisories live.
// Each entry: what to check, why it matters (from the Dec 2026 wave: .NET, exposed AI tools, etc.)
const INTEL = [
  { id:'KEV-2026-DOTNET', title:'Critical .NET vulnerability weaponised within days (Dec 2026 wave)', check:'Check .NET / ASP.NET version, patch to latest, enable virtual patch if unpatched.', severity:'Critical', source:'CISA KEV / Dec 2026 wave' },
  { id:'AI-TOOLS-EXPOSED', title:'Exposed AI tools / model connectors — 800% spike in exploit attempts Q1-Q3 2026 (AWS MadPot)', check:'Ensure no MCP / AI tool endpoint is publicly exposed without auth. Audit /api/ai, /mcp, /openapi.', severity:'High', source:'AWS MadPot' },
  { id:'BREAKOUT-29MIN', title:'eCrime breakout 29 min avg, fastest 27s (CrowdStrike 2026)', check:'Ensure Time-to-Pivot < 5 min: auto-isolate session on anomaly, do not wait for exec sign-off.', severity:'High', source:'CrowdStrike 2026 Global Threat Report' },
];
module.exports = { INTEL };
