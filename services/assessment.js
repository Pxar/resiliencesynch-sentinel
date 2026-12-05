/**
 * 36-Item Assessment — UN maturity + ISO 22301 + ICOR ORCA + CISC HealthCheck
 * Combined into one scored assessment per plan. Each item: 1-5 maturity.
 * Categories (6 x 6 = 36):
 *  Governance (6), Risk & BIA (6), Plan & Procedures (6), Incident & Crisis (6),
 *  Recovery & IT DR (6), Testing & Improvement (6)
 */

export const ASSESSMENT_ITEMS = [
  // Governance
  { id: 'G1', category: 'Governance', title: 'Executive ownership + policy', frameworks: ['ISO 22301', 'UN'] },
  { id: 'G2', category: 'Governance', title: 'Roles, accountability, RACI', frameworks: ['ISO 22301', 'ICOR'] },
  { id: 'G3', category: 'Governance', title: 'Board reporting + oversight', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'G4', category: 'Governance', title: 'Budget + resourcing', frameworks: ['UN', 'CISC'] },
  { id: 'G5', category: 'Governance', title: 'Supplier / third-party resilience', frameworks: ['ISO 22301', 'APRA CPS 230'] },
  { id: 'G6', category: 'Governance', title: 'Legal, regulatory, privacy', frameworks: ['ISO 22301', 'APRA CPS 230'] },
  // Risk & BIA
  { id: 'R1', category: 'Risk & BIA', title: 'Risk assessment current', frameworks: ['ISO 22301', 'UN'] },
  { id: 'R2', category: 'Risk & BIA', title: 'Business Impact Analysis (BIA)', frameworks: ['ISO 22301', 'ICOR'] },
  { id: 'R3', category: 'Risk & BIA', title: 'Critical processes identified', frameworks: ['ISO 22301', 'ICOR'] },
  { id: 'R4', category: 'Risk & BIA', title: 'RTO / RPO defined per process', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'R5', category: 'Risk & BIA', title: 'Dependency mapping (systems-process)', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'R6', category: 'Risk & BIA', title: 'Scenario analysis', frameworks: ['UN', 'ICOR'] },
  // Plan & Procedures
  { id: 'P1', category: 'Plan & Procedures', title: 'Continuity plan documented', frameworks: ['ISO 22301'] },
  { id: 'P2', category: 'Plan & Procedures', title: 'Call trees + stakeholder contacts', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'P3', category: 'Plan & Procedures', title: 'Workarounds + manual procedures', frameworks: ['ICOR', 'CISC'] },
  { id: 'P4', category: 'Plan & Procedures', title: 'Communication plan', frameworks: ['ISO 22301', 'UN'] },
  { id: 'P5', category: 'Plan & Procedures', title: 'Evidence + version control', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'P6', category: 'Plan & Procedures', title: 'Offline / emergency access', frameworks: ['CISC', 'UN'] },
  // Incident & Crisis
  { id: 'I1', category: 'Incident & Crisis', title: 'Incident detection + triage', frameworks: ['ISO 22301', 'ICOR'] },
  { id: 'I2', category: 'Incident & Crisis', title: 'Crisis room activation', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'I3', category: 'Incident & Crisis', title: 'Decision logs + timeline', frameworks: ['ISO 22301', 'ICOR'] },
  { id: 'I4', category: 'Incident & Crisis', title: 'Stakeholder notification', frameworks: ['ISO 22301', 'UN'] },
  { id: 'I5', category: 'Incident & Crisis', title: 'Media + regulator comms', frameworks: ['UN', 'APRA CPS 230'] },
  { id: 'I6', category: 'Incident & Crisis', title: 'Stand-down + debrief', frameworks: ['ICOR', 'CISC'] },
  // Recovery & IT DR
  { id: 'D1', category: 'Recovery & IT DR', title: 'IT DR plan + runbooks', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'D2', category: 'Recovery & IT DR', title: 'Backup + restore tested', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'D3', category: 'Recovery & IT DR', title: 'System-process dependency map', frameworks: ['CISC', 'ISO 22301'] },
  { id: 'D4', category: 'Recovery & IT DR', title: 'Alternate site / remote work', frameworks: ['ISO 22301', 'UN'] },
  { id: 'D5', category: 'Recovery & IT DR', title: 'Recovery sequencing', frameworks: ['ICOR', 'CISC'] },
  { id: 'D6', category: 'Recovery & IT DR', title: 'Return to normal', frameworks: ['ISO 22301', 'ICOR'] },
  // Testing & Improvement
  { id: 'T1', category: 'Testing & Improvement', title: 'Drill / exercise cadence', frameworks: ['ISO 22301', 'ICOR'] },
  { id: 'T2', category: 'Testing & Improvement', title: 'Tabletop + live drills', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'T3', category: 'Testing & Improvement', title: 'Lessons learned captured', frameworks: ['ICOR', 'CISC'] },
  { id: 'T4', category: 'Testing & Improvement', title: 'Corrective actions tracked', frameworks: ['ISO 22301', 'UN'] },
  { id: 'T5', category: 'Testing & Improvement', title: 'Plan review cycle', frameworks: ['ISO 22301', 'CISC'] },
  { id: 'T6', category: 'Testing & Improvement', title: 'Maturity trending', frameworks: ['UN', 'ICOR', 'CISC'] },
];

export function scoreAssessment(answers) {
  // answers: { G1: 4, G2: 3, ... } 1-5
  const byCat = {};
  let total = 0, count = 0;
  for (const item of ASSESSMENT_ITEMS) {
    const v = Number(answers?.[item.id] ?? 0);
    if (v >= 1 && v <= 5) {
      total += v; count++;
      byCat[item.category] = byCat[item.category] || { total: 0, count: 0 };
      byCat[item.category].total += v; byCat[item.category].count++;
    }
  }
  const overall = count ? total / count : 0;
  const categories = Object.fromEntries(Object.entries(byCat).map(([k, v]) => [k, Math.round((v.total / v.count) * 100) / 100]));
  return { overall: Math.round(overall * 100) / 100, answered: count, totalItems: 36, categories, level: overall >= 4 ? 'Optimised' : overall >= 3 ? 'Managed' : overall >= 2 ? 'Developing' : 'Initial' };
}
