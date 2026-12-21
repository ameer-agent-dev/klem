import type { CheckReport, DriftGrade, FindingSeverity } from '../types.js';

function mapSeverityToSarif(sev: FindingSeverity): 'error' | 'warning' | 'note' {
  if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
  if (sev === 'MEDIUM') return 'warning';
  return 'note';
}

function mapDriftToSarif(grade: DriftGrade): 'error' | 'warning' | 'note' {
  if (grade === 'BREAKING' || grade === 'DESCRIPTION_CHANGED') return 'error';
  if (grade === 'LOOSENED') return 'warning';
  return 'note';
}

export function formatSarif(report: CheckReport): string {
  const rulesMap = new Map<string, { id: string; shortDescription: { text: string } }>();
  const results: Array<Record<string, unknown>> = [];

  for (const d of report.drift) {
    const ruleId = `DRIFT_${d.grade}`;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        shortDescription: { text: `MCP schema drift (${d.grade})` },
      });
    }
    results.push({
      ruleId,
      level: mapDriftToSarif(d.grade),
      message: { text: d.message },
      locations: [
        {
          logicalLocations: [
            {
              fullyQualifiedName: `${d.server}/${d.tool}${d.path}`,
              kind: 'member',
            },
          ],
        },
      ],
      properties: {
        server: d.server,
        tool: d.tool,
        grade: d.grade,
        path: d.path,
      },
    });
  }

  for (const s of report.security) {
    if (!rulesMap.has(s.ruleId)) {
      rulesMap.set(s.ruleId, {
        id: s.ruleId,
        shortDescription: { text: s.ruleId },
      });
    }
    results.push({
      ruleId: s.ruleId,
      level: mapSeverityToSarif(s.severity),
      message: { text: s.message },
      locations: [
        {
          logicalLocations: [
            {
              fullyQualifiedName: s.tool ? `${s.server}/${s.tool}${s.path ?? ''}` : s.server,
              kind: 'member',
            },
          ],
        },
      ],
      properties: {
        server: s.server,
        severity: s.severity,
        ...(s.tool ? { tool: s.tool } : {}),
        ...(s.path ? { path: s.path } : {}),
      },
    });
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'klem',
            version: report.version,
            informationUri: 'https://github.com/ameer-agent-dev/klem',
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}
