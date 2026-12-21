import type { CheckReport } from '../types.js';

function pad(str: string, width: number): string {
  return str.length >= width ? str : str + ' '.repeat(width - str.length);
}

export function formatTable(report: CheckReport): string {
  const lines: string[] = [];
  lines.push(
    `klem ${report.version} | status=${report.passed ? 'PASS' : 'FAIL'} | drift=${report.drift.length} security=${report.security.length}`
  );

  if (report.drift.length === 0 && report.security.length === 0) {
    lines.push('');
    lines.push('No drift or security findings.');
    return lines.join('\n') + '\n';
  }

  if (report.drift.length > 0) {
    lines.push('');
    lines.push('Schema Drift:');
    const header = [pad('GRADE', 20), pad('SERVER/TOOL', 30), pad('POINTER', 28), 'MESSAGE'].join('  ');
    lines.push(header);
    lines.push('-'.repeat(header.length + 18));
    for (const d of report.drift) {
      lines.push(
        [pad(d.grade, 20), pad(`${d.server}/${d.tool}`, 30), pad(d.path, 28), d.message].join('  ')
      );
    }
  }

  if (report.security.length > 0) {
    lines.push('');
    lines.push('Security & Lint Findings:');
    const header = [pad('SEVERITY', 10), pad('RULE', 28), pad('TARGET', 30), 'MESSAGE'].join('  ');
    lines.push(header);
    lines.push('-'.repeat(header.length + 18));
    for (const s of report.security) {
      const target = s.tool ? `${s.server}/${s.tool}${s.path ? s.path : ''}` : s.server;
      lines.push([pad(s.severity, 10), pad(s.ruleId, 28), pad(target, 30), s.message].join('  '));
    }
  }

  return lines.join('\n') + '\n';
}
