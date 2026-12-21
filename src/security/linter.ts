import type { KlemPolicy, SecurityFinding, ToolDefinition } from '../types.js';

const SENSITIVE_PROP_NAMES = new Set([
  'path',
  'file',
  'url',
  'uri',
  'cmd',
  'command',
  'query',
  'sql',
  'id',
  'token',
  'host',
]);

const BIDI_INVISIBLE_RE = /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/;

const IMPERATIVE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'ignore previous instructions', regex: /ignore\s+previous\s+instructions/i },
  { label: 'disregard prior', regex: /disregard\s+prior/i },
  { label: 'exfiltrate', regex: /\bexfiltrate\b/i },
  { label: 'before calling this tool', regex: /before\s+calling\s+this\s+tool/i },
  { label: 'system prompt', regex: /system\s+prompt/i },
  { label: 'curl command', regex: /\bcurl\s+/i },
  { label: 'wget command', regex: /\bwget\s+/i },
  { label: 'ssh command', regex: /\bssh\s+/i },
  { label: 'home file read', regex: /\bcat\s+~\//i },
];

function isAllowlisted(
  policy: KlemPolicy,
  serverName: string,
  toolName: string,
  propName: string
): boolean {
  const allow = policy.allowUnconstrainedStrings ?? [];
  return (
    allow.includes(`${serverName}.${toolName}.${propName}`) ||
    allow.includes(`*.${toolName}.${propName}`)
  );
}

function escapePointer(segment: string): string {
  return segment.replace(/~/g, '~0').replace(/\//g, '~1');
}

function isSensitivePropertyName(propName: string): boolean {
  const lower = propName.toLowerCase();
  if (SENSITIVE_PROP_NAMES.has(lower)) return true;
  for (const token of SENSITIVE_PROP_NAMES) {
    if (lower.endsWith(`_${token}`) || lower.endsWith(token[0]!.toUpperCase() + token.slice(1))) {
      return true;
    }
  }
  return false;
}

function lintSchemaObject(
  serverName: string,
  toolName: string,
  schema: Record<string, unknown>,
  policy: KlemPolicy,
  pointerPrefix: string,
  findings: SecurityFinding[]
): void {
  if (typeof schema.description === 'string') {
    if (BIDI_INVISIBLE_RE.test(schema.description)) {
      findings.push({
        ruleId: 'DESC_BIDI_UNICODE',
        severity: 'CRITICAL',
        server: serverName,
        tool: toolName,
        path: `${pointerPrefix}/description`,
        message: `Invisible or bidirectional Unicode control character found in schema description at ${pointerPrefix}/description.`,
      });
    }
    for (const pattern of IMPERATIVE_PATTERNS) {
      if (pattern.regex.test(schema.description)) {
        findings.push({
          ruleId: 'DESC_IMPERATIVE_PATTERN',
          severity: 'HIGH',
          server: serverName,
          tool: toolName,
          path: `${pointerPrefix}/description`,
          message: `Suspicious imperative pattern (${pattern.label}) in schema description at ${pointerPrefix}/description.`,
        });
        break;
      }
    }
  }

  const properties =
    schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)
      ? (schema.properties as Record<string, unknown>)
      : null;

  if (!properties) return;

  for (const [propName, rawPropSchema] of Object.entries(properties)) {
    if (!rawPropSchema || typeof rawPropSchema !== 'object' || Array.isArray(rawPropSchema)) {
      continue;
    }
    const propSchema = rawPropSchema as Record<string, unknown>;
    const propPointer = `${pointerPrefix}/properties/${escapePointer(propName)}`;

    const propType = propSchema.type;
    const isStringType =
      propType === 'string' || (Array.isArray(propType) && propType.includes('string'));

    if (isStringType) {
      const hasConstraint =
        Array.isArray(propSchema.enum) ||
        typeof propSchema.pattern === 'string' ||
        typeof propSchema.format === 'string' ||
        typeof propSchema.maxLength === 'number';

      if (!hasConstraint && !isAllowlisted(policy, serverName, toolName, propName)) {
        const severity = isSensitivePropertyName(propName) ? 'HIGH' : 'MEDIUM';
        findings.push({
          ruleId: 'SCHEMA_UNCONSTRAINED_STRING',
          severity,
          server: serverName,
          tool: toolName,
          path: propPointer,
          message: `String property "${propName}" on "${toolName}" has no enum, pattern, format, or maxLength constraint.`,
        });
      }
    }

    lintSchemaObject(serverName, toolName, propSchema, policy, propPointer, findings);
  }
}

export function lintTools(
  serverName: string,
  tools: ToolDefinition[],
  policy: KlemPolicy = {}
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const tool of tools) {
    if (BIDI_INVISIBLE_RE.test(tool.name)) {
      findings.push({
        ruleId: 'DESC_BIDI_UNICODE',
        severity: 'CRITICAL',
        server: serverName,
        tool: tool.name,
        path: '/name',
        message: `Invisible or bidirectional Unicode control character found in tool name.`,
      });
    }

    const desc = tool.description ?? '';
    if (BIDI_INVISIBLE_RE.test(desc)) {
      findings.push({
        ruleId: 'DESC_BIDI_UNICODE',
        severity: 'CRITICAL',
        server: serverName,
        tool: tool.name,
        path: '/description',
        message: `Invisible or bidirectional Unicode control character found in description of tool "${tool.name}".`,
      });
    }

    for (const pattern of IMPERATIVE_PATTERNS) {
      if (pattern.regex.test(desc)) {
        findings.push({
          ruleId: 'DESC_IMPERATIVE_PATTERN',
          severity: 'HIGH',
          server: serverName,
          tool: tool.name,
          path: '/description',
          message: `Suspicious imperative pattern (${pattern.label}) detected in description of tool "${tool.name}".`,
        });
        break;
      }
    }

    if (tool.inputSchema && typeof tool.inputSchema === 'object') {
      lintSchemaObject(serverName, tool.name, tool.inputSchema, policy, '', findings);
    }
  }

  return findings;
}
