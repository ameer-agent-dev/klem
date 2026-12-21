import { canonicalJson, canonicalSha256 } from '../canonical-json.js';
import type { DriftFinding, LockedTool, ToolDefinition } from '../types.js';

function escapePtr(seg: string): string {
  return seg.replace(/~/g, '~0').replace(/\//g, '~1');
}

function asRecord(val: unknown): Record<string, unknown> {
  return val && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : {};
}

function getStringArray(val: unknown): string[] {
  return Array.isArray(val) ? val.filter((v): v is string => typeof v === 'string') : [];
}

function compareSchemaNodes(
  serverName: string,
  toolName: string,
  lockedSchema: Record<string, unknown>,
  liveSchema: Record<string, unknown>,
  pointerPrefix: string,
  findings: DriftFinding[]
): void {
  // Parameter/schema description change
  const lockedDesc = typeof lockedSchema.description === 'string' ? lockedSchema.description : '';
  const liveDesc = typeof liveSchema.description === 'string' ? liveSchema.description : '';
  if (lockedDesc !== liveDesc && pointerPrefix !== '') {
    findings.push({
      server: serverName,
      tool: toolName,
      grade: 'DESCRIPTION_CHANGED',
      path: `${pointerPrefix}/description`,
      message: `Schema description changed at ${pointerPrefix}/description.`,
    });
  }

  // Type change -> BREAKING
  if (canonicalJson(lockedSchema.type ?? null) !== canonicalJson(liveSchema.type ?? null)) {
    findings.push({
      server: serverName,
      tool: toolName,
      grade: 'BREAKING',
      path: `${pointerPrefix}/type`,
      message: `Property type changed from ${JSON.stringify(lockedSchema.type)} to ${JSON.stringify(liveSchema.type)}.`,
    });
  }

  // Enum comparison
  const lockedEnum = Array.isArray(lockedSchema.enum) ? lockedSchema.enum : null;
  const liveEnum = Array.isArray(liveSchema.enum) ? liveSchema.enum : null;
  if (lockedEnum && !liveEnum) {
    findings.push({
      server: serverName,
      tool: toolName,
      grade: 'LOOSENED',
      path: `${pointerPrefix}/enum`,
      message: `Enum constraint removed at ${pointerPrefix}/enum.`,
    });
  } else if (!lockedEnum && liveEnum) {
    findings.push({
      server: serverName,
      tool: toolName,
      grade: 'BREAKING',
      path: `${pointerPrefix}/enum`,
      message: `Enum constraint added at ${pointerPrefix}/enum.`,
    });
  } else if (lockedEnum && liveEnum) {
    const lockedSet = new Set(lockedEnum.map((v) => canonicalJson(v)));
    const liveSet = new Set(liveEnum.map((v) => canonicalJson(v)));
    const removed = [...lockedSet].filter((v) => !liveSet.has(v));
    const added = [...liveSet].filter((v) => !lockedSet.has(v));
    if (removed.length > 0) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'BREAKING',
        path: `${pointerPrefix}/enum`,
        message: `Enum narrowed at ${pointerPrefix}/enum (removed ${removed.join(', ')}).`,
      });
    }
    if (added.length > 0) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'LOOSENED',
        path: `${pointerPrefix}/enum`,
        message: `Enum widened at ${pointerPrefix}/enum (added ${added.join(', ')}).`,
      });
    }
  }

  // maxLength comparison
  const lockedMax = typeof lockedSchema.maxLength === 'number' ? lockedSchema.maxLength : undefined;
  const liveMax = typeof liveSchema.maxLength === 'number' ? liveSchema.maxLength : undefined;
  if (lockedMax !== undefined && liveMax === undefined) {
    findings.push({
      server: serverName,
      tool: toolName,
      grade: 'LOOSENED',
      path: `${pointerPrefix}/maxLength`,
      message: `maxLength constraint (${lockedMax}) removed at ${pointerPrefix}/maxLength.`,
    });
  } else if (lockedMax === undefined && liveMax !== undefined) {
    findings.push({
      server: serverName,
      tool: toolName,
      grade: 'BREAKING',
      path: `${pointerPrefix}/maxLength`,
      message: `maxLength constraint (${liveMax}) added at ${pointerPrefix}/maxLength.`,
    });
  } else if (lockedMax !== undefined && liveMax !== undefined && lockedMax !== liveMax) {
    if (liveMax < lockedMax) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'BREAKING',
        path: `${pointerPrefix}/maxLength`,
        message: `maxLength tightened from ${lockedMax} to ${liveMax}.`,
      });
    } else {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'LOOSENED',
        path: `${pointerPrefix}/maxLength`,
        message: `maxLength increased from ${lockedMax} to ${liveMax}.`,
      });
    }
  }

  // pattern / format removal -> LOOSENED, addition/change -> BREAKING
  for (const constraintKey of ['pattern', 'format'] as const) {
    const prevVal = typeof lockedSchema[constraintKey] === 'string' ? lockedSchema[constraintKey] : undefined;
    const nextVal = typeof liveSchema[constraintKey] === 'string' ? liveSchema[constraintKey] : undefined;
    if (prevVal !== undefined && nextVal === undefined) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'LOOSENED',
        path: `${pointerPrefix}/${constraintKey}`,
        message: `${constraintKey} constraint removed at ${pointerPrefix}/${constraintKey}.`,
      });
    } else if (prevVal !== nextVal) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'BREAKING',
        path: `${pointerPrefix}/${constraintKey}`,
        message: `${constraintKey} constraint changed at ${pointerPrefix}/${constraintKey}.`,
      });
    }
  }

  // required fields
  const lockedReq = new Set(getStringArray(lockedSchema.required));
  const liveReq = new Set(getStringArray(liveSchema.required));
  for (const field of [...lockedReq].sort()) {
    if (!liveReq.has(field)) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'LOOSENED',
        path: `${pointerPrefix}/required/${escapePtr(field)}`,
        message: `Required field "${field}" became optional.`,
      });
    }
  }
  for (const field of [...liveReq].sort()) {
    if (!lockedReq.has(field)) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'BREAKING',
        path: `${pointerPrefix}/required/${escapePtr(field)}`,
        message: `Field "${field}" became required.`,
      });
    }
  }

  // properties recursion
  const lockedProps = asRecord(lockedSchema.properties);
  const liveProps = asRecord(liveSchema.properties);
  const allPropNames = new Set([...Object.keys(lockedProps), ...Object.keys(liveProps)]);

  for (const propName of [...allPropNames].sort()) {
    const inLocked = propName in lockedProps;
    const inLive = propName in liveProps;
    const propPath = `${pointerPrefix}/properties/${escapePtr(propName)}`;

    if (inLocked && !inLive) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'BREAKING',
        path: propPath,
        message: `Property "${propName}" was removed.`,
      });
    } else if (!inLocked && inLive) {
      const grade = liveReq.has(propName) ? 'BREAKING' : 'NEW';
      findings.push({
        server: serverName,
        tool: toolName,
        grade,
        path: propPath,
        message:
          grade === 'BREAKING'
            ? `New required property "${propName}" was added.`
            : `New optional property "${propName}" was added.`,
      });
    } else {
      compareSchemaNodes(
        serverName,
        toolName,
        asRecord(lockedProps[propName]),
        asRecord(liveProps[propName]),
        propPath,
        findings
      );
    }
  }
}

export function compareServerTools(
  serverName: string,
  lockedTools: Record<string, LockedTool>,
  liveTools: ToolDefinition[],
  rawLiveSchemas?: Map<string, string>
): DriftFinding[] {
  const findings: DriftFinding[] = [];
  const liveMap = new Map(liveTools.map((t) => [t.name, t]));
  const allToolNames = new Set([...Object.keys(lockedTools), ...liveMap.keys()]);

  for (const toolName of [...allToolNames].sort()) {
    const locked = lockedTools[toolName];
    const live = liveMap.get(toolName);

    if (locked && !live) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'BREAKING',
        path: '/',
        message: `Tool "${toolName}" was removed from server "${serverName}".`,
      });
      continue;
    }

    if (!locked && live) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'NEW',
        path: '/',
        message: `New tool "${toolName}" was added to server "${serverName}".`,
      });
      continue;
    }

    if (!locked || !live) continue;

    const liveDesc = live.description ?? '';
    if (locked.description !== liveDesc) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'DESCRIPTION_CHANGED',
        path: '/description',
        message: `Description changed for tool "${toolName}".`,
      });
    }

    const liveSchema = live.inputSchema ?? { type: 'object', properties: {} };
    const beforeCount = findings.length;
    const liveSchemaHash = canonicalSha256(liveSchema);

    if (locked.inputSchemaSha256 === liveSchemaHash) {
      const rawLive = rawLiveSchemas?.get(toolName);
      const lockedCanonical = canonicalJson(locked.inputSchema);
      if (rawLive !== undefined && rawLive !== lockedCanonical) {
        findings.push({
          server: serverName,
          tool: toolName,
          grade: 'NOTATION',
          path: '/inputSchema',
          message: `Schema key ordering or formatting changed without semantic drift for tool "${toolName}".`,
        });
      }
      continue;
    }

    compareSchemaNodes(serverName, toolName, locked.inputSchema, liveSchema, '', findings);

    if (findings.length === beforeCount) {
      findings.push({
        server: serverName,
        tool: toolName,
        grade: 'NOTATION',
        path: '/inputSchema',
        message: `Non-breaking schema metadata change detected for tool "${toolName}".`,
      });
    }
  }

  return findings;
}
