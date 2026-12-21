import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { canonicalSha256, normalizeDeep, sha256Hex } from '../canonical-json.js';
import { ConfigError } from '../config.js';
import type {
  KlemLockfile,
  LockedServer,
  LockedTool,
  ToolDefinition,
  TransportKind,
} from '../types.js';

const LockedToolSchema = z.object({
  canonicalSha256: z.string().length(64),
  descriptionSha256: z.string().length(64),
  inputSchemaSha256: z.string().length(64),
  description: z.string(),
  inputSchema: z.record(z.unknown()),
});

const LockedServerSchema = z.object({
  transport: z.enum(['stdio', 'streamable-http', 'sse']),
  targetHash: z.string().length(64),
  tools: z.record(LockedToolSchema),
});

const KlemLockfileSchema = z.object({
  lockfileVersion: z.literal('1.0'),
  generatedAtUtc: z.string().min(1),
  servers: z.record(LockedServerSchema),
});

export function buildLockedTool(tool: ToolDefinition): LockedTool {
  const description = tool.description ?? '';
  const inputSchema = (normalizeDeep(tool.inputSchema ?? { type: 'object', properties: {} }) ??
    {}) as Record<string, unknown>;
  const descriptionSha256 = sha256Hex(description);
  const inputSchemaSha256 = canonicalSha256(inputSchema);
  const canonicalHash = canonicalSha256({
    name: tool.name,
    description,
    inputSchema,
  });

  return {
    canonicalSha256: canonicalHash,
    descriptionSha256,
    inputSchemaSha256,
    description,
    inputSchema,
  };
}

export function buildLockedServer(
  transport: TransportKind,
  targetDescriptor: Record<string, unknown>,
  tools: ToolDefinition[]
): LockedServer {
  const sortedTools: Record<string, LockedTool> = {};
  for (const tool of [...tools].sort((a, b) => a.name.localeCompare(b.name))) {
    sortedTools[tool.name] = buildLockedTool(tool);
  }
  return {
    transport,
    targetHash: canonicalSha256(targetDescriptor),
    tools: sortedTools,
  };
}

export function buildLockfile(
  servers: Record<string, LockedServer>,
  generatedAtUtc = new Date().toISOString()
): KlemLockfile {
  const sortedServers: Record<string, LockedServer> = {};
  for (const name of Object.keys(servers).sort()) {
    sortedServers[name] = servers[name]!;
  }
  return {
    lockfileVersion: '1.0',
    generatedAtUtc,
    servers: sortedServers,
  };
}

export async function writeLockfile(lockPath: string, lockfile: KlemLockfile): Promise<void> {
  await mkdir(path.dirname(path.resolve(lockPath)), { recursive: true });
  await writeFile(lockPath, JSON.stringify(lockfile, null, 2) + '\n', 'utf8');
}

export async function readLockfile(lockPath: string): Promise<KlemLockfile> {
  let raw: string;
  try {
    raw = await readFile(lockPath, 'utf8');
  } catch (err) {
    throw new ConfigError(`Unable to read lockfile (${lockPath}): ${(err as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new ConfigError(`Malformed JSON in lockfile (${lockPath}): ${(err as Error).message}`);
  }
  const result = KlemLockfileSchema.safeParse(parsed);
  if (!result.success) {
    throw new ConfigError(
      `Invalid klem.lock.json schema (${lockPath}): ${result.error.issues.map((i) => i.message).join('; ')}`
    );
  }
  return result.data;
}
