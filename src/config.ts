import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import type { KlemPolicy, McpConfigFile, McpServerEntry, RemoteServerConfig, StdioServerConfig } from './types.js';

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

const StdioServerSchema = z.object({
  command: z.string().min(1),
  args: z.array(z.string()).optional(),
  env: z.record(z.string()).optional(),
});

const RemoteServerSchema = z.object({
  url: z.string().min(1),
  transport: z.enum(['streamable-http', 'sse']).optional(),
});

const McpConfigSchema = z.object({
  mcpServers: z.record(z.union([StdioServerSchema, RemoteServerSchema])),
});

const KlemPolicySchema = z.object({
  allowUnconstrainedStrings: z.array(z.string().min(1)).optional(),
});

export function isRemoteServer(entry: McpServerEntry): entry is RemoteServerConfig {
  return 'url' in entry;
}

export function isStdioServer(entry: McpServerEntry): entry is StdioServerConfig {
  return 'command' in entry;
}

export async function loadMcpConfig(configPath: string): Promise<McpConfigFile> {
  let raw: string;
  try {
    raw = await readFile(configPath, 'utf8');
  } catch (err) {
    throw new ConfigError(`Unable to read config file (${configPath}): ${(err as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new ConfigError(`Malformed JSON in config (${configPath}): ${(err as Error).message}`);
  }
  const result = McpConfigSchema.safeParse(parsed);
  if (!result.success) {
    throw new ConfigError(
      `Invalid mcp.json schema (${configPath}): ${result.error.issues.map((i) => i.message).join('; ')}`
    );
  }
  return result.data;
}

export async function loadPolicy(policyPath?: string): Promise<KlemPolicy> {
  if (!policyPath) return {};
  let raw: string;
  try {
    raw = await readFile(policyPath, 'utf8');
  } catch (err) {
    throw new ConfigError(`Unable to read policy file (${policyPath}): ${(err as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new ConfigError(`Malformed JSON in policy (${policyPath}): ${(err as Error).message}`);
  }
  const result = KlemPolicySchema.safeParse(parsed);
  if (!result.success) {
    throw new ConfigError(
      `Invalid .klem.json schema (${policyPath}): ${result.error.issues.map((i) => i.message).join('; ')}`
    );
  }
  return result.data;
}

export function parseHeaderEnvSpecs(
  specs: string[],
  env: NodeJS.ProcessEnv = process.env
): Map<string, Record<string, string>> {
  const result = new Map<string, Record<string, string>>();
  for (const spec of specs) {
    const eqIdx = spec.indexOf('=');
    if (eqIdx <= 0) {
      throw new ConfigError(`Invalid --header-env "${spec}". Expected SERVER=HEADER:ENV_VAR.`);
    }
    const serverName = spec.slice(0, eqIdx).trim();
    const rest = spec.slice(eqIdx + 1);
    const colonIdx = rest.indexOf(':');
    if (colonIdx <= 0 || colonIdx === rest.length - 1) {
      throw new ConfigError(`Invalid --header-env "${spec}". Expected SERVER=HEADER:ENV_VAR.`);
    }
    const headerName = rest.slice(0, colonIdx).trim();
    const envVarName = rest.slice(colonIdx + 1).trim();
    const val = env[envVarName];
    if (val === undefined || val === '') {
      throw new ConfigError(
        `Environment variable "${envVarName}" referenced by --header-env for server "${serverName}" is missing or empty.`
      );
    }
    const headers = result.get(serverName) ?? {};
    headers[headerName] = val;
    result.set(serverName, headers);
  }
  return result;
}
