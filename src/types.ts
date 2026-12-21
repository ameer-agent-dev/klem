export type TransportKind = 'stdio' | 'streamable-http' | 'sse';

export type DriftGrade = 'NOTATION' | 'NEW' | 'LOOSENED' | 'BREAKING' | 'DESCRIPTION_CHANGED';

export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'INFO';

export interface StdioServerConfig {
  command: string;
  args?: string[];
  env?: Record<string, string>;
}

export interface RemoteServerConfig {
  url: string;
  transport?: 'streamable-http' | 'sse';
}

export type McpServerEntry = StdioServerConfig | RemoteServerConfig;

export interface McpConfigFile {
  mcpServers: Record<string, McpServerEntry>;
}

export interface KlemPolicy {
  allowUnconstrainedStrings?: string[];
}

export interface ToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface LockedTool {
  canonicalSha256: string;
  descriptionSha256: string;
  inputSchemaSha256: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface LockedServer {
  transport: TransportKind;
  targetHash: string;
  tools: Record<string, LockedTool>;
}

export interface KlemLockfile {
  lockfileVersion: '1.0';
  generatedAtUtc: string;
  servers: Record<string, LockedServer>;
}

export interface DriftFinding {
  server: string;
  tool: string;
  grade: DriftGrade;
  path: string;
  message: string;
}

export interface SecurityFinding {
  ruleId: string;
  severity: FindingSeverity;
  server: string;
  tool?: string;
  path?: string;
  message: string;
}

export interface CheckReport {
  tool: 'klem';
  version: string;
  generatedAtUtc: string;
  failOn: string[];
  drift: DriftFinding[];
  security: SecurityFinding[];
  passed: boolean;
}
