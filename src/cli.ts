#!/usr/bin/env node
import { Command, CommanderError } from 'commander';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ConfigError,
  isRemoteServer,
  loadMcpConfig,
  loadPolicy,
  parseHeaderEnvSpecs,
} from './config.js';
import { compareServerTools } from './diff/compare.js';
import {
  buildLockedServer,
  buildLockfile,
  readLockfile,
  writeLockfile,
} from './diff/lockfile.js';
import { formatJson } from './reporters/json.js';
import { formatSarif } from './reporters/sarif.js';
import { formatTable } from './reporters/table.js';
import { lintTools } from './security/linter.js';
import { runRemotePreflight } from './security/preflight.js';
import { SsrfBlockedError } from './ssrf.js';
import { fetchRemoteTools, normalizeRemoteTargetForHash } from './transport/remote.js';
import { fetchStdioTools, TransportError } from './transport/stdio.js';
import type {
  CheckReport,
  DriftFinding,
  LockedServer,
  McpServerEntry,
  SecurityFinding,
  ToolDefinition,
} from './types.js';

const TOOL_VERSION = '0.1.0';

function collectOption(value: string, previous: string[]): string[] {
  return [...previous, value];
}

function parseTimeoutMs(raw: string): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) {
    throw new ConfigError(`Invalid --timeout-ms "${raw}". Expected a positive number.`);
  }
  return Math.floor(n);
}

async function fetchServerSnapshot(
  serverName: string,
  entry: McpServerEntry,
  options: {
    headers?: Record<string, string>;
    allowPrivateNet: boolean;
    timeoutMs: number;
    configDir: string;
  }
): Promise<{
  locked: LockedServer;
  tools: ToolDefinition[];
  rawSchemas: Map<string, string>;
}> {
  if (isRemoteServer(entry)) {
    const res = await fetchRemoteTools(entry, {
      headers: options.headers,
      allowPrivateNet: options.allowPrivateNet,
      timeoutMs: options.timeoutMs,
    });
    const locked = buildLockedServer(
      res.transport,
      normalizeRemoteTargetForHash(entry.url),
      res.tools
    );
    return { locked, tools: res.tools, rawSchemas: res.rawSchemas };
  }

  const res = await fetchStdioTools(entry, {
    timeoutMs: options.timeoutMs,
    cwd: options.configDir,
  });
  const locked = buildLockedServer(
    'stdio',
    { command: entry.command, args: entry.args ?? [] },
    res.tools
  );
  return { locked, tools: res.tools, rawSchemas: res.rawSchemas };
}

async function writeOutput(content: string, outPath?: string): Promise<void> {
  if (outPath) {
    await mkdir(path.dirname(path.resolve(outPath)), { recursive: true });
    await writeFile(outPath, content, 'utf8');
  } else {
    process.stdout.write(content);
  }
}

export async function runCli(argv: string[]): Promise<number> {
  const program = new Command();
  let exitCode = 0;

  program
    .name('klem')
    .description('Lock remote and local stdio MCP tool schemas in git and catch silent drift in CI.')
    .version(TOOL_VERSION)
    .exitOverride()
    .configureOutput({
      writeOut: (str) => process.stdout.write(str),
      writeErr: (str) => process.stderr.write(str),
    });

  program
    .command('init')
    .description('Inspect configured MCP servers and write a canonical klem.lock.json')
    .requiredOption('--config <file>', 'Path to mcp.json')
    .option('--lockfile <file>', 'Path to write lockfile', 'klem.lock.json')
    .option(
      '--header-env <spec>',
      'Inject remote auth header from env (SERVER=HEADER:ENV_VAR)',
      collectOption,
      []
    )
    .option('--allow-private-net', 'Allow connections to private/loopback IP ranges')
    .option('--timeout-ms <ms>', 'Per-server connection timeout in ms', '10000')
    .action(
      async (opts: {
        config: string;
        lockfile: string;
        headerEnv: string[];
        allowPrivateNet?: boolean;
        timeoutMs: string;
      }) => {
        const cfg = await loadMcpConfig(opts.config);
        const headerMap = parseHeaderEnvSpecs(opts.headerEnv);
        const timeoutMs = parseTimeoutMs(opts.timeoutMs);
        const allowPrivateNet = Boolean(opts.allowPrivateNet);
        const configDir = path.dirname(path.resolve(opts.config));

        const lockedServers: Record<string, LockedServer> = {};
        let totalTools = 0;

        for (const serverName of Object.keys(cfg.mcpServers).sort()) {
          const entry = cfg.mcpServers[serverName]!;
          const snap = await fetchServerSnapshot(serverName, entry, {
            headers: headerMap.get(serverName),
            allowPrivateNet,
            timeoutMs,
            configDir,
          });
          lockedServers[serverName] = snap.locked;
          totalTools += snap.tools.length;
        }

        const lockfile = buildLockfile(lockedServers);
        await writeLockfile(opts.lockfile, lockfile);
        process.stdout.write(
          `Wrote ${opts.lockfile} (${Object.keys(lockedServers).length} server(s), ${totalTools} tool(s))\n`
        );
        exitCode = 0;
      }
    );

  program
    .command('check')
    .description('Verify live MCP servers against klem.lock.json and run security & schema checks')
    .requiredOption('--config <file>', 'Path to mcp.json')
    .option('--lockfile <file>', 'Path to lockfile', 'klem.lock.json')
    .option('--policy <file>', 'Path to .klem.json policy file')
    .option(
      '--header-env <spec>',
      'Inject remote auth header from env (SERVER=HEADER:ENV_VAR)',
      collectOption,
      []
    )
    .option('--allow-private-net', 'Allow connections to private/loopback IP ranges')
    .option('--timeout-ms <ms>', 'Per-server connection timeout in ms', '10000')
    .option(
      '--fail-on <tiers>',
      'Comma-separated tiers causing exit 1',
      'BREAKING,DESCRIPTION_CHANGED,SECURITY'
    )
    .option('--format <format>', 'Output format: table, json, or sarif', 'table')
    .option('--out <file>', 'Write output to file instead of stdout')
    .action(
      async (opts: {
        config: string;
        lockfile: string;
        policy?: string;
        headerEnv: string[];
        allowPrivateNet?: boolean;
        timeoutMs: string;
        failOn: string;
        format: string;
        out?: string;
      }) => {
        if (!['table', 'json', 'sarif'].includes(opts.format)) {
          throw new ConfigError(`Invalid --format "${opts.format}". Expected table, json, or sarif.`);
        }

        const cfg = await loadMcpConfig(opts.config);
        const lockfile = await readLockfile(opts.lockfile);
        const policy = await loadPolicy(opts.policy);
        const headerMap = parseHeaderEnvSpecs(opts.headerEnv);
        const timeoutMs = parseTimeoutMs(opts.timeoutMs);
        const allowPrivateNet = Boolean(opts.allowPrivateNet);
        const configDir = path.dirname(path.resolve(opts.config));

        const failOnList = opts.failOn
          .split(',')
          .map((t) => t.trim().toUpperCase())
          .filter(Boolean);
        const failOnSet = new Set(failOnList);

        const driftFindings: DriftFinding[] = [];
        const securityFindings: SecurityFinding[] = [];

        const configServerNames = new Set(Object.keys(cfg.mcpServers));
        for (const lockedName of Object.keys(lockfile.servers).sort()) {
          if (!configServerNames.has(lockedName)) {
            driftFindings.push({
              server: lockedName,
              tool: '*',
              grade: 'BREAKING',
              path: '/',
              message: `Server "${lockedName}" present in lockfile is missing from mcp.json.`,
            });
          }
        }

        for (const serverName of Object.keys(cfg.mcpServers).sort()) {
          const entry = cfg.mcpServers[serverName]!;

          if (isRemoteServer(entry)) {
            const preflightFindings = await runRemotePreflight(serverName, entry, {
              allowPrivateNet,
              timeoutMs,
            });
            securityFindings.push(...preflightFindings);
          }

          const snap = await fetchServerSnapshot(serverName, entry, {
            headers: headerMap.get(serverName),
            allowPrivateNet,
            timeoutMs,
            configDir,
          });

          const lockedServer = lockfile.servers[serverName];
          if (!lockedServer) {
            for (const tool of snap.tools) {
              driftFindings.push({
                server: serverName,
                tool: tool.name,
                grade: 'NEW',
                path: '/',
                message: `Server "${serverName}" is not yet recorded in lockfile.`,
              });
            }
          } else {
            driftFindings.push(
              ...compareServerTools(serverName, lockedServer.tools, snap.tools, snap.rawSchemas)
            );
          }

          securityFindings.push(...lintTools(serverName, snap.tools, policy));
        }

        const driftFailed = driftFindings.some((d) => failOnSet.has(d.grade));
        const securityFailed =
          failOnSet.has('SECURITY') && securityFindings.some((s) => s.severity !== 'INFO');
        const passed = !driftFailed && !securityFailed;

        const report: CheckReport = {
          tool: 'klem',
          version: TOOL_VERSION,
          generatedAtUtc: new Date().toISOString(),
          failOn: failOnList,
          drift: driftFindings,
          security: securityFindings,
          passed,
        };

        let rendered: string;
        if (opts.format === 'json') rendered = formatJson(report);
        else if (opts.format === 'sarif') rendered = formatSarif(report);
        else rendered = formatTable(report);

        await writeOutput(rendered, opts.out);
        exitCode = passed ? 0 : 1;
      }
    );

  program
    .command('update')
    .description('Refresh klem.lock.json for all servers or a single --server')
    .requiredOption('--config <file>', 'Path to mcp.json')
    .option('--lockfile <file>', 'Path to lockfile', 'klem.lock.json')
    .option('--server <name>', 'Refresh only the specified server')
    .option(
      '--header-env <spec>',
      'Inject remote auth header from env (SERVER=HEADER:ENV_VAR)',
      collectOption,
      []
    )
    .option('--allow-private-net', 'Allow connections to private/loopback IP ranges')
    .option('--timeout-ms <ms>', 'Per-server connection timeout in ms', '10000')
    .action(
      async (opts: {
        config: string;
        lockfile: string;
        server?: string;
        headerEnv: string[];
        allowPrivateNet?: boolean;
        timeoutMs: string;
      }) => {
        const cfg = await loadMcpConfig(opts.config);
        const headerMap = parseHeaderEnvSpecs(opts.headerEnv);
        const timeoutMs = parseTimeoutMs(opts.timeoutMs);
        const allowPrivateNet = Boolean(opts.allowPrivateNet);
        const configDir = path.dirname(path.resolve(opts.config));

        if (opts.server && !(opts.server in cfg.mcpServers)) {
          throw new ConfigError(`Server "${opts.server}" not found in ${opts.config}.`);
        }

        let existingServers: Record<string, LockedServer> = {};
        try {
          const existing = await readLockfile(opts.lockfile);
          existingServers = { ...existing.servers };
        } catch {
          existingServers = {};
        }

        const targets = opts.server ? [opts.server] : Object.keys(cfg.mcpServers).sort();
        const summaryLines: string[] = [];

        for (const serverName of targets) {
          const entry = cfg.mcpServers[serverName]!;
          const snap = await fetchServerSnapshot(serverName, entry, {
            headers: headerMap.get(serverName),
            allowPrivateNet,
            timeoutMs,
            configDir,
          });
          const prev = existingServers[serverName];
          const diffs = prev
            ? compareServerTools(serverName, prev.tools, snap.tools, snap.rawSchemas)
            : [];
          existingServers[serverName] = snap.locked;
          summaryLines.push(
            `Updated ${serverName}: ${snap.tools.length} tool(s), ${diffs.length} change(s) recorded`
          );
        }

        const updatedLock = buildLockfile(existingServers);
        await writeLockfile(opts.lockfile, updatedLock);
        for (const line of summaryLines) {
          process.stdout.write(line + '\n');
        }
        exitCode = 0;
      }
    );

  try {
    await program.parseAsync(argv);
    return exitCode;
  } catch (err) {
    if (err instanceof CommanderError) {
      if (err.code === 'commander.helpDisplayed' || err.code === 'commander.version') {
        return 0;
      }
      return 2;
    }
    if (
      err instanceof ConfigError ||
      err instanceof SsrfBlockedError ||
      err instanceof TransportError
    ) {
      process.stderr.write(`Error: ${err.message}\n`);
      return 2;
    }
    process.stderr.write(`Unexpected error: ${(err as Error).message}\n`);
    return 2;
  }
}

const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]!) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  runCli(process.argv).then((code) => {
    process.exitCode = code;
  });
}
