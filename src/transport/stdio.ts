import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createInterface } from 'node:readline';
import type { StdioServerConfig, ToolDefinition } from '../types.js';

export interface StdioFetchResult {
  tools: ToolDefinition[];
  rawSchemas: Map<string, string>;
}

export class TransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TransportError';
  }
}

function buildSanitizedEnv(explicitEnv?: Record<string, string>): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = {};
  const pathVal = process.env.PATH ?? process.env.Path;
  if (pathVal) {
    sanitized.PATH = pathVal;
  }
  if (explicitEnv) {
    for (const [k, v] of Object.entries(explicitEnv)) {
      sanitized[k] = v;
    }
  }
  return sanitized;
}

function terminateChild(child: ChildProcessWithoutNullStreams): void {
  if (child.exitCode !== null || child.killed) return;
  try {
    child.kill('SIGTERM');
  } catch {
    // ignore already-exited race
  }
  const killTimer = setTimeout(() => {
    if (child.exitCode === null) {
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
    }
  }, 1000);
  killTimer.unref();
}

export async function fetchStdioTools(
  config: StdioServerConfig,
  options: { timeoutMs?: number; cwd?: string } = {}
): Promise<StdioFetchResult> {
  const timeoutMs = options.timeoutMs ?? 10_000;

  return new Promise<StdioFetchResult>((resolve, reject) => {
    let settled = false;
    const child = spawn(config.command, config.args ?? [], {
      cwd: options.cwd,
      env: buildSanitizedEnv(config.env),
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
    const stderrChunks: string[] = [];
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk: string) => {
      if (stderrChunks.length < 20) stderrChunks.push(chunk);
    });

    const finish = (err: Error | null, result?: StdioFetchResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rl.close();
      try {
        child.stdin.end();
      } catch {
        // ignore
      }
      terminateChild(child);
      if (err) reject(err);
      else resolve(result!);
    };

    const timer = setTimeout(() => {
      finish(
        new TransportError(
          `Stdio MCP server "${config.command}" timed out after ${timeoutMs}ms.`
        )
      );
    }, timeoutMs);

    child.on('error', (err) => {
      finish(new TransportError(`Failed to spawn "${config.command}": ${err.message}`));
    });

    child.on('exit', (code, signal) => {
      if (!settled) {
        const stderrNote = stderrChunks.join('').trim();
        finish(
          new TransportError(
            `Stdio MCP server exited before responding (code=${String(code)}, signal=${String(signal)})${stderrNote ? `: ${stderrNote}` : ''}`
          )
        );
      }
    });

    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg: Record<string, unknown>;
      try {
        const parsed = JSON.parse(trimmed);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
        msg = parsed as Record<string, unknown>;
      } catch {
        return;
      }

      if (msg.id === 1) {
        if (msg.error) {
          finish(new TransportError(`MCP initialize error: ${JSON.stringify(msg.error)}`));
          return;
        }
        child.stdin.write(
          JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n'
        );
        child.stdin.write(
          JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n'
        );
      } else if (msg.id === 2) {
        if (msg.error) {
          finish(new TransportError(`MCP tools/list error: ${JSON.stringify(msg.error)}`));
          return;
        }
        const resultObj =
          msg.result && typeof msg.result === 'object'
            ? (msg.result as Record<string, unknown>)
            : null;
        const rawTools = Array.isArray(resultObj?.tools) ? resultObj.tools : null;
        if (!rawTools) {
          finish(new TransportError('MCP tools/list response missing "tools" array.'));
          return;
        }

        const tools: ToolDefinition[] = [];
        const rawSchemas = new Map<string, string>();
        for (const item of rawTools) {
          if (!item || typeof item !== 'object') continue;
          const rec = item as Record<string, unknown>;
          if (typeof rec.name !== 'string') continue;
          const schema =
            rec.inputSchema && typeof rec.inputSchema === 'object' && !Array.isArray(rec.inputSchema)
              ? (rec.inputSchema as Record<string, unknown>)
              : { type: 'object', properties: {} };
          tools.push({
            name: rec.name,
            description: typeof rec.description === 'string' ? rec.description : '',
            inputSchema: schema,
          });
          rawSchemas.set(rec.name, JSON.stringify(schema));
        }
        finish(null, { tools, rawSchemas });
      }
    });

    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'klem', version: '0.1.0' },
        },
      }) + '\n'
    );
  });
}
