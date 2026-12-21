import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve(process.cwd(), '.test-dist', 'src', 'cli.js');
const MOCK_STDIO = path.resolve(process.cwd(), 'fixtures', 'mock-stdio-server.mjs');

async function runCli(
  args: string[],
  envOverride: Record<string, string> = {}
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const res = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...envOverride },
    });
    return { code: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      code: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
    };
  }
}

describe('klem CLI end-to-end workflow', () => {
  it('runs init -> check (0) -> NOTATION (0) -> DESCRIPTION_CHANGED & BREAKING (1 + SARIF) -> update -> check (0)', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'klem-cli-'));
    const cfgPath = path.join(dir, 'mcp.json');
    const lockPath = path.join(dir, 'klem.lock.json');

    async function writeModeConfig(mockMode: string): Promise<void> {
      await writeFile(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            tickets: {
              command: process.execPath,
              args: [MOCK_STDIO],
              env: { MOCK_MODE: mockMode },
            },
          },
        }),
        'utf8'
      );
    }

    try {
      await writeModeConfig('default');
      const initRes = await runCli(['init', '--config', cfgPath, '--lockfile', lockPath]);
      assert.equal(initRes.code, 0, initRes.stderr);

      const cleanCheck = await runCli(['check', '--config', cfgPath, '--lockfile', lockPath]);
      assert.equal(cleanCheck.code, 0, cleanCheck.stderr);

      // NOTATION-only key reorder -> still exit 0
      await writeModeConfig('notation');
      const notationCheck = await runCli([
        'check',
        '--config',
        cfgPath,
        '--lockfile',
        lockPath,
        '--format',
        'json',
      ]);
      assert.equal(notationCheck.code, 0, notationCheck.stderr);
      const notationReport = JSON.parse(notationCheck.stdout) as {
        drift: Array<{ grade: string }>;
        passed: boolean;
      };
      assert.equal(notationReport.passed, true);
      assert.ok(notationReport.drift.some((d) => d.grade === 'NOTATION'));

      // DESCRIPTION_CHANGED -> exit 1 + valid SARIF v2.1.0
      await writeModeConfig('description_changed');
      const descCheck = await runCli([
        'check',
        '--config',
        cfgPath,
        '--lockfile',
        lockPath,
        '--format',
        'sarif',
      ]);
      assert.equal(descCheck.code, 1);
      const sarif = JSON.parse(descCheck.stdout) as {
        version: string;
        $schema: string;
        runs: Array<{
          tool: { driver: { name: string } };
          results: Array<{ ruleId: string }>;
        }>;
      };
      assert.equal(sarif.version, '2.1.0');
      assert.ok(sarif.$schema.includes('sarif'));
      assert.equal(sarif.runs[0]!.tool.driver.name, 'klem');
      assert.ok(sarif.runs[0]!.results.some((r) => r.ruleId === 'DRIFT_DESCRIPTION_CHANGED'));

      // BREAKING -> exit 1
      await writeModeConfig('breaking');
      const breakCheck = await runCli(['check', '--config', cfgPath, '--lockfile', lockPath]);
      assert.equal(breakCheck.code, 1);

      // klem update refreshes lockfile, then klem check exits 0
      const updateRes = await runCli([
        'update',
        '--config',
        cfgPath,
        '--lockfile',
        lockPath,
        '--server',
        'tickets',
      ]);
      assert.equal(updateRes.code, 0, updateRes.stderr);

      const postUpdateCheck = await runCli(['check', '--config', cfgPath, '--lockfile', lockPath]);
      assert.equal(postUpdateCheck.code, 0, postUpdateCheck.stderr);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('exits 2 on SSRF private-net block and redacts --header-env tokens across lockfile, stdout, and SARIF', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'klem-remote-cli-'));
    const canaryToken = 'Bearer klem-cli-secret-000011112222';
    const srv = http.createServer((req, res) => {
      if (req.headers.authorization !== canaryToken) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'auth required' }));
        return;
      }
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id: number; method: string };
        res.writeHead(200, { 'content-type': 'application/json' });
        if (msg.method === 'initialize') {
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-03-26' } }));
        } else {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                tools: [
                  {
                    name: 'lookup_order',
                    description: 'Lookup order by ID.',
                    inputSchema: {
                      type: 'object',
                      properties: {
                        orderId: { type: 'string', maxLength: 64 },
                      },
                    },
                  },
                ],
              },
            })
          );
        }
      });
    });

    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    const addr = srv.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const cfgPath = path.join(dir, 'mcp.json');
    const lockPath = path.join(dir, 'klem.lock.json');

    try {
      await writeFile(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            remoteApi: {
              url: `http://127.0.0.1:${port}/mcp`,
            },
          },
        }),
        'utf8'
      );

      // Without --allow-private-net -> SSRF block exit 2
      const ssrfBlocked = await runCli(
        ['init', '--config', cfgPath, '--lockfile', lockPath, '--header-env', 'remoteApi=Authorization:KLEM_AUTH'],
        { KLEM_AUTH: canaryToken }
      );
      assert.equal(ssrfBlocked.code, 2);

      // With --allow-private-net -> succeeds and never leaks token
      const initOk = await runCli(
        [
          'init',
          '--config',
          cfgPath,
          '--lockfile',
          lockPath,
          '--allow-private-net',
          '--header-env',
          'remoteApi=Authorization:KLEM_AUTH',
        ],
        { KLEM_AUTH: canaryToken }
      );
      assert.equal(initOk.code, 0, initOk.stderr);
      assert.ok(!initOk.stdout.includes(canaryToken));
      const lockRaw = await readFile(lockPath, 'utf8');
      assert.ok(!lockRaw.includes(canaryToken));

      const checkSarif = await runCli(
        [
          'check',
          '--config',
          cfgPath,
          '--lockfile',
          lockPath,
          '--allow-private-net',
          '--header-env',
          'remoteApi=Authorization:KLEM_AUTH',
          '--format',
          'sarif',
        ],
        { KLEM_AUTH: canaryToken }
      );
      assert.equal(checkSarif.code, 0, checkSarif.stderr);
      assert.ok(!checkSarif.stdout.includes(canaryToken));
      assert.ok(!checkSarif.stderr.includes(canaryToken));
    } finally {
      await new Promise<void>((resolve, reject) => srv.close((e) => (e ? reject(e) : resolve())));
      await rm(dir, { recursive: true, force: true });
    }
  });
});
