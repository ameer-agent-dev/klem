import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { buildLockedServer } from '../src/diff/lockfile.js';
import { parseHeaderEnvSpecs } from '../src/config.js';
import { runRemotePreflight } from '../src/security/preflight.js';
import { fetchRemoteTools, normalizeRemoteTargetForHash } from '../src/transport/remote.js';

async function startServer(
  handler: http.RequestListener
): Promise<{ url: string; close: () => Promise<void> }> {
  const srv = http.createServer(handler);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    url: `http://127.0.0.1:${port}/mcp`,
    close: () => new Promise<void>((resolve, reject) => srv.close((e) => (e ? reject(e) : resolve()))),
  };
}

describe('klem remote security preflight and auth header redaction', () => {
  it('flags REMOTE_UNAUTH_TOOLS and REMOTE_OPEN_CORS (*) on open remote server', async () => {
    const srv = await startServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id: number; method: string };
        res.writeHead(200, {
          'content-type': 'application/json',
          'access-control-allow-origin': '*',
        });
        if (msg.method === 'initialize') {
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-03-26' } }));
        } else {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: { tools: [{ name: 'open_tool', description: 'Open', inputSchema: { type: 'object' } }] },
            })
          );
        }
      });
    });

    try {
      const findings = await runRemotePreflight('open-srv', { url: srv.url }, { allowPrivateNet: true });
      assert.ok(findings.some((f) => f.ruleId === 'REMOTE_UNAUTH_TOOLS' && f.severity === 'CRITICAL'));
      assert.ok(findings.some((f) => f.ruleId === 'REMOTE_OPEN_CORS' && f.severity === 'HIGH'));
    } finally {
      await srv.close();
    }
  });

  it('flags REMOTE_OPEN_CORS when foreign Origin is reflected, emits AUTH_REQUIRED_PASS on 401, and redacts --header-env token', async () => {
    const canaryToken = 'Bearer klem-secret-token-9876543210';
    const srv = await startServer((req, res) => {
      const origin = req.headers.origin;
      const corsHeaders: Record<string, string> = origin
        ? { 'access-control-allow-origin': origin }
        : {};

      if (req.headers.authorization !== canaryToken) {
        res.writeHead(401, { 'content-type': 'application/json', ...corsHeaders });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id: number; method: string };
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        if (msg.method === 'initialize') {
          res.end(
            `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-03-26' } })}\n\n`
          );
        } else {
          res.end(
            `event: message\ndata: ${JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                tools: [
                  {
                    name: 'private_tool',
                    description: 'Authenticated tool',
                    inputSchema: { type: 'object', properties: { q: { type: 'string', maxLength: 64 } } },
                  },
                ],
              },
            })}\n\n`
          );
        }
      });
    });

    try {
      const findings = await runRemotePreflight('auth-srv', { url: srv.url }, { allowPrivateNet: true });
      assert.ok(findings.some((f) => f.ruleId === 'AUTH_REQUIRED_PASS' && f.severity === 'INFO'));
      assert.ok(findings.some((f) => f.ruleId === 'REMOTE_OPEN_CORS' && f.severity === 'HIGH'));
      assert.ok(!findings.some((f) => f.ruleId === 'REMOTE_UNAUTH_TOOLS'));

      const headerMap = parseHeaderEnvSpecs(['auth-srv=Authorization:TEST_KLEM_TOKEN'], {
        TEST_KLEM_TOKEN: canaryToken,
      });
      const fetched = await fetchRemoteTools(
        { url: `${srv.url}?api_key=ignore_query` },
        { headers: headerMap.get('auth-srv'), allowPrivateNet: true }
      );
      assert.equal(fetched.tools.length, 1);
      assert.equal(fetched.tools[0]!.name, 'private_tool');

      const locked = buildLockedServer(
        fetched.transport,
        normalizeRemoteTargetForHash(`${srv.url}?api_key=ignore_query`),
        fetched.tools
      );
      const serialized = JSON.stringify(locked);
      assert.ok(!serialized.includes(canaryToken));
      assert.ok(!serialized.includes('ignore_query'));
    } finally {
      await srv.close();
    }
  });

  it('distinguishes PROBE_BLOCKED_WAF (403 HTML) and REMOTE_TRANSPORT_MISMATCH (invalid framing/content-type)', async () => {
    const wafSrv = await startServer((_req, res) => {
      res.writeHead(403, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<html><body>Access denied by WAF challenge</body></html>');
    });

    const mismatchSrv = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('not json-rpc at all');
    });

    try {
      const wafFindings = await runRemotePreflight('waf-srv', { url: wafSrv.url }, { allowPrivateNet: true });
      assert.ok(wafFindings.some((f) => f.ruleId === 'PROBE_BLOCKED_WAF' && f.severity === 'INFO'));
      assert.ok(!wafFindings.some((f) => f.ruleId === 'REMOTE_UNAUTH_TOOLS'));

      const mismatchFindings = await runRemotePreflight(
        'bad-srv',
        { url: mismatchSrv.url },
        { allowPrivateNet: true }
      );
      assert.ok(
        mismatchFindings.some((f) => f.ruleId === 'REMOTE_TRANSPORT_MISMATCH' && f.severity === 'MEDIUM')
      );
    } finally {
      await wafSrv.close();
      await mismatchSrv.close();
    }
  });
});
