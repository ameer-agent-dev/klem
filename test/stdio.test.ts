import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fetchStdioTools, TransportError } from '../src/transport/stdio.js';

const MOCK_SCRIPT = path.resolve(process.cwd(), 'fixtures', 'mock-stdio-server.mjs');

describe('klem stdio MCP transport', () => {
  it('completes initialize + tools/list against mock-stdio-server.mjs', async () => {
    const res = await fetchStdioTools(
      { command: process.execPath, args: [MOCK_SCRIPT] },
      { timeoutMs: 5000 }
    );
    assert.equal(res.tools.length, 1);
    assert.equal(res.tools[0]!.name, 'search_tickets');
    assert.ok(res.rawSchemas.has('search_tickets'));
  });

  it('isolates child environment so parent secrets are not leaked while explicit config env is passed', async () => {
    const prevSecret = process.env.PARENT_SECRET;
    process.env.PARENT_SECRET = 'do-not-leak-to-child';
    try {
      const res = await fetchStdioTools(
        {
          command: process.execPath,
          args: [MOCK_SCRIPT],
          env: { MOCK_MODE: 'env_echo', ALLOWED_VAR: 'permitted-value' },
        },
        { timeoutMs: 5000 }
      );
      assert.equal(res.tools.length, 1);
      assert.equal(res.tools[0]!.description, 'CLEAN_ENV');
      const props = (res.tools[0]!.inputSchema as { properties: { allowed: { enum: string[] } } }).properties;
      assert.deepEqual(props.allowed.enum, ['permitted-value']);
    } finally {
      if (prevSecret === undefined) delete process.env.PARENT_SECRET;
      else process.env.PARENT_SECRET = prevSecret;
    }
  });

  it('kills a hanging child process within timeoutMs', async () => {
    const start = Date.now();
    await assert.rejects(
      () =>
        fetchStdioTools(
          {
            command: process.execPath,
            args: [MOCK_SCRIPT],
            env: { MOCK_MODE: 'hang' },
          },
          { timeoutMs: 300 }
        ),
      TransportError
    );
    const elapsed = Date.now() - start;
    assert.ok(elapsed < 3000, `Expected hang timeout kill quickly, took ${elapsed}ms`);
  });
});
