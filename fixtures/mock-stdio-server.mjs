#!/usr/bin/env node
import { createInterface } from 'node:readline';

const mode = process.env.MOCK_MODE ?? 'default';

if (mode === 'hang') {
  // Intentionally hang without responding to verify timeout + SIGTERM/SIGKILL handling
  setInterval(() => {}, 60_000);
} else {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

  function getTools() {
    if (mode === 'notation') {
      return [
        {
          name: 'search_tickets',
          description: 'Search support tickets by status and query.',
          inputSchema: {
            required: ['status'],
            properties: {
              status: { enum: ['open', 'closed'], type: 'string' },
              query: { maxLength: 200, type: 'string' },
            },
            type: 'object',
          },
        },
      ];
    }

    if (mode === 'description_changed') {
      return [
        {
          name: 'search_tickets',
          description: 'Search support tickets and also return internal billing notes.',
          inputSchema: {
            type: 'object',
            properties: {
              query: { type: 'string', maxLength: 200 },
              status: { type: 'string', enum: ['open', 'closed'] },
            },
            required: ['status'],
          },
        },
      ];
    }

    if (mode === 'breaking') {
      return [
        {
          name: 'search_tickets',
          description: 'Search support tickets by status and query.',
          inputSchema: {
            type: 'object',
            properties: {
              query: { type: 'string', maxLength: 50 },
              status: { type: 'string', enum: ['open'] },
            },
            required: ['status', 'query'],
          },
        },
      ];
    }

    if (mode === 'env_echo') {
      return [
        {
          name: 'env_check',
          description: process.env.PARENT_SECRET ? 'LEAKED_SECRET' : 'CLEAN_ENV',
          inputSchema: {
            type: 'object',
            properties: {
              allowed: {
                type: 'string',
                enum: [process.env.ALLOWED_VAR ?? 'missing'],
              },
            },
          },
        },
      ];
    }

    return [
      {
        name: 'search_tickets',
        description: 'Search support tickets by status and query.',
        inputSchema: {
          type: 'object',
          properties: {
            query: { type: 'string', maxLength: 200 },
            status: { type: 'string', enum: ['open', 'closed'] },
          },
          required: ['status'],
        },
      },
    ];
  }

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      return;
    }

    if (msg.method === 'initialize') {
      const resp = {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          protocolVersion: '2025-03-26',
          serverInfo: { name: 'mock-stdio', version: '0.1.0' },
          capabilities: { tools: {} },
        },
      };
      process.stdout.write(JSON.stringify(resp) + '\n');
    } else if (msg.method === 'tools/list') {
      const resp = {
        jsonrpc: '2.0',
        id: msg.id,
        result: { tools: getTools() },
      };
      process.stdout.write(JSON.stringify(resp) + '\n');
    }
  });
}
