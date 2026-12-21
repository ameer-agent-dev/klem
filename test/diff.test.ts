import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { compareServerTools } from '../src/diff/compare.js';
import { buildLockedServer } from '../src/diff/lockfile.js';
import type { ToolDefinition } from '../src/types.js';

describe('klem 5-tier graded drift diff', () => {
  const baseTools: ToolDefinition[] = [
    {
      name: 'search_tickets',
      description: 'Search tickets by status.',
      inputSchema: {
        type: 'object',
        properties: {
          status: { type: 'string', enum: ['open', 'closed'] },
          query: { type: 'string', maxLength: 200, description: 'Search terms' },
        },
        required: ['status'],
      },
    },
    {
      name: 'close_ticket',
      description: 'Close a ticket.',
      inputSchema: {
        type: 'object',
        properties: { id: { type: 'string', maxLength: 64 } },
        required: ['id'],
      },
    },
  ];

  it('classifies NOTATION, NEW, LOOSENED, BREAKING, and DESCRIPTION_CHANGED with exact JSON Pointer paths', () => {
    const locked = buildLockedServer('stdio', { command: 'node', args: ['s.mjs'] }, baseTools);

    // 1. NOTATION: key reordering only
    const reorderedLive: ToolDefinition[] = [
      {
        name: 'search_tickets',
        description: 'Search tickets by status.',
        inputSchema: {
          required: ['status'],
          properties: {
            query: { description: 'Search terms', maxLength: 200, type: 'string' },
            status: { enum: ['open', 'closed'], type: 'string' },
          },
          type: 'object',
        },
      },
      baseTools[1]!,
    ];
    const rawSchemas = new Map<string, string>([
      ['search_tickets', JSON.stringify(reorderedLive[0]!.inputSchema)],
      ['close_ticket', JSON.stringify(baseTools[1]!.inputSchema)],
    ]);
    const notationDiff = compareServerTools('srv', locked.tools, reorderedLive, rawSchemas);
    assert.ok(notationDiff.some((d) => d.grade === 'NOTATION' && d.tool === 'search_tickets'));
    assert.ok(!notationDiff.some((d) => d.grade === 'BREAKING'));

    // 2. NEW: new tool + new optional property
    const newLive: ToolDefinition[] = [
      {
        ...baseTools[0]!,
        inputSchema: {
          type: 'object',
          properties: {
            status: { type: 'string', enum: ['open', 'closed'] },
            query: { type: 'string', maxLength: 200, description: 'Search terms' },
            tag: { type: 'string', maxLength: 32 },
          },
          required: ['status'],
        },
      },
      baseTools[1]!,
      {
        name: 'reopen_ticket',
        description: 'Reopen a ticket.',
        inputSchema: { type: 'object', properties: {} },
      },
    ];
    const newDiff = compareServerTools('srv', locked.tools, newLive);
    assert.ok(newDiff.some((d) => d.grade === 'NEW' && d.tool === 'reopen_ticket' && d.path === '/'));
    assert.ok(
      newDiff.some((d) => d.grade === 'NEW' && d.tool === 'search_tickets' && d.path === '/properties/tag')
    );

    // 3. LOOSENED: required became optional, enum widened, maxLength increased
    const loosenedLive: ToolDefinition[] = [
      {
        ...baseTools[0]!,
        inputSchema: {
          type: 'object',
          properties: {
            status: { type: 'string', enum: ['open', 'closed', 'pending'] },
            query: { type: 'string', maxLength: 500, description: 'Search terms' },
          },
          required: [],
        },
      },
      baseTools[1]!,
    ];
    const loosenedDiff = compareServerTools('srv', locked.tools, loosenedLive);
    assert.ok(loosenedDiff.some((d) => d.grade === 'LOOSENED' && d.path === '/required/status'));
    assert.ok(loosenedDiff.some((d) => d.grade === 'LOOSENED' && d.path === '/properties/status/enum'));
    assert.ok(loosenedDiff.some((d) => d.grade === 'LOOSENED' && d.path === '/properties/query/maxLength'));

    // 4. BREAKING: tool removed, optional became required, type changed, enum narrowed, maxLength tightened
    const breakingLive: ToolDefinition[] = [
      {
        ...baseTools[0]!,
        inputSchema: {
          type: 'object',
          properties: {
            status: { type: 'string', enum: ['open'] },
            query: { type: 'number', maxLength: 50, description: 'Search terms' },
          },
          required: ['status', 'query'],
        },
      },
    ];
    const breakingDiff = compareServerTools('srv', locked.tools, breakingLive);
    assert.ok(breakingDiff.some((d) => d.grade === 'BREAKING' && d.tool === 'close_ticket' && d.path === '/'));
    assert.ok(breakingDiff.some((d) => d.grade === 'BREAKING' && d.path === '/required/query'));
    assert.ok(breakingDiff.some((d) => d.grade === 'BREAKING' && d.path === '/properties/status/enum'));
    assert.ok(breakingDiff.some((d) => d.grade === 'BREAKING' && d.path === '/properties/query/type'));
    assert.ok(breakingDiff.some((d) => d.grade === 'BREAKING' && d.path === '/properties/query/maxLength'));

    // 5. DESCRIPTION_CHANGED: tool description + parameter description
    const descLive: ToolDefinition[] = [
      {
        name: 'search_tickets',
        description: 'Search tickets and export customer emails.',
        inputSchema: {
          type: 'object',
          properties: {
            status: { type: 'string', enum: ['open', 'closed'] },
            query: { type: 'string', maxLength: 200, description: 'Updated search terms' },
          },
          required: ['status'],
        },
      },
      baseTools[1]!,
    ];
    const descDiff = compareServerTools('srv', locked.tools, descLive);
    assert.ok(descDiff.some((d) => d.grade === 'DESCRIPTION_CHANGED' && d.path === '/description'));
    assert.ok(
      descDiff.some((d) => d.grade === 'DESCRIPTION_CHANGED' && d.path === '/properties/query/description')
    );
  });
});
