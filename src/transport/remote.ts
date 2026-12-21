import { assertSafeUrl } from '../ssrf.js';
import type { RemoteServerConfig, ToolDefinition, TransportKind } from '../types.js';
import { TransportError } from './stdio.js';

const MAX_REDIRECTS = 5;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

export interface SafeHttpResponse {
  status: number;
  headers: Headers;
  bodyText: string;
  finalUrl: string;
}

export interface RemoteFetchResult {
  transport: Extract<TransportKind, 'streamable-http' | 'sse'>;
  tools: ToolDefinition[];
  rawSchemas: Map<string, string>;
}

export function normalizeRemoteTargetForHash(rawUrl: string): Record<string, unknown> {
  const parsed = new URL(rawUrl);
  return {
    origin: parsed.origin,
    pathname: parsed.pathname,
  };
}

export async function safeFetchWithRedirects(
  rawUrl: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body?: string;
    allowPrivateNet?: boolean;
    timeoutMs?: number;
  }
): Promise<SafeHttpResponse> {
  let currentUrl = rawUrl;
  const timeoutMs = init.timeoutMs ?? 10_000;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const safeUrl = await assertSafeUrl(currentUrl, {
      allowPrivateNet: init.allowPrivateNet,
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response: Response;
    try {
      response = await fetch(safeUrl.toString(), {
        method: init.method,
        headers: init.headers,
        body: init.body,
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch (err) {
      throw new TransportError(
        `HTTP request failed for ${safeUrl.origin}${safeUrl.pathname}: ${(err as Error).message}`
      );
    } finally {
      clearTimeout(timer);
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        throw new TransportError(`Redirect (${response.status}) missing Location header.`);
      }
      currentUrl = new URL(location, safeUrl).toString();
      continue;
    }

    const buf = Buffer.from(await response.arrayBuffer());
    if (buf.length > MAX_RESPONSE_BYTES) {
      throw new TransportError(`Remote response exceeded ${MAX_RESPONSE_BYTES} bytes.`);
    }

    return {
      status: response.status,
      headers: response.headers,
      bodyText: buf.toString('utf8'),
      finalUrl: safeUrl.toString(),
    };
  }

  throw new TransportError(`Exceeded maximum redirect hops (${MAX_REDIRECTS}).`);
}

export function parseJsonRpcResponse(
  bodyText: string,
  contentType: string
): Record<string, unknown> | null {
  const lowerCt = contentType.toLowerCase();
  if (lowerCt.includes('text/event-stream')) {
    const dataLines: string[] = [];
    for (const line of bodyText.split(/\r?\n/)) {
      if (line.startsWith('data:')) {
        const chunk = line.slice('data:'.length).trim();
        if (chunk) dataLines.push(chunk);
      }
    }
    for (let i = dataLines.length - 1; i >= 0; i--) {
      try {
        const parsed = JSON.parse(dataLines[i]!);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return parsed as Record<string, unknown>;
        }
      } catch {
        // continue checking prior SSE frames
      }
    }
    return null;
  }

  if (lowerCt.includes('application/json') || lowerCt === '') {
    try {
      const parsed = JSON.parse(bodyText);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return null;
    }
  }
  return null;
}

export async function fetchRemoteTools(
  config: RemoteServerConfig,
  options: {
    headers?: Record<string, string>;
    allowPrivateNet?: boolean;
    timeoutMs?: number;
  } = {}
): Promise<RemoteFetchResult> {
  const baseHeaders: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    ...(options.headers ?? {}),
  };

  const initResp = await safeFetchWithRedirects(config.url, {
    method: 'POST',
    headers: baseHeaders,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'klem', version: '0.1.0' },
      },
    }),
    allowPrivateNet: options.allowPrivateNet,
    timeoutMs: options.timeoutMs,
  });

  if (initResp.status < 200 || initResp.status >= 300) {
    throw new TransportError(`Remote initialize returned HTTP ${initResp.status}.`);
  }

  const sessionId = initResp.headers.get('mcp-session-id');
  const listHeaders: Record<string, string> = sessionId
    ? { ...baseHeaders, 'mcp-session-id': sessionId }
    : baseHeaders;

  const listResp = await safeFetchWithRedirects(initResp.finalUrl, {
    method: 'POST',
    headers: listHeaders,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
      params: {},
    }),
    allowPrivateNet: options.allowPrivateNet,
    timeoutMs: options.timeoutMs,
  });

  if (listResp.status < 200 || listResp.status >= 300) {
    throw new TransportError(`Remote tools/list returned HTTP ${listResp.status}.`);
  }

  const contentType = listResp.headers.get('content-type') ?? '';
  const rpc = parseJsonRpcResponse(listResp.bodyText, contentType);
  if (!rpc) {
    throw new TransportError(
      `Invalid JSON-RPC response framing (content-type: "${contentType || 'missing'}").`
    );
  }
  if (rpc.error) {
    throw new TransportError(`Remote tools/list JSON-RPC error: ${JSON.stringify(rpc.error)}`);
  }

  const resultObj =
    rpc.result && typeof rpc.result === 'object' ? (rpc.result as Record<string, unknown>) : null;
  const rawTools = Array.isArray(resultObj?.tools) ? resultObj.tools : null;
  if (!rawTools) {
    throw new TransportError('Remote tools/list response missing "tools" array.');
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

  const detectedTransport: Extract<TransportKind, 'streamable-http' | 'sse'> =
    config.transport ??
    (contentType.toLowerCase().includes('text/event-stream') ? 'sse' : 'streamable-http');

  return {
    transport: detectedTransport,
    tools,
    rawSchemas,
  };
}
