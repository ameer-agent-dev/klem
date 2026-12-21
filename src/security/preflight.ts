import { parseJsonRpcResponse, safeFetchWithRedirects } from '../transport/remote.js';
import type { RemoteServerConfig, SecurityFinding } from '../types.js';

const FOREIGN_ORIGIN = 'https://untrusted.example';

export async function runRemotePreflight(
  serverName: string,
  config: RemoteServerConfig,
  options: { allowPrivateNet?: boolean; timeoutMs?: number } = {}
): Promise<SecurityFinding[]> {
  const findings: SecurityFinding[] = [];

  const resp = await safeFetchWithRedirects(config.url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      origin: FOREIGN_ORIGIN,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/list',
      params: {},
    }),
    allowPrivateNet: options.allowPrivateNet,
    timeoutMs: options.timeoutMs,
  });

  // Check CORS regardless of auth status
  const acao = resp.headers.get('access-control-allow-origin')?.trim();
  if (acao === '*' || acao === FOREIGN_ORIGIN) {
    findings.push({
      ruleId: 'REMOTE_OPEN_CORS',
      severity: 'HIGH',
      server: serverName,
      message: `Remote MCP endpoint permits untrusted browser origins (Access-Control-Allow-Origin: ${acao}).`,
    });
  }

  const contentType = (resp.headers.get('content-type') ?? '').toLowerCase();

  // Distinguish WAF HTML 403 challenge vs API auth rejection
  if (resp.status === 403 && contentType.includes('text/html')) {
    findings.push({
      ruleId: 'PROBE_BLOCKED_WAF',
      severity: 'INFO',
      server: serverName,
      message:
        'Unauthenticated probe received HTTP 403 with text/html body (likely WAF or edge challenge rather than JSON API auth).',
    });
    return findings;
  }

  if (resp.status === 401 || resp.status === 403) {
    findings.push({
      ruleId: 'AUTH_REQUIRED_PASS',
      severity: 'INFO',
      server: serverName,
      message: `Unauthenticated tools/list probe rejected with HTTP ${resp.status}.`,
    });
    return findings;
  }

  if (resp.status === 405 || resp.status === 415) {
    findings.push({
      ruleId: 'REMOTE_TRANSPORT_MISMATCH',
      severity: 'MEDIUM',
      server: serverName,
      message: `Remote endpoint rejected MCP POST JSON-RPC with HTTP ${resp.status} (transport or method mismatch).`,
    });
    return findings;
  }

  if (resp.status >= 200 && resp.status < 300) {
    const rpc = parseJsonRpcResponse(resp.bodyText, contentType);
    if (!rpc || rpc.jsonrpc !== '2.0') {
      findings.push({
        ruleId: 'REMOTE_TRANSPORT_MISMATCH',
        severity: 'MEDIUM',
        server: serverName,
        message: `Remote endpoint returned HTTP ${resp.status} with unexpected content-type "${contentType || 'missing'}" or non-JSON-RPC payload.`,
      });
      return findings;
    }

    const resultObj =
      rpc.result && typeof rpc.result === 'object' ? (rpc.result as Record<string, unknown>) : null;
    if (Array.isArray(resultObj?.tools)) {
      findings.push({
        ruleId: 'REMOTE_UNAUTH_TOOLS',
        severity: 'CRITICAL',
        server: serverName,
        message: `Unauthenticated tools/list returned HTTP 200 with ${resultObj.tools.length} tool(s).`,
      });
    }
  } else {
    findings.push({
      ruleId: 'REMOTE_TRANSPORT_MISMATCH',
      severity: 'MEDIUM',
      server: serverName,
      message: `Unauthenticated probe received unexpected HTTP ${resp.status}.`,
    });
  }

  return findings;
}
