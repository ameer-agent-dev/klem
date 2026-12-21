import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { assertSafeUrl, isPrivateOrRestrictedIp, SsrfBlockedError } from '../src/ssrf.js';

describe('klem SSRF protection', () => {
  it('blocks loopback, RFC1918, metadata/link-local, CGNAT, IPv6 loopback, and non-http schemes', async () => {
    const blockedUrls = [
      'http://127.0.0.1:8080/mcp',
      'http://localhost:3000/mcp',
      'http://10.0.0.5/mcp',
      'http://172.16.5.4/mcp',
      'http://192.168.1.10/mcp',
      'http://169.254.169.254/latest/meta-data/',
      'http://100.64.0.1/mcp',
      'http://[::1]/mcp',
      'http://[::ffff:127.0.0.1]/mcp',
      'file:///etc/passwd',
      'ftp://example.com/mcp',
    ];

    for (const url of blockedUrls) {
      await assert.rejects(() => assertSafeUrl(url), SsrfBlockedError, `Expected SSRF block for ${url}`);
    }
  });

  it('classifies private, link-local, ULA, unspecified, and IPv4-mapped IPv6 addresses', () => {
    assert.equal(isPrivateOrRestrictedIp('127.0.0.1'), true);
    assert.equal(isPrivateOrRestrictedIp('10.1.2.3'), true);
    assert.equal(isPrivateOrRestrictedIp('172.31.255.254'), true);
    assert.equal(isPrivateOrRestrictedIp('192.168.0.1'), true);
    assert.equal(isPrivateOrRestrictedIp('169.254.169.254'), true);
    assert.equal(isPrivateOrRestrictedIp('100.64.1.1'), true);
    assert.equal(isPrivateOrRestrictedIp('0.0.0.0'), true);
    assert.equal(isPrivateOrRestrictedIp('::1'), true);
    assert.equal(isPrivateOrRestrictedIp('fe80::1'), true);
    assert.equal(isPrivateOrRestrictedIp('fc00::1'), true);
    assert.equal(isPrivateOrRestrictedIp('::ffff:169.254.169.254'), true);
    assert.equal(isPrivateOrRestrictedIp('93.184.216.34'), false);
    assert.equal(isPrivateOrRestrictedIp('2606:2800:220:1:248:1893:25c8:1946'), false);
  });

  it('allows http://127.0.0.1 only when allowPrivateNet is explicitly true, while still blocking file://', async () => {
    const allowed = await assertSafeUrl('http://127.0.0.1:8787/mcp', { allowPrivateNet: true });
    assert.equal(allowed.hostname, '127.0.0.1');

    await assert.rejects(
      () => assertSafeUrl('file:///etc/passwd', { allowPrivateNet: true }),
      SsrfBlockedError
    );
  });
});
