import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  ConnectorManager,
  ExternalTextProcessorConnector,
  HostRuntimeConnector,
  isBlockedIpAddress,
  resolveAndValidateOutboundUrl,
  safeOutboundFetch,
  WorkspaceInboxConnector,
  validateSafeOutboundUrl,
} from '../src/core/index.js';

describe('Domain 2 & Domain 8: Genuine Connectors, Disk I/O, SSRF Guard & External SDK', () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-conn-test-'));
  const exportsDir = path.join(tempRoot, 'exports');
  const inboxDir = path.join(tempRoot, 'inbox');

  after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('HostRuntimeConnector reports live node:os telemetry and exports real confined disk files', async () => {
    const manager = new ConnectorManager();
    const hostConn = new HostRuntimeConnector(exportsDir);
    await manager.registerConnector(hostConn);
    await manager.connectConnector(hostConn.connectorId);

    const report = await manager.testConnector(hostConn.connectorId);
    assert.equal(report.passed, true);

    const telemetry = await hostConn.invokeOperation({
      operationId: 'op.host.telemetry.read',
      input: {},
      correlationId: 'corr-tel-1',
      callerSystemId: 'sys.test',
    });
    assert.equal(telemetry.success, true);
    assert.equal(telemetry.output?.hostname, os.hostname());
    assert.equal(typeof telemetry.output?.cpuCount, 'number');
    assert.ok((telemetry.output?.totalMemMb as number) > 0);

    const content = JSON.stringify({ realDiskPayload: true, seq: 1 });
    const written = await hostConn.writeExportFile('telemetry-real.json', content);
    assert.equal(written.fileName, 'telemetry-real.json');
    assert.equal(fs.existsSync(path.join(exportsDir, 'telemetry-real.json')), true);

    const exported = await hostConn.invokeOperation({
      operationId: 'op.host.file.export',
      input: { fileName: 'telemetry-real.json' },
      correlationId: 'corr-exp-1',
      callerSystemId: 'sys.test',
    });
    assert.equal(exported.success, true);
    assert.equal(exported.output?.sha256, written.sha256);

    // Path traversal must be rejected
    await assert.rejects(() => hostConn.writeExportFile('../escape.txt', 'nope'));

    // Lifecycle disconnect & recover
    await manager.disconnectConnector(hostConn.connectorId);
    assert.equal(hostConn.getStatus(), 'disconnected');
    await manager.recoverConnector(hostConn.connectorId);
    assert.equal(hostConn.getStatus(), 'connected');
  });

  it('WorkspaceInboxConnector writes real bytes to disk and verifies SHA-256 from disk', async () => {
    const inboxConn = new WorkspaceInboxConnector(inboxDir);
    await inboxConn.initialize();
    await inboxConn.connect();

    const payload = Buffer.from('Verified real disk payload\n', 'utf8');
    const sha256 = crypto.createHash('sha256').update(payload).digest('hex');

    const received = await inboxConn.invokeOperation({
      operationId: 'op.inbox.file.receive',
      input: {
        fileName: 'received-note.txt',
        contentBase64: payload.toString('base64'),
        expectedSha256: sha256,
        sourceSystemId: 'sys.host.linux-runtime',
      },
      correlationId: 'corr-rcv-1',
      callerSystemId: 'sys.test',
    });
    assert.equal(received.success, true);
    assert.equal(fs.readFileSync(path.join(inboxDir, 'received-note.txt'), 'utf8'), 'Verified real disk payload\n');

    const verified = await inboxConn.invokeOperation({
      operationId: 'op.inbox.file.verify',
      input: { fileName: 'received-note.txt', expectedSha256: sha256 },
      correlationId: 'corr-ver-1',
      callerSystemId: 'sys.test',
    });
    assert.equal(verified.success, true);
    assert.equal(verified.output?.exists, true);
    assert.equal(verified.output?.integrityMatch, true);

    // Tampered expected checksum must fail
    const badCheck = await inboxConn.invokeOperation({
      operationId: 'op.inbox.file.receive',
      input: {
        fileName: 'corrupt.txt',
        contentBase64: payload.toString('base64'),
        expectedSha256: '0'.repeat(64),
        sourceSystemId: 'sys.host.linux-runtime',
      },
      correlationId: 'corr-bad-1',
      callerSystemId: 'sys.test',
    });
    assert.equal(badCheck.success, false);
    assert.equal(badCheck.error?.code, 'CHECKSUM_MISMATCH');
  });

  it('registers ExternalTextProcessorConnector via BaseConnector SDK without core edits', async () => {
    const manager = new ConnectorManager();
    const ext = new ExternalTextProcessorConnector();
    await manager.registerConnector(ext);
    await manager.connectConnector(ext.connectorId);

    const res = await ext.invokeOperation({
      operationId: 'op.sdk.normalize',
      input: { text: '  Hello   SoSC\tWorld  ' },
      correlationId: 'corr-sdk-1',
      callerSystemId: 'sys.test',
    });
    assert.equal(res.success, true);
    assert.equal(res.output?.normalized, 'Hello SoSC World');
    assert.equal(res.output?.wordCount, 3);
    assert.equal(String(res.output?.sha256).length, 64);
  });

  it('blocks loopback, private RFC1918, IPv4-mapped IPv6, DNS-to-private, and redirect-to-metadata SSRF targets', async () => {
    assert.equal(validateSafeOutboundUrl('http://127.0.0.1:3000/api').safe, false);
    assert.equal(validateSafeOutboundUrl('http://localhost/admin').safe, false);
    assert.equal(validateSafeOutboundUrl('http://169.254.169.254/latest/meta-data').safe, false);
    assert.equal(validateSafeOutboundUrl('http://10.0.0.5/internal').safe, false);
    assert.equal(validateSafeOutboundUrl('http://192.168.1.10/router').safe, false);
    assert.equal(validateSafeOutboundUrl('file:///etc/passwd').safe, false);
    assert.equal(validateSafeOutboundUrl('https://user:pass@httpbin.org/get').safe, false);
    assert.equal(validateSafeOutboundUrl('https://httpbin.org/get').safe, true);

    // IPv4-mapped IPv6 & IPv6 private ranges
    assert.equal(isBlockedIpAddress('::ffff:127.0.0.1').blocked, true);
    assert.equal(isBlockedIpAddress('::ffff:169.254.169.254').blocked, true);
    assert.equal(isBlockedIpAddress('::ffff:7f00:1').blocked, true);
    assert.equal(isBlockedIpAddress('fd00::1').blocked, true);
    assert.equal(isBlockedIpAddress('fe80::1').blocked, true);
    assert.equal(isBlockedIpAddress('93.184.216.34').blocked, false);

    // DNS resolution to private IP must be blocked even when hostname looks public
    const dnsRebindCheck = await resolveAndValidateOutboundUrl('https://public-looking.example.com/api', async () => [
      { address: '127.0.0.1', family: 4 },
    ]);
    assert.equal(dnsRebindCheck.safe, false);
    assert.match(dnsRebindCheck.reason ?? '', /blocked IP/i);

    // Redirect hop to cloud metadata endpoint must be blocked
    await assert.rejects(
      () =>
        safeOutboundFetch('https://public.example.com/start', {
          dnsLookup: async (host) => {
            if (host === 'public.example.com') return [{ address: '93.184.216.34', family: 4 }];
            return [{ address: '169.254.169.254', family: 4 }];
          },
          fetchImpl: async () =>
            new Response(null, {
              status: 302,
              headers: { Location: 'http://169.254.169.254/latest/meta-data' },
            }),
        }),
      /blocked|private|loopback|link-local/i
    );
  });
});
