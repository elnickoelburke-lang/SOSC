import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import {
  MultipathBondingReceiver,
  MultipathBondingSession,
  MultipathFrameType,
  SoSCPlatform,
  adbSyncProtocolAdapter,
  appleUsbMuxdProtocolAdapter,
  buildWakeOnLanMagicPacket,
  cloudEventsProtocolAdapter,
  decodeMultipathFrame,
  dtnBundleProtocolAdapter,
  encodeMultipathFrame,
  fastbootProtocolAdapter,
  grpcFrameProtocolAdapter,
  inspectHostMultipathCapabilities,
  natsJetStreamProtocolAdapter,
  sendWakeOnLanPacket,
  signWebhookPayload,
  verifyWebhookPayload,
  wakeOnLanProtocolAdapter,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function ingestVerifiedUsbDevice(platform: SoSCPlatform, deviceId: string, serialNumber: string) {
  await platform.udcr.ingestDiscoveredDevice({
    deviceId,
    displayName: `Pixel Test Unit (${serialNumber})`,
    discoverySource: 'usb_otg_host',
    usbVendorId: '18d1',
    usbProductId: '4ee7',
    serialNumber,
    manufacturerHint: 'Google',
    interfaces: ['usb', 'lan_ip'],
    endpointUri: `usb://${serialNumber}`,
    method: 'adb_usb_bulk',
  });
  await platform.udcr.advanceVerificationStage({
    deviceId,
    stage: 'permitted',
    method: 'adb_rsa_pubkey_confirmed',
    detail: 'User confirmed USB debugging key',
    grantedPermissions: ['adb_shell_readonly', 'device_diagnostics'],
  });
  await platform.udcr.advanceVerificationStage({
    deviceId,
    stage: 'connected',
    method: 'usb_bulk_transport',
    detail: 'Active USB transport verified',
  });
}

test('Master Integration 1: Strict Physical Target Lock fail-closed, verified transport failover, destructive approval gating & tamper-evident SHA-256 chain', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();
  try {
    await ingestVerifiedUsbDevice(platform, 'dev.pixel.01', 'SER-ALPHA-001');
    await ingestVerifiedUsbDevice(platform, 'dev.pixel.02', 'SER-BETA-002');

    // Acquire exclusive URAL-backed target lock on SER-ALPHA-001
    const lock = await platform.targetLocks.acquireTargetLock({
      deviceId: 'dev.pixel.01',
      actorId: 'operator.bench',
      expectedSerialNumber: 'SER-ALPHA-001',
      boundTransport: 'usb',
      boundEndpointUri: 'usb://SER-ALPHA-001',
    });
    assert.equal(lock.status, 'active');
    assert.equal(platform.arbitrator.isLeaseActive(lock.uralLeaseId), true);

    // Reject transport failover when alternate endpoint proves a DIFFERENT physical identity!
    const badFailover = await platform.targetLocks.failoverTransportForLockedTarget({
      lockId: lock.lockId,
      newTransport: 'lan_ip',
      newEndpointUri: 'tcp://192.168.1.99:5555',
      proofMethod: 'adb_tls_identity',
      probedIdentity: {
        deviceId: 'dev.pixel.02',
        serialNumber: 'SER-BETA-002',
        usbVendorIdHex: '0x18d1',
        usbProductIdHex: '0x4ee7',
      },
    });
    assert.equal(badFailover.switched, false);
    assert.match(badFailover.reason, /DENIED fail-closed/i);

    // Allow transport failover ONLY when alternate transport proves the EXACT SAME physical target identity
    const goodFailover = await platform.targetLocks.failoverTransportForLockedTarget({
      lockId: lock.lockId,
      newTransport: 'lan_ip',
      newEndpointUri: 'tcp://192.168.1.50:5555',
      proofMethod: 'adb_tls_identity',
      probedIdentity: {
        deviceId: 'dev.pixel.01',
        serialNumber: 'SER-ALPHA-001',
        usbVendorIdHex: '0x18d1',
        usbProductIdHex: '0x4ee7',
      },
    });
    assert.equal(goodFailover.switched, true);
    assert.equal(goodFailover.lock?.boundTransport, 'lan_ip');
    assert.equal(goodFailover.lock?.transportFailoverHistory.length, 1);

    // Issue single-use signed destructive approval & execute authorized destructive check
    const approval = await platform.targetLocks.issueDestructiveApproval({
      operationKind: 'firmware_flash',
      deviceId: 'dev.pixel.01',
      operatorId: 'operator.bench',
      justification: 'Verified bench security patch flash for SER-ALPHA-001',
    });
    const sha = crypto.createHash('sha256').update('verified-firmware-image').digest('hex');
    const authOk = await platform.targetLocks.authorizeDestructiveOperation({
      lockId: lock.lockId,
      approvalId: approval.approvalId,
      operationKind: 'firmware_flash',
      actorId: 'operator.bench',
      observedPresentSerials: ['SER-ALPHA-001', 'SER-BETA-002'],
      artifactSha256: sha,
    });
    assert.equal(authOk.authorized, true);

    // Reusing single-use approval MUST be denied
    const replayDenied = await platform.targetLocks.authorizeDestructiveOperation({
      lockId: lock.lockId,
      approvalId: approval.approvalId,
      operationKind: 'firmware_flash',
      actorId: 'operator.bench',
    });
    assert.equal(replayDenied.authorized, false);
    assert.equal(replayDenied.errorCode, 'APPROVAL_ALREADY_CONSUMED');

    // CRITICAL: When locked serial disappears while another serial is present, fail closed & NEVER switch targets!
    const disappeared = await platform.targetLocks.verifyActiveLock({
      lockId: lock.lockId,
      observedPresentSerials: ['SER-BETA-002'],
    });
    assert.equal(disappeared.valid, false);
    assert.equal(disappeared.errorCode, 'TARGET_DISAPPEARED_FAIL_CLOSED');
    assert.equal(platform.arbitrator.isLeaseActive(lock.uralLeaseId), false);

    // Run compliance audit lifecycle workflow & verify SHA-256 hash chain integrity
    const auditWf = await platform.targetLocks.runLifecycleWorkflow({
      deviceId: 'dev.pixel.01',
      workflow: 'compliance_audit',
      actorId: 'operator.bench',
    });
    assert.equal(auditWf.passed, true);
    const chain = platform.targetLocks.verifyEvidenceChainIntegrity();
    assert.equal(chain.valid, true);
    assert.ok(chain.totalRecords >= 4);

    // Disconnect handling breaks active target locks automatically
    const lock2 = await platform.targetLocks.acquireTargetLock({
      deviceId: 'dev.pixel.02',
      actorId: 'operator.bench',
      expectedSerialNumber: 'SER-BETA-002',
    });
    const disc = await platform.handleDeviceDisconnect('dev.pixel.02', 'USB cable unplugged', 'operator.bench');
    assert.deepEqual(disc.brokenTargetLockIds, [lock2.lockId]);
  } finally {
    await platform.close();
  }
});

test('Master Integration 2: UPF Native Device & Distributed Protocol Codecs + Signed Webhooks + SSRF Guard', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();
  try {
    const baseMsg = {
      universalId: 'm1',
      timestamp: new Date().toISOString(),
      sourceDeviceId: 'node.test',
      sourceProtocolId: 'test',
      sourceOsiLayer: 7 as const,
      messageClass: 'command' as const,
      topicOrTarget: 'device/1',
      action: 'inspect',
      attributes: {} as Record<string, unknown>,
      payloadHex: '',
      confidence: 1,
      verifiedStructure: true,
    };

    // 1. ADB Binary SYNC round-trip via UPF
    const adbRaw = adbSyncProtocolAdapter.encodeFromUniversal!({
      ...baseMsg,
      attributes: { command: 'STAT', path: '/data/local/tmp/test.bin' },
    });
    const adbDecoded = (await platform.upf.receiveAndDecode({ sourceDeviceId: 'dev.adb', rawBytes: adbRaw })).decoded!;
    assert.equal(adbDecoded.protocolId, 'adb_binary_sync');
    assert.equal(adbDecoded.fields.command, 'STAT');

    // 2. Fastboot protocol round-trip via UPF
    const fbRaw = fastbootProtocolAdapter.encodeFromUniversal!({
      ...baseMsg,
      attributes: { command: 'getvar:product' },
    });
    const fbDecoded = (await platform.upf.receiveAndDecode({ sourceDeviceId: 'dev.fb', rawBytes: fbRaw })).decoded!;
    assert.equal(fbDecoded.protocolId, 'android_fastboot');
    assert.equal(fbDecoded.fields.argument, 'getvar:product');

    // 3. Wake-on-LAN Magic Packet + link-local 169.254 SSRF block
    const wolRaw = buildWakeOnLanMagicPacket('AA:BB:CC:DD:EE:FF');
    assert.equal(wolRaw.length, 102);
    assert.equal(wakeOnLanProtocolAdapter.detectAndDecode(wolRaw)?.fields.targetMacAddress, 'AA:BB:CC:DD:EE:FF');
    await assert.rejects(
      () => sendWakeOnLanPacket({ macAddress: 'AA:BB:CC:DD:EE:FF', targetAddress: '169.254.169.254' }),
      /prohibited/i
    );

    // 4. Apple USBMuxd binary/plist framing
    const muxRaw = appleUsbMuxdProtocolAdapter.encodeFromUniversal!({
      ...baseMsg,
      attributes: { tag: 7, plistMessageType: 'ListDevices' },
    });
    const muxDecoded = (await platform.upf.receiveAndDecode({ sourceDeviceId: 'dev.ios', rawBytes: muxRaw })).decoded!;
    assert.equal(muxDecoded.protocolId, 'apple_usbmuxd');
    assert.equal(muxDecoded.fields.plistMessageType, 'ListDevices');

    // 5. CloudEvents v1.0
    const ceRaw = cloudEventsProtocolAdapter.encodeFromUniversal!({
      ...baseMsg,
      attributes: { type: 'org.sosc.device.telemetry', data: { tempC: 36.4 } },
    });
    const ceDecoded = (await platform.upf.receiveAndDecode({ sourceDeviceId: 'dev.ce', rawBytes: ceRaw })).decoded!;
    assert.equal(ceDecoded.protocolId, 'cloudevents_v1');

    // 6. NATS JetStream wire framing
    const natsRaw = natsJetStreamProtocolAdapter.encodeFromUniversal!({
      ...baseMsg,
      topicOrTarget: 'sosc.events.telemetry',
      payloadUtf8: '{"ok":true}',
    });
    const natsDecoded = (await platform.upf.receiveAndDecode({ sourceDeviceId: 'dev.nats', rawBytes: natsRaw })).decoded!;
    assert.equal(natsDecoded.protocolId, 'nats_jetstream');
    assert.equal(natsDecoded.fields.subject, 'sosc.events.telemetry');

    // 7. gRPC length-prefixed framing
    const grpcRaw = grpcFrameProtocolAdapter.encodeFromUniversal!({
      ...baseMsg,
      payloadHex: '089601',
    });
    const grpcDecoded = grpcFrameProtocolAdapter.detectAndDecode(grpcRaw);
    assert.equal(grpcDecoded?.protocolId, 'grpc_http2_frame');
    assert.equal(grpcDecoded?.fields.messageLength, 3);

    // 8. DTN BPv7 (RFC 9171) bundle framing
    const dtnRaw = dtnBundleProtocolAdapter.encodeFromUniversal!({
      ...baseMsg,
      topicOrTarget: 'lunar-relay',
      payloadUtf8: 'delayed-telemetry-payload',
    });
    const dtnDecoded = (await platform.upf.receiveAndDecode({ sourceDeviceId: 'dev.dtn', rawBytes: dtnRaw })).decoded!;
    assert.equal(dtnDecoded.protocolId, 'dtn_bpv7');
    assert.equal(dtnDecoded.fields.destinationEid, 'dtn://lunar-relay/sosc');

    // 9. HMAC-SHA256 replay-protected signed webhooks
    const nowSec = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({ event: 'lock.verified' });
    const signed = signWebhookPayload(body, 'test-webhook-secret', nowSec);
    assert.equal(verifyWebhookPayload(body, signed.signatureHeader, 'test-webhook-secret', { nowSec }).valid, true);
    assert.equal(
      verifyWebhookPayload(body, signed.signatureHeader, 'wrong-secret', { nowSec }).valid,
      false
    );
    assert.equal(
      verifyWebhookPayload(body, signed.signatureHeader, 'test-webhook-secret', { nowSec: nowSec + 900 }).valid,
      false
    );
  } finally {
    await platform.close();
  }
});

test('Master Integration 3: Windows Host-Agent Manager (PnP ingestion, USB conflict diagnosis, fail-closed WHQL & DSE policy)', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();
  try {
    const devMtp = {
      instanceId: 'USB\\VID_18D1&PID_4EE2\\SERWIN01',
      friendlyName: 'Pixel MTP Composite',
      vendorIdHex: '0x18d1',
      productIdHex: '0x4ee2',
      serialNumber: 'SERWIN01',
      boundServiceName: 'WUDFRd',
      driverFramework: 'UMDF' as const,
      signatureStatus: 'microsoft_inbox_signed' as const,
      winUsbInterfaceClaimed: false,
      pnpStatus: 'OK' as const,
    };

    const devWinUsb = {
      instanceId: 'USB\\VID_18D1&PID_4EE7\\SERWIN02',
      friendlyName: 'Android ADB WinUSB Interface',
      vendorIdHex: '0x18d1',
      productIdHex: '0x4ee7',
      serialNumber: 'SERWIN02',
      boundServiceName: 'WinUSB',
      driverFramework: 'WinUSB' as const,
      signatureStatus: 'whql_signed_verified' as const,
      winUsbInterfaceClaimed: true,
      pnpStatus: 'OK' as const,
    };

    const ingested = await platform.windowsAgent.ingestWindowsAgentReport({
      agentId: 'win-bench-01',
      hostname: 'LAB-WIN11-01',
      windowsVersion: '10.0.26100',
      architecture: 'x64',
      runningAsService: true,
      elevatedAdminVerified: true,
      driverSignatureEnforcementEnabled: true,
      secureBootEnabled: true,
      wmiCimAvailable: true,
      setupApiAvailable: true,
      ioctlBridgeEnabled: true,
      pnpDevices: [devMtp, devWinUsb],
    });
    assert.equal(ingested.ingestedDeviceIds.length, 2);
    assert.equal(ingested.conflictCount, 1);

    // Diagnose competing MTP WUDFRd driver conflict safely without recommending DSE bypass
    const conflict = platform.windowsAgent.diagnoseUsbDriverOwnershipConflict(devMtp, 'winusb_bulk');
    assert.equal(conflict.conflictDetected, true);
    assert.equal(conflict.conflictKind, 'competing_mtp_wudfrd_driver');
    assert.equal(conflict.canClaimWinUsbDirectly, false);

    // Validate signed vs unsigned driver packages fail-closed
    const validSha = 'a'.repeat(64);
    const unsignedCheck = await platform.windowsAgent.validateSignedDriverPackage({
      driverName: 'untrusted_kernel.sys',
      framework: 'KMDF',
      signatureStatus: 'unsigned_rejected',
      sha256Digest: validSha,
    });
    assert.equal(unsignedCheck.allowed, false);
    assert.equal(unsignedCheck.driverSigningBypassProhibited, true);

    const signedCheck = await platform.windowsAgent.validateSignedDriverPackage({
      driverName: 'oem_winusb_whql.inf',
      framework: 'WinUSB',
      signatureStatus: 'whql_signed_verified',
      sha256Digest: validSha,
    });
    assert.equal(signedCheck.allowed, true);

    // Authorized Windows operation acquires exclusive URAL lease
    const plan = await platform.windowsAgent.planAuthorizedWindowsOperation({
      agentId: 'win-bench-01',
      instanceId: devWinUsb.instanceId,
      operationKind: 'winusb_claim_inspect',
      actorId: 'operator.bench',
    });
    assert.equal(plan.authorized, true);
    assert.ok(plan.uralLeaseId);

    // Agent with DSE disabled MUST be refused fail-closed!
    await platform.windowsAgent.ingestWindowsAgentReport({
      agentId: 'win-unsafe-02',
      hostname: 'UNSAFE-TEST',
      windowsVersion: '10.0.22631',
      architecture: 'x64',
      runningAsService: true,
      elevatedAdminVerified: true,
      driverSignatureEnforcementEnabled: false,
      secureBootEnabled: false,
      wmiCimAvailable: true,
      setupApiAvailable: true,
      ioctlBridgeEnabled: true,
      pnpDevices: [devWinUsb],
    });
    const unsafePlan = await platform.windowsAgent.planAuthorizedWindowsOperation({
      agentId: 'win-unsafe-02',
      instanceId: devWinUsb.instanceId,
      operationKind: 'winusb_claim_inspect',
      actorId: 'operator.bench',
    });
    assert.equal(unsafePlan.authorized, false);
    assert.match(unsafePlan.reason, /Driver Signature Enforcement/i);
  } finally {
    await platform.close();
  }
});

test('Master Integration 4: Live Multi-Socket UDP SMBP v1 Multipath Bonding (Weighted Striping, XOR-FEC Recovery, Redundant Mode, Mid-Stream Path Removal & CRC-32 Rejection)', async () => {
  // Honest host multipath inspection
  const hostCaps = inspectHostMultipathCapabilities();
  assert.equal(hostCaps.smbpUserSpaceBondingReady, true);
  assert.ok(typeof hostCaps.honestSummary === 'string' && hostCaps.honestSummary.length > 20);

  // CRC-32 corruption detection check
  const sampleWire = encodeMultipathFrame({
    version: 1,
    frameType: MultipathFrameType.DATA,
    flags: 0,
    connectionId: 42n,
    streamId: 1,
    globalSeq: 0,
    blockId: 0,
    dataShards: 4,
    parityShards: 1,
    shardIndex: 0,
    pathIdHash: 1234,
    payload: Buffer.from('hello-multipath', 'utf8'),
  });
  assert.equal(decodeMultipathFrame(sampleWire).valid, true);
  const corrupted = Buffer.from(sampleWire);
  corrupted[corrupted.length - 6]! ^= 0xff;
  assert.equal(decodeMultipathFrame(corrupted).valid, false);

  // 1) Weighted Striping + Deterministic 1-shard-per-block loss recovered via XOR-FEC (no retransmit!)
  const droppedBlocks = new Set<number>();
  const receiver = new MultipathBondingReceiver({
    dropPredicate: (frame) => {
      if (frame.frameType === MultipathFrameType.DATA && frame.shardIndex === 1 && !droppedBlocks.has(frame.blockId)) {
        droppedBlocks.add(frame.blockId);
        return true; // deterministically drop shard 1 of every block!
      }
      return false;
    },
  });
  const endpoints = await receiver.bindSubflowListeners(['subflow-a', 'subflow-b', 'subflow-c']);
  const session = new MultipathBondingSession(endpoints);

  try {
    const payload = crypto.randomBytes(6400);
    const recvPromise = receiver.waitForStream(1, 5000);
    const sendRes = await session.sendBondedStream({
      payload,
      mode: 'weighted_striping',
      shardSizeBytes: 256,
      dataShardsPerBlock: 4,
      enableXorFec: true,
      retransmitLostShards: false, // proves pure XOR-FEC recovered every dropped shard!
    });
    const recvRes = await recvPromise;
    assert.equal(recvRes.sha256Verified, true);
    assert.equal(recvRes.payload.equals(payload), true);
    assert.ok(recvRes.distinctPathsObserved >= 2);
    assert.ok(recvRes.fecRecoveredShards >= 1);
    assert.ok(sendRes.distinctPathsUtilized >= 2);

    // 2) Duplicate redundant mode ignores duplicates cleanly
    const payload2 = crypto.randomBytes(1500);
    const recv2Promise = receiver.waitForStream(2, 5000);
    await session.sendBondedStream({
      payload: payload2,
      mode: 'duplicate_redundant',
      shardSizeBytes: 256,
      dataShardsPerBlock: 3,
      enableXorFec: false,
    });
    const recv2 = await recv2Promise;
    assert.equal(recv2.sha256Verified, true);
    assert.ok(recv2.duplicateFramesIgnored > 0);

    // 3) Mid-stream path removal continuity
    const payload3 = crypto.randomBytes(4096);
    const recv3Promise = receiver.waitForStream(3, 5000);
    await session.sendBondedStream({
      payload: payload3,
      mode: 'weighted_striping',
      shardSizeBytes: 256,
      dataShardsPerBlock: 4,
      enableXorFec: true,
      retransmitLostShards: true,
      onBlockSent: (blkId) => {
        if (blkId === 1) session.removePath('subflow-c');
      },
    });
    const recv3 = await recv3Promise;
    assert.equal(recv3.sha256Verified, true);
    assert.equal(session.listPaths().length, 2);
  } finally {
    await session.close();
    await receiver.close();
  }
});

test('Master Integration 5: Distributed Extensions (CRDT, Linda Tuple Space, DTN Queue, OTP Supervision, OTLP & MCP)', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();
  try {
    const ext = platform.distributedExtensions;

    // CRDT LWW-Map + PN-Counter convergence
    await ext.crdt.setRegister('fleet.mode', 'bonded', 1000);
    ext.crdt.incrementCounter('fleet.ops', 5);
    ext.crdt.incrementCounter('fleet.ops', -2);
    assert.equal(ext.crdt.getCounterValue('fleet.ops'), 3);
    const merged = await ext.crdt.mergeSnapshot([
      { key: 'fleet.mode', value: 'recovery', timestampMs: 2000, nodeId: 'peer.remote', deleted: false },
    ]);
    assert.equal(merged.mergedCount, 1);
    assert.equal(ext.crdt.getActiveValues()['fleet.mode'], 'recovery');
    ext.crdt.mergeCounterState('fleet.ops', { 'peer.remote': 4 }, {});
    assert.equal(ext.crdt.getCounterValue('fleet.ops'), 7);

    // Linda Tuple Space out / rd / take
    await ext.tupleSpace.out('jobs', { kind: 'diag', deviceId: 'dev.1', priority: 10 }, 'operator.1');
    assert.equal(ext.tupleSpace.rd('jobs', { kind: 'diag' }).length, 1);
    const taken = await ext.tupleSpace.take('jobs', { deviceId: 'dev.1' });
    assert.equal(taken?.fields.priority, 10);
    assert.equal(ext.tupleSpace.rd('jobs', { deviceId: 'dev.1' }).length, 0);

    // DTN store-and-forward flush
    await ext.dtnQueue.enqueue({
      sourceEid: 'dtn://local/sosc',
      destinationEid: 'dtn://remote/sosc',
      payload: Buffer.from('queued-msg', 'utf8'),
    });
    const flushed = await ext.dtnQueue.flushForDestination('dtn://remote/sosc', async () => true);
    assert.equal(flushed.deliveredCount, 1);

    // OTP Supervision Tree restart & escalation
    let restartHooks = 0;
    ext.supervisor.registerWorker({
      workerId: 'worker.usb',
      maxRestarts: 2,
      windowMs: 10_000,
      onRestart: () => {
        restartHooks++;
      },
    });
    assert.equal((await ext.supervisor.reportWorkerCrash('worker.usb', 'transient IO')).action, 'restarted');
    assert.equal((await ext.supervisor.reportWorkerCrash('worker.usb', 'transient IO 2')).action, 'restarted');
    assert.equal((await ext.supervisor.reportWorkerCrash('worker.usb', 'persistent fault')).action, 'escalated');
    assert.equal(restartHooks, 2);

    // OpenTelemetry spans & metrics
    const sp = ext.telemetry.startSpan('sosc.master.test', { component: 'integration' });
    sp.end('OK');
    ext.telemetry.incrementMetric('sosc.checks.passed', 1);
    const otlp = ext.telemetry.exportOtlpSnapshot();
    assert.equal(otlp.totalSpansRecorded, 1);
    assert.equal(otlp.metrics['sosc.checks.passed'], 1);

    // MCP tool descriptors export
    const mcp = ext.exportMcpToolDescriptors([
      {
        systemId: 'sys.bench',
        capabilityId: 'cap.diag',
        description: 'Diagnostics',
        verificationStatus: 'verified',
        operations: [{ operationId: 'run_check', description: 'Run check' }],
      },
    ]);
    assert.equal(mcp.tools.length, 1);
    assert.equal(mcp.tools[0]?.name, 'sys_bench__run_check');
  } finally {
    await platform.close();
  }
});

test('Master Integration 6: Live HTTP API Security (401 unauthenticated rejection on new mutation routes + authenticated round-trips)', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();
  const app = express();
  app.use(express.json());
  const { router } = createApiRouter(platform, { passcodeOverride: 'test-passcode-999' });
  app.use('/api/v1', router);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}/api/v1`;

  try {
    // Unauthenticated mutation requests MUST return 401
    for (const path of [
      '/target-locks/acquire',
      '/windows-agent/report',
      '/network/wake-on-lan',
      '/distributed-extensions/crdt',
      '/dacp/recovery/provision',
    ]) {
      const res = await fetch(`${baseUrl}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(res.status, 401, `Expected 401 on unauthenticated POST ${path}`);
    }

    // Authenticate operator session
    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'test-passcode-999', operatorId: 'op.verify' }),
    });
    assert.equal(loginRes.status, 200);
    const loginJson = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${loginJson.token}`,
    };

    // Authenticated DACP recovery provision + overview check
    const provRes = await fetch(`${baseUrl}/dacp/recovery/provision`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ threshold: 2, custodians: ['cust.a', 'cust.b', 'cust.c'] }),
    });
    assert.equal(provRes.status, 201);
    const overviewRes = await fetch(`${baseUrl}/dacp/overview`);
    assert.equal(overviewRes.status, 200);
    const overview = (await overviewRes.json()) as { specification: string; recovery: { provisioned: boolean } };
    assert.equal(overview.specification, 'DACP-TARR-1.0');
    assert.equal(overview.recovery.provisioned, true);

    // Multipath capabilities & distributed extensions overview
    const mpRes = await fetch(`${baseUrl}/network/multipath/capabilities`);
    assert.equal(mpRes.status, 200);
    const distRes = await fetch(`${baseUrl}/distributed-extensions`);
    assert.equal(distRes.status, 200);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await platform.close();
  }
});
