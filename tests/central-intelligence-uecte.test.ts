import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  FileSystemStorageAdapter,
  SoSCPlatform,
  inspectBinaryHeaderBuffer,
  probeHeterogeneousHardware,
  verifyHeaderAgainstManifest,
  ORCHESTRATOR_SYSTEM_ID,
  UMADE_CAPABILITY_ID,
  UMADE_SYSTEM_ID,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';
import {
  deriveEverydayBrainState,
  getEverydayDeviceStatus,
  getFriendlyDeviceName,
  humanizeAuditEvent,
} from '../src/client/utils/everydayLanguage.js';

function makeElf64Header(eMachine: number, littleEndian = true): Buffer {
  const buf = Buffer.alloc(64, 0);
  buf[0] = 0x7f;
  buf[1] = 0x45; // 'E'
  buf[2] = 0x4c; // 'L'
  buf[3] = 0x46; // 'F'
  buf[4] = 2; // ELF64
  buf[5] = littleEndian ? 1 : 2;
  buf[6] = 1;
  if (littleEndian) buf.writeUInt16LE(eMachine, 18);
  else buf.writeUInt16BE(eMachine, 18);
  return buf;
}

function makePe64Header(machine: number): Buffer {
  const buf = Buffer.alloc(128, 0);
  buf[0] = 0x4d; // 'M'
  buf[1] = 0x5a; // 'Z'
  const peOffset = 0x40;
  buf.writeUInt32LE(peOffset, 0x3c);
  buf[peOffset] = 0x50; // 'P'
  buf[peOffset + 1] = 0x45; // 'E'
  buf[peOffset + 2] = 0x00;
  buf[peOffset + 3] = 0x00;
  buf.writeUInt16LE(machine, peOffset + 4);
  buf.writeUInt16LE(0x20b, peOffset + 24); // PE32+
  return buf;
}

function makeMacho64Header(cputype: number): Buffer {
  const buf = Buffer.alloc(32, 0);
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(cputype, 4);
  return buf;
}

function makeUniversalFatMachoHeader(cputypes: number[]): Buffer {
  const buf = Buffer.alloc(8 + cputypes.length * 20, 0);
  buf.writeUInt32BE(0xcafebabe, 0);
  buf.writeUInt32BE(cputypes.length, 4);
  cputypes.forEach((ct, idx) => {
    buf.writeUInt32BE(ct >>> 0, 8 + idx * 20);
  });
  return buf;
}

function makeApkZipHeader(entries: string[]): Buffer {
  const header = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
  return Buffer.concat([header, Buffer.from(entries.join('\0'), 'latin1')]);
}

describe('Central Intelligence, UECTE, Live Device Sessions, SSE & Everyday Mode', () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-ci-uecte-test-'));
  let platform: SoSCPlatform;
  let apiServer: http.Server;
  let apiBaseUrl: string;
  let mockPeerServer: http.Server;
  let mockPeerBaseUrl: string;
  let mockTcpServer: net.Server;
  let mockTcpPort: number;

  before(async () => {
    // 1. Start a real external HTTP UDCA peer server on loopback
    mockPeerServer = http.createServer((req, res) => {
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/v1/udca/node-manifest') {
        res.end(
          JSON.stringify({
            nodeId: 'node.lab.android-peer-01',
            displayName: 'Lab Android Peer',
            platform: 'android/arm64',
            udcaVersion: '1.1.0',
          })
        );
        return;
      }
      if (req.url === '/api/v1/overview') {
        res.end(
          JSON.stringify({
            status: 'operational',
            batteryPct: 84,
            memoryFreeMb: 3420,
          })
        );
        return;
      }
      if (req.url === '/api/v1/capabilities') {
        res.end(
          JSON.stringify({
            capabilities: [
              { capabilityId: 'cap.android.camera', name: 'Camera' },
              { capabilityId: 'cap.android.storage', name: 'Storage' },
            ],
          })
        );
        return;
      }
      if (req.url === '/api/v1/eac/commands' && req.method === 'POST') {
        let body = '';
        req.on('data', (chunk) => {
          body += chunk;
        });
        req.on('end', () => {
          res.end(
            JSON.stringify({
              accepted: true,
              receivedPayload: JSON.parse(body || '{}'),
            })
          );
        });
        return;
      }
      if (req.url === '/api/v1/umade/select' && req.method === 'POST') {
        res.end(JSON.stringify({ selectedMode: 'native', accepted: true }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });
    await new Promise<void>((resolve) => {
      mockPeerServer.listen(0, '127.0.0.1', () => {
        const addr = mockPeerServer.address();
        if (addr && typeof addr === 'object') {
          mockPeerBaseUrl = `http://127.0.0.1:${addr.port}`;
        }
        resolve();
      });
    });

    // 2. Start a real external TCP socket device server on loopback
    mockTcpServer = net.createServer((socket) => {
      socket.on('data', (chunk) => {
        const text = chunk.toString('utf8').trim();
        socket.write(`PONG:DEVICE-OK:${text}\r\n`);
      });
    });
    await new Promise<void>((resolve) => {
      mockTcpServer.listen(0, '127.0.0.1', () => {
        const addr = mockTcpServer.address();
        if (addr && typeof addr === 'object') {
          mockTcpPort = addr.port;
        }
        resolve();
      });
    });

    // 3. Boot real SoSCPlatform + Express REST/SSE API server
    platform = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(tempRoot, 'data')),
      workspaceRoot: path.join(tempRoot, 'workspace'),
      allowPrivateLanFederation: true,
    });
    await platform.initialize();

    const app = express();
    app.use(express.json());
    const { router, sessionGuard } = createApiRouter(platform, { passcodeOverride: '' });
    await sessionGuard.hydrate();
    app.use('/api/v1', router);

    await new Promise<void>((resolve) => {
      apiServer = app.listen(0, '127.0.0.1', () => {
        const addr = apiServer.address();
        if (addr && typeof addr === 'object') {
          apiBaseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
        }
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    await new Promise<void>((resolve) => mockPeerServer.close(() => resolve()));
    await new Promise<void>((resolve) => mockTcpServer.close(() => resolve()));
    await platform.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('connects a real external HTTP UDCA peer device and executes live read operations via EAC + Audit', async () => {
    const connected = await platform.connectDiscoveredDevice({
      systemId: 'sys.peer.live-test',
      name: 'Live Lab Android Peer',
      classification: 'hardware_device',
      transportKind: 'udca_peer_http',
      endpointUri: mockPeerBaseUrl,
      discoveredVia: 'lan_udca_test',
    });

    assert.equal(connected.session.sessionVerified, true);
    assert.equal(connected.session.executionReadiness, 'executable');
    assert.equal(connected.operations.length, 4);

    const profile = platform.eac.getDeviceOperationalProfile('sys.peer.live-test');
    assert.ok(profile);
    assert.equal(profile.sessionVerified, true);
    assert.equal(profile.executionReadiness, 'executable');
    assert.equal(profile.operations.length, 4);

    const infoExec = await platform.eac.submitCommand({
      title: 'Inspect live peer device info',
      requestedBy: 'operator.test',
      source: 'device_operations',
      steps: [{ actionId: 'usic:sys.peer.live-test:op.peer.device_info', parameters: {} }],
    });

    assert.equal(infoExec.status, 'completed');
    assert.equal(infoExec.stepResults.length, 1);
    assert.equal(infoExec.stepResults[0]?.status, 'succeeded');
    const infoOut = infoExec.stepResults[0]?.output as any;
    assert.equal(infoOut?.verifiedLiveExecution, true);
    assert.equal(infoOut?.data?.nodeId, 'node.lab.android-peer-01');

    const statusExec = await platform.eac.submitCommand({
      title: 'Inspect live peer status',
      requestedBy: 'operator.test',
      source: 'device_operations',
      steps: [{ actionId: 'usic:sys.peer.live-test:op.peer.system_status', parameters: {} }],
    });
    assert.equal(statusExec.status, 'completed');
    assert.equal((statusExec.stepResults[0]?.output as any)?.data?.batteryPct, 84);

    // Verify audit trail recorded execution
    const audits = platform.security.listAuditRecords(50);
    assert.ok(audits.length > 0);
  });

  it('connects a real TCP socket device, runs read-only ping immediately, and gates mutating frame send behind approval', async () => {
    const connected = await platform.connectDiscoveredDevice({
      systemId: 'sys.tcp.sensor-01',
      name: 'Lab TCP Sensor',
      classification: 'hardware_device',
      transportKind: 'tcp_socket',
      endpointUri: `tcp://127.0.0.1:${mockTcpPort}`,
      discoveredVia: 'tcp_probe',
    });

    assert.equal(connected.session.sessionVerified, true);
    assert.equal(connected.session.executionReadiness, 'executable');

    // Read-only ping executes directly
    const pingExec = await platform.eac.submitCommand({
      title: 'Check live TCP session',
      requestedBy: 'operator.test',
      source: 'device_operations',
      steps: [{ actionId: 'usic:sys.tcp.sensor-01:op.socket.ping_session', parameters: {} }],
    });
    assert.equal(pingExec.status, 'completed');
    const pingOut = pingExec.stepResults[0]?.output as any;
    assert.equal(pingOut?.verifiedLiveExecution, true);
    assert.equal(pingOut?.reachable, true);
    assert.ok(typeof pingOut?.latencyMs === 'number' && pingOut.latencyMs >= 1);

    // Mutating frame exchange MUST pause for explicit operator approval
    const sendExec = await platform.eac.submitCommand({
      title: 'Send TCP command payload',
      requestedBy: 'operator.test',
      source: 'device_operations',
      steps: [
        {
          actionId: 'usic:sys.tcp.sensor-01:op.socket.exchange_frame',
          parameters: { payloadUtf8: 'STATUS?\r\n' },
        },
      ],
    });
    assert.equal(sendExec.status, 'awaiting_approval');

    // Grant required write permission scope and approve execution
    const permReq = await platform.security.requestPermission({
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
      targetSystemId: 'sys.tcp.sensor-01',
      capabilityId: 'cap.socket.exchange',
      requestedScopes: ['socket.exchange.write'],
      justification: 'Operator approved live TCP command exchange test',
      requestedBy: 'operator.test',
    });
    await platform.security.approvePermissionRequest(permReq.requestId, 'operator.test', 'Approved');

    const approved = await platform.eac.approveExecution(sendExec.executionId, 'operator.test', 'Verified safe test frame');
    assert.equal(approved.status, 'completed');
    const frameOut = approved.stepResults[0]?.output as any;
    assert.equal(frameOut?.verifiedLiveExecution, true);
    assert.ok(String(frameOut?.responseUtf8Preview ?? '').includes('PONG:DEVICE-OK:STATUS?'));
  });

  it('honestly flags detected_only devices as requires_bridge and fails closed for unconfigured adb_android', async () => {
    const passive = await platform.connectDiscoveredDevice({
      systemId: 'sys.passive.ble-watch',
      name: 'Nearby Bluetooth Watch',
      transportKind: 'detected_only',
      endpointUri: 'ble://AA:BB:CC:DD:EE:FF',
      discoveredVia: 'web_bluetooth_prompt',
    });
    assert.equal(passive.session.sessionVerified, false);
    assert.equal(passive.session.executionReadiness, 'requires_bridge');

    const metaExec = await platform.eac.submitCommand({
      title: 'Inspect detected-only metadata',
      requestedBy: 'operator.test',
      steps: [{ actionId: 'usic:sys.passive.ble-watch:op.device.read_metadata', parameters: {} }],
    });
    assert.equal(metaExec.status, 'completed');
    assert.equal((metaExec.stepResults[0]?.output as any)?.verifiedLiveExecution, false);
    assert.equal((metaExec.stepResults[0]?.output as any)?.executionReadiness, 'requires_bridge');

    const unconfiguredAdb = await platform.connectDiscoveredDevice({
      systemId: 'sys.adb.missing-serial',
      name: 'Unattached Android Device',
      transportKind: 'adb_android',
      endpointUri: 'adb://',
    });
    assert.equal(unconfiguredAdb.session.sessionVerified, false);
  });

  it('runs Active Central Intelligence 11-stage cycles, generates operator proposals, and adapts cadence on low battery', async () => {
    // Emit device_unavailable event and trigger supervisor cycle
    platform.eventBus.publish({
      source: 'connector',
      type: 'device_unavailable',
      severity: 'warning',
      subjectId: 'sys.tcp.sensor-01',
      summary: 'Sensor socket heartbeat timed out during test.',
    });

    const trace = await platform.supervisor.runCycle('unit_test_cycle');
    assert.equal(trace.stagesExecuted.length, 11);
    assert.equal(trace.stagesExecuted[0], '1.OBSERVE');
    assert.equal(trace.stagesExecuted[10], '11.ADAPT_CADENCE');

    const snap = platform.supervisor.getStatusSnapshot();
    const pendingProp = snap.proposals.find(
      (p) => p.status === 'pending_operator_approval' && p.targetRef === 'sys.tcp.sensor-01'
    );
    assert.ok(pendingProp, 'Expected pending_operator_approval proposal for unavailable device');

    const resolved = await platform.supervisor.resolveProposal(
      pendingProp.proposalId,
      'approve',
      'operator.test',
      'Approved recovery check'
    );
    assert.equal(resolved.status, 'executed');

    // Low battery on battery power shifts cadence to power_saving
    platform.supervisor.ingestDeviceTelemetry({
      sourceNodeId: 'node.mobile.test',
      batteryPct: 12,
      isCharging: false,
      thermalStatus: 'nominal',
    });
    assert.equal(platform.supervisor.getStatusSnapshot().cadence, 'power_saving');
  });

  it('verifies UECTE real binary header inspection, hardware profiling, 10-factor planner, and peer delegation gates', async () => {
    // 1. Real magic-byte binary header parsing
    const elfX64 = inspectBinaryHeaderBuffer(makeElf64Header(0x3e));
    assert.equal(elfX64.inspected, true);
    assert.equal(elfX64.detectedFormat, 'elf64');
    assert.deepEqual(elfX64.detectedArchitectures, ['x86_64']);

    const elfArm64 = inspectBinaryHeaderBuffer(makeElf64Header(0xb7));
    assert.equal(elfArm64.detectedFormat, 'elf64');
    assert.deepEqual(elfArm64.detectedArchitectures, ['arm64']);

    const pe64 = inspectBinaryHeaderBuffer(makePe64Header(0x8664));
    assert.equal(pe64.detectedFormat, 'pe64');
    assert.deepEqual(pe64.detectedOsHints, ['windows']);
    assert.deepEqual(pe64.detectedArchitectures, ['x86_64']);

    const macho64 = inspectBinaryHeaderBuffer(makeMacho64Header(0x0100000c));
    assert.equal(macho64.detectedFormat, 'macho64');
    assert.deepEqual(macho64.detectedArchitectures, ['arm64']);

    const fatMacho = inspectBinaryHeaderBuffer(makeUniversalFatMachoHeader([0x01000007, 0x0100000c]));
    assert.equal(fatMacho.detectedFormat, 'macho-universal');
    assert.equal(fatMacho.isUniversalFat, true);
    assert.ok(fatMacho.detectedArchitectures.includes('x86_64'));
    assert.ok(fatMacho.detectedArchitectures.includes('arm64'));

    const apk = inspectBinaryHeaderBuffer(makeApkZipHeader(['AndroidManifest.xml', 'lib/arm64-v8a/libcore.so']));
    assert.equal(apk.detectedFormat, 'apk');
    assert.deepEqual(apk.detectedArchitectures, ['arm64']);

    // Spoofed header check: ELF x86_64 masquerading as PE64 Windows must fail verification
    const spoofCheck = verifyHeaderAgainstManifest(elfX64, {
      fileFormat: 'pe64',
      os: 'windows',
      cpuArch: 'arm64',
    });
    assert.equal(spoofCheck.matchesManifest, false);
    assert.ok(spoofCheck.mismatches.length >= 2);

    // 2. Heterogeneous hardware profiler (honest CPU/RAM/accelerators)
    const hw = probeHeterogeneousHardware();
    assert.ok(hw.cpuCores >= 1);
    assert.ok(hw.totalMemoryMb > 0);
    assert.ok(hw.honestyNote.length > 0);

    // 3. 10-Factor Adaptive Execution Planner + missing accelerator enforcement
    const planNoAccel = platform.uecte.planExecution({
      componentId: 'sosc.worker.nonexistent',
      requiredAccelerator: 'dsp',
      allowRemotePeers: false,
    });
    assert.equal(planNoAccel.recommendedPath.eligible, false);
    assert.ok(planNoAccel.notes.some((n) => n.includes('dsp')));

    // 4. Remote peer delegation security gates (untrusted peer -> rejected, missing permission -> rejected, AbortSignal -> cancelled)
    const untrusted = await platform.uecte.delegateToAuthorizedPeer({
      componentId: 'sosc.worker.test',
      targetPeerNodeId: 'node.unknown.untrusted',
      actorId: 'operator.test',
    });
    assert.equal(untrusted.status, 'rejected_untrusted_peer');

    // Enroll a real trusted peer using a second SoSCPlatform identity manifest
    const peerPlatform = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(tempRoot, 'peer-data')),
      workspaceRoot: path.join(tempRoot, 'peer-workspace'),
    });
    await peerPlatform.initialize();
    try {
      const peerManifest = peerPlatform.getSignedNodeManifest();
      const enrolledPeer = await platform.federation.registerVerifiedPeer({
        manifest: peerManifest,
        localNodeId: platform.nodeIdentity.getNodeId(),
        localTransports: ['http'],
        endpointUrl: mockPeerBaseUrl,
      });

      // Missing permission grant -> rejected_permission
      const noPerm = await platform.uecte.delegateToAuthorizedPeer({
        componentId: 'sosc.worker.test',
        targetPeerNodeId: enrolledPeer.nodeId,
        actorId: 'operator.delegate-test',
      });
      assert.equal(noPerm.status, 'rejected_permission');

      // Pre-aborted AbortSignal -> cancelled
      const ac = new AbortController();
      ac.abort();
      const cancelled = await platform.uecte.delegateToAuthorizedPeer({
        componentId: 'sosc.worker.test',
        targetPeerNodeId: enrolledPeer.nodeId,
        actorId: 'operator.delegate-test',
        signal: ac.signal,
      });
      assert.equal(cancelled.status, 'cancelled');

      // Register verified identity and grant explicit uecte:delegate_remote permission -> authorized_and_dispatched over live HTTP
      await platform.security.registerIdentity(
        'operator.delegate-test',
        'Delegation Test Operator',
        'local_host',
        'verified'
      );
      const permReq = await platform.security.requestPermission({
        subjectSystemId: 'operator.delegate-test',
        targetSystemId: UMADE_SYSTEM_ID,
        capabilityId: UMADE_CAPABILITY_ID,
        requestedScopes: ['uecte:delegate_remote'],
        justification: 'Authorize UECTE remote execution test',
        requestedBy: 'operator.admin',
      });
      await platform.security.approvePermissionRequest(permReq.requestId, 'operator.admin', 'Approved');

      const dispatched = await platform.uecte.delegateToAuthorizedPeer({
        componentId: 'sosc.worker.test',
        targetPeerNodeId: enrolledPeer.nodeId,
        actorId: 'operator.delegate-test',
      });
      assert.equal(dispatched.status, 'authorized_and_dispatched');
      assert.ok(dispatched.leaseId);
    } finally {
      await peerPlatform.close();
    }
  });

  it('streams live operational events over HTTP SSE (/api/v1/stream/events)', async () => {
    const ac = new AbortController();
    const res = await fetch(`${apiBaseUrl}/stream/events`, {
      signal: ac.signal,
      headers: { Accept: 'text/event-stream' },
    });
    assert.equal(res.status, 200);
    assert.ok((res.headers.get('content-type') || '').includes('text/event-stream'));

    const reader = res.body!.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read initial 'event: init' frame
    while (!buffer.includes('event: init')) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
    }
    assert.ok(buffer.includes('event: init'));

    // Publish a live event on platform.eventBus and verify it arrives over SSE
    platform.eventBus.publish({
      source: 'discovery',
      type: 'device_discovered',
      severity: 'info',
      subjectId: 'sys.sse.live-probe',
      summary: 'SSE live push verification event',
    });

    while (!buffer.includes('sys.sse.live-probe')) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
    }

    assert.ok(buffer.includes('event: operational_event'));
    assert.ok(buffer.includes('sys.sse.live-probe'));

    ac.abort();
    await reader.cancel().catch(() => undefined);
  });

  it('maps Everyday Mode brain states, device names, statuses, and plain-language activity accurately', () => {
    const ready = deriveEverydayBrainState({
      loadError: null,
      operationalStatus: 'operational',
      pendingCount: 0,
      activeOpsCount: 0,
    });
    assert.equal(ready.state, 'ready');
    assert.equal(ready.badgeText, 'Online');

    const attention = deriveEverydayBrainState({
      loadError: null,
      operationalStatus: 'operational',
      pendingCount: 2,
      activeOpsCount: 1,
    });
    assert.equal(attention.state, 'needs_attention');
    assert.equal(attention.badgeText, '2 waiting');

    const offline = deriveEverydayBrainState({
      loadError: 'Network error',
      pendingCount: 0,
      activeOpsCount: 0,
    });
    assert.equal(offline.state, 'unavailable');
    assert.equal(offline.badgeText, 'Offline');

    assert.equal(getFriendlyDeviceName({ contract: { name: 'SoSC Local Host Runtime (box)' } }), 'This computer');
    assert.equal(
      getEverydayDeviceStatus({ systemId: 'sys.1', connected: true }, new Set(['sys.1'])),
      'Needs permission'
    );
    assert.equal(
      getEverydayDeviceStatus({ systemId: 'sys.2', connected: false }),
      'Disconnected'
    );

    const activity = humanizeAuditEvent(
      {
        auditId: 'aud-1',
        action: 'permission_grant_approved',
        outcome: 'allowed',
        targetSystemId: 'sys.phone',
        timestamp: new Date().toISOString(),
      },
      new Map([['sys.phone', 'Your phone']])
    );
    assert.equal(activity.title, 'Security check completed');
    assert.equal(activity.status, 'success');
    assert.ok(activity.description.includes('Your phone'));
  });
});
