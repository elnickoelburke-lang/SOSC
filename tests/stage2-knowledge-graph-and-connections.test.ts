import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import express from 'express';
import {
  FileSystemStorageAdapter,
  ORCHESTRATOR_SYSTEM_ID,
  SoSCPlatform,
  STAGE_3_TO_6_CONTRACT_DESCRIPTORS,
  WorkspaceInboxConnector,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function startTcpServer(): Promise<{ server: net.Server; port: number; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => {
      socket.on('data', (chunk) => socket.write(chunk));
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as net.AddressInfo;
      resolve({
        server,
        port: addr.port,
        close: () =>
          new Promise<void>((res) => {
            server.close(() => res());
          }),
      });
    });
  });
}

async function startHttpHealthServer(): Promise<{ server: http.Server; port: number; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as net.AddressInfo;
      resolve({
        server,
        port: addr.port,
        close: () =>
          new Promise<void>((res) => {
            server.close(() => res());
          }),
      });
    });
  });
}

async function grantAccess(
  platform: SoSCPlatform,
  subjectSystemId: string,
  targetSystemId: string,
  scopes: string[] = ['read', 'execute'],
  capabilityId = '*'
) {
  if (!platform.security.listIdentities().some((id) => id.systemId === subjectSystemId)) {
    await platform.security.registerIdentity(subjectSystemId, subjectSystemId, 'local_host', 'verified');
  }
  const req = await platform.security.requestPermission({
    subjectSystemId,
    targetSystemId,
    capabilityId,
    requestedScopes: scopes,
    justification: 'Stage 2 verification grant',
    requestedBy: 'test_admin',
  });
  const { grant } = await platform.security.approvePermissionRequest(req.requestId, 'test_admin', 'Approved for test');
  return grant;
}

async function createTempPlatform(allowPrivateLanFederation = true) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-stage2-'));
  const storage = new FileSystemStorageAdapter(path.join(tmpDir, 'store'));
  const platform = new SoSCPlatform({
    storage,
    workspaceRoot: path.join(tmpDir, 'ws'),
    allowPrivateLanFederation,
  });
  await platform.initialize();
  return {
    tmpDir,
    storage,
    platform,
    cleanup: async () => {
      await platform.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    },
  };
}

// ============================================================================
// TEST 1: Unified Knowledge Graph Bridging, Multi-Hop Inference & Restart Persistence
// ============================================================================
test('Stage 2 KG: bridges SRCE/ULER/UTKI/UBDE/SAIE/OpMem/CAB, executes multi-hop symbolic inference, and persists across restart', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-stage2-kg-'));
  const storeDir = path.join(tmpDir, 'store');
  const wsDir = path.join(tmpDir, 'ws');

  const p1 = new SoSCPlatform({
    storage: new FileSystemStorageAdapter(storeDir),
    workspaceRoot: wsDir,
    allowPrivateLanFederation: true,
  });
  await p1.initialize();

  try {
    // Onboard a real connector system so registry + SRCE + capabilities are populated
    const inbox = new WorkspaceInboxConnector(path.join(wsDir, 'inbox'), 'sys.sensor.modbus-gw', 'conn.sensor.gw');
    await p1.onboardConnector(inbox, true);

    // Register two protocol specs in SRCE sharing >= 2 canonical concepts to trigger cross-protocol kinship
    await p1.srce.registerKnowledge({
      entryId: 'srce:proto:sensor_alpha',
      title: 'Sensor Alpha Binary Protocol',
      domain: 'protocol_spec',
      specification: { framing: 'length_prefixed', crc: 'crc16_modbus', endianness: 'BE' },
      hints: { endianness: 'BE', checksumAlgorithms: ['crc16_modbus'], framingMechanisms: ['length_prefixed'] },
    });
    await p1.srce.registerKnowledge({
      entryId: 'srce:proto:sensor_beta',
      title: 'Sensor Beta Binary Protocol',
      domain: 'protocol_spec',
      specification: { framing: 'length_prefixed', crc: 'crc16_modbus', endianness: 'BE' },
      hints: { endianness: 'BE', checksumAlgorithms: ['crc16_modbus'], framingMechanisms: ['length_prefixed'] },
    });

    // Register a protocol->encoding chain & repeated failures in Operational Memory
    await p1.knowledgeGraph.upsertNode({
      nodeId: 'protocol:modbus_rtu',
      kind: 'protocol',
      label: 'Modbus RTU',
      sourceSubsystem: 'utki',
      provenance: 'verified',
    });
    await p1.knowledgeGraph.assertEdge({
      sourceNodeId: 'system:sys.sensor.modbus-gw',
      targetNodeId: 'protocol:modbus_rtu',
      predicate: 'uses_protocol',
      provenance: 'verified',
      sourceSubsystem: 'registry',
      evidenceSummary: 'Gateway speaks Modbus RTU.',
    });
    await p1.knowledgeGraph.assertEdge({
      sourceNodeId: 'protocol:modbus_rtu',
      targetNodeId: 'encoding:modbus_rtu',
      predicate: 'uses_encoding',
      provenance: 'verified',
      sourceSubsystem: 'uler_ubde',
      evidenceSummary: 'Modbus RTU uses ULER modbus_rtu codec.',
    });

    // Record 2 operational failures to trigger experiential degradation inference
    for (let i = 0; i < 2; i++) {
      await p1.udide.operationalMemory.recordOperation({
        requestedOperation: 'op.read_register',
        deviceOrSubsystemRef: 'sys.sensor.modbus-gw',
        requiredCapabilities: ['cap.inbox'],
        approvedExecutionPath: 'cab',
        outcome: 'failed',
        failureCategory: 'timeout',
        evidenceSummary: `Timeout #${i + 1}`,
      });
    }

    // Grant read/execute scope & live-verify the in-process connector transport so verified_over edge exists
    await grantAccess(p1, ORCHESTRATOR_SYSTEM_ID, 'sys.sensor.modbus-gw', ['read', 'execute']);
    const trs = p1.connectionIntelligence.listTransports('sys.sensor.modbus-gw');
    assert.ok(trs.length >= 1, 'Expected discovered connector transport for onboarded system');
    const connTr = trs.find((t) => t.transportKind === 'in_process_connector') ?? trs[0];
    const probe = await p1.connectionIntelligence.probeAndVerifyTransport({
      transportId: connTr.transportId,
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
    });
    assert.equal(probe.verified, true, `Expected connector probe verified, got reason=${probe.reason}`);

    const syncRes = await p1.knowledgeGraph.syncFromSubsystems();
    assert.ok(syncRes.sourcesSynced.includes('srce'));
    assert.ok(syncRes.sourcesSynced.includes('uler_ubde'));
    assert.ok(syncRes.sourcesSynced.includes('utki'));
    assert.ok(syncRes.sourcesSynced.includes('operational_memory'));
    assert.ok(syncRes.sourcesSynced.includes('saie'));
    assert.ok(syncRes.sourcesSynced.includes('cab'));
    assert.ok(syncRes.sourcesSynced.includes('connection_intelligence'));

    const infRun = await p1.knowledgeGraph.runSymbolicInference();
    assert.ok(infRun.inferredEdgesCreated > 0, 'Symbolic inference must derive new inferred edges');

    // Verify all 4 key symbolic rules produced traceable inferred edges
    const allEdges = p1.knowledgeGraph.listEdges();
    const kinship = allEdges.find(
      (e) =>
        e.predicate === 'compatible_with' &&
        e.provenance === 'inferred' &&
        e.inferenceRuleId === 'rule.cross_protocol_concept_kinship'
    );
    assert.ok(kinship, 'Expected inferred cross-protocol concept kinship edge');

    const transEnc = allEdges.find(
      (e) =>
        e.sourceNodeId === 'system:sys.sensor.modbus-gw' &&
        e.targetNodeId === 'encoding:modbus_rtu' &&
        e.predicate === 'supports_encoding' &&
        e.provenance === 'inferred'
    );
    assert.ok(transEnc, 'Expected transitive supports_encoding inference from uses_protocol -> uses_encoding');

    const capReach = allEdges.find(
      (e) =>
        e.predicate === 'reachable_for_capability' &&
        e.provenance === 'inferred' &&
        e.advisoryOnly === true
    );
    assert.ok(capReach, 'Expected capability-to-verified-transport reachability inference');

    const degraded = allEdges.find(
      (e) =>
        e.sourceNodeId === 'system:sys.sensor.modbus-gw' &&
        e.predicate === 'degraded_path_advisory' &&
        e.provenance === 'inferred'
    );
    assert.ok(degraded, 'Expected experiential failure degradation advisory inference');

    // Multi-hop path query from system -> encoding via protocol
    const paths = p1.knowledgeGraph.queryMultiHopPaths({
      fromNodeId: 'system:sys.sensor.modbus-gw',
      toNodeId: 'encoding:modbus_rtu',
      maxHops: 3,
    });
    assert.ok(paths.length >= 1, 'Expected multi-hop path from system to encoding');
    assert.ok(paths[0].explanation.includes('system:sys.sensor.modbus-gw'));

    // Advisory check strictly non-authoritative
    const adv = p1.knowledgeGraph.getAdvisoryForTarget('sys.sensor.modbus-gw');
    assert.equal(adv.advisoryOnly, true);
    assert.equal(adv.canBypassSecurityEngine, false);
    assert.equal(adv.canBypassUral, false);
    assert.ok(adv.verifiedTransports.length >= 1);
    assert.ok(adv.degradedWarnings.length >= 1);

    const savedNodeCount = p1.knowledgeGraph.listNodes().length;
    const savedEdgeCount = p1.knowledgeGraph.listEdges().length;
    await p1.close();

    // Restart fresh SoSCPlatform over the SAME persistent storage directory
    const p2 = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(storeDir),
      workspaceRoot: wsDir,
      allowPrivateLanFederation: true,
    });
    await p2.initialize();
    try {
      assert.ok(p2.knowledgeGraph.listNodes().length >= savedNodeCount, 'KG nodes must persist across restart');
      assert.ok(p2.knowledgeGraph.listEdges().length >= savedEdgeCount, 'KG edges must persist across restart');
      const restoredTrans = p2.knowledgeGraph
        .listEdges()
        .find(
          (e) =>
            e.sourceNodeId === 'system:sys.sensor.modbus-gw' &&
            e.targetNodeId === 'encoding:modbus_rtu' &&
            e.predicate === 'supports_encoding'
        );
      assert.ok(restoredTrans, 'Inferred edge must survive full platform restart');
    } finally {
      await p2.close();
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// TEST 2: Contradiction Preservation, Provenance Immutability & Lossless SRCE Reconstruction
// ============================================================================
test('Stage 2 KG: preserves contradictions, prevents inferred/observed overwriting verified facts, and guarantees lossless SRCE reconstruction', async () => {
  const ctx = await createTempPlatform();
  try {
    const kg = ctx.platform.knowledgeGraph;

    await kg.upsertNode({
      nodeId: 'device:plc.01',
      kind: 'device',
      label: 'PLC Unit 01',
      sourceSubsystem: 'registry',
      provenance: 'verified',
      attributes: { endianness: 'BE', firmware: '2.4.1' },
    });
    await kg.upsertNode({
      nodeId: 'encoding:be_spec',
      kind: 'encoding',
      label: 'Big Endian Spec',
      sourceSubsystem: 'uler_ubde',
      provenance: 'verified',
    });
    await kg.upsertNode({
      nodeId: 'encoding:le_spec',
      kind: 'encoding',
      label: 'Little Endian Spec',
      sourceSubsystem: 'uler_ubde',
      provenance: 'observed',
    });

    // Attempt to downgrade verified node via inferred upsert -> MUST NOT overwrite verified attributes or provenance!
    const nodeAttempt = await kg.upsertNode({
      nodeId: 'device:plc.01',
      kind: 'device',
      label: 'Inferred Wrong Label',
      sourceSubsystem: 'heuristic',
      provenance: 'inferred',
      attributes: { endianness: 'LE', guessedHint: 'yes' },
    });
    assert.equal(nodeAttempt.verifiedProtected, true);
    assert.equal(nodeAttempt.node.provenance, 'verified');
    assert.equal(nodeAttempt.node.label, 'PLC Unit 01');
    assert.equal(nodeAttempt.node.attributes.endianness, 'BE');

    // Assert a VERIFIED edge
    const vRes = await kg.assertEdge({
      sourceNodeId: 'device:plc.01',
      targetNodeId: 'encoding:be_spec',
      predicate: 'uses_encoding',
      assertionKey: 'byte_order',
      assertionValue: 'BE',
      provenance: 'verified',
      sourceSubsystem: 'hardware_test',
      evidenceSummary: 'Confirmed big-endian registers via verified handshake.',
    });
    assert.equal(vRes.edge.provenance, 'verified');

    // Now assert a CONFLICTING INFERRED edge on the same (subject, predicate, assertionKey)
    const cRes = await kg.assertEdge({
      sourceNodeId: 'device:plc.01',
      targetNodeId: 'encoding:le_spec',
      predicate: 'uses_encoding',
      assertionKey: 'byte_order',
      assertionValue: 'LE',
      provenance: 'inferred',
      sourceSubsystem: 'heuristic_guess',
      evidenceSummary: 'Heuristic guessed little-endian.',
    });

    assert.equal(cRes.verifiedProtected, true, 'Verified edge MUST be protected from inferred override');
    assert.equal(cRes.edge.assertionValue, 'BE', 'Returned authoritative edge must remain verified BE');
    assert.ok(cRes.contradiction, 'Conflicting assertion must produce an explicit KnowledgeContradiction');
    assert.equal(cRes.contradiction.verifiedFactProtected, true);
    assert.equal(cRes.contradiction.existingValue, 'BE');
    assert.equal(cRes.contradiction.conflictingValue, 'LE');
    assert.equal(cRes.contradiction.resolutionStatus, 'open_preserved');
    assert.ok(
      kg.listEdges().some((e) => e.predicate === 'contradicts'),
      'Expected explicit contradicts graph edge'
    );

    // Lossless SRCE Level-4 reconstruction verification
    const rawPayload = Buffer.from([0x01, 0x03, 0x00, 0x10, 0x00, 0x02, 0xc5, 0xce]);
    const entry = await ctx.platform.srce.registerKnowledge({
      entryId: 'srce:sample:modbus_lossless_test',
      title: 'Modbus RTU Exact Frame',
      domain: 'binary_sample',
      rawBytes: rawPayload,
    });
    const reconstructed = kg.reconstructLossless(entry.entryId);
    assert.equal(reconstructed.verifiedSha256, true);
    const dataObj = reconstructed.data as { rawHex?: string };
    assert.equal(dataObj.rawHex, rawPayload.toString('hex'));
  } finally {
    await ctx.cleanup();
  }
});

// ============================================================================
// TEST 3: Strict 4-State Transport Separation & Verified-Only Destination Selector
// ============================================================================
test('Stage 2 Connections: strictly separates advertised/discovered/available/verified and exposes ONLY verified transports to destinations', async () => {
  const ctx = await createTempPlatform(true);
  const liveTcp = await startTcpServer();
  const liveHttp = await startHttpHealthServer();

  try {
    const ci = ctx.platform.connectionIntelligence;
    const targetId = 'sys.device.alpha';

    await grantAccess(ctx.platform, ORCHESTRATOR_SYSTEM_ID, targetId, ['read', 'execute']);

    // 1. Advertised only
    const tAdv = await ci.registerTransportCandidate({
      transportId: 'tr_adv',
      targetSystemId: targetId,
      label: 'Advertised Endpoint',
      transportKind: 'tcp_socket',
      endpoint: `tcp://127.0.0.1:${liveTcp.port}`,
      initialState: 'advertised',
    });
    assert.equal(tAdv.status, 'advertised');

    // 2. Discovered only
    const tDisc = await ci.registerTransportCandidate({
      transportId: 'tr_disc',
      targetSystemId: targetId,
      label: 'Discovered HTTP Endpoint',
      transportKind: 'http_endpoint',
      endpoint: `http://127.0.0.1:${liveHttp.port}/health`,
      initialState: 'discovered',
    });
    assert.equal(tDisc.status, 'discovered');

    // 3. Available (assessed locally free, NOT live-probed!)
    const tAvail = await ci.registerTransportCandidate({
      transportId: 'tr_avail',
      targetSystemId: targetId,
      label: 'Available TCP Candidate',
      transportKind: 'tcp_socket',
      endpoint: `tcp://127.0.0.1:${liveTcp.port}`,
      initialState: 'discovered',
    });
    const availCheck = await ci.assessTransportAvailability(tAvail.transportId);
    assert.equal(availCheck.available, true);
    assert.equal(availCheck.transport.status, 'available');
    assert.equal(availCheck.transport.liveProbeVerified, false);

    // 4. Dead port -> failed on probe
    const tDead = await ci.registerTransportCandidate({
      transportId: 'tr_dead',
      targetSystemId: targetId,
      label: 'Unreachable Dead Port',
      transportKind: 'tcp_socket',
      endpoint: 'tcp://127.0.0.1:1',
      initialState: 'discovered',
    });
    const deadProbe = await ci.probeAndVerifyTransport({
      transportId: tDead.transportId,
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
      timeoutMs: 500,
    });
    assert.equal(deadProbe.verified, false);
    assert.equal(deadProbe.transport.status, 'failed');

    // 5. Hardware-required BLE -> NEVER verified without hardware
    await ci.registerTransportCandidate({
      transportId: 'tr_ble_hw',
      targetSystemId: targetId,
      label: 'BLE Hardware Link',
      transportKind: 'ble_hardware',
      endpoint: 'ble://AA:BB:CC:DD:EE:FF',
      initialState: 'advertised',
    });

    // Before live verification, destination selector MUST return 0 verified transports!
    const before = ci.getVerifiedTransportsForDestination(targetId);
    assert.equal(before.verifiedTransports.length, 0);
    assert.equal(before.unverifiedExcludedCount, 5);
    assert.equal(before.stateBreakdown.advertised, 2);
    assert.equal(before.stateBreakdown.discovered, 1);
    assert.equal(before.stateBreakdown.available, 1);
    assert.equal(before.stateBreakdown.failed, 1);

    // Now live-probe the real HTTP server -> transitions to 'verified'
    const liveProbe = await ci.probeAndVerifyTransport({
      transportId: tDisc.transportId,
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
    });
    assert.equal(liveProbe.verified, true);
    assert.equal(liveProbe.transport.status, 'verified');
    assert.equal(liveProbe.transport.liveProbeVerified, true);
    assert.ok(typeof liveProbe.latencyMs === 'number' && liveProbe.latencyMs >= 0);

    // Destination selector now returns ONLY that 1 live-verified transport!
    const after = ci.getVerifiedTransportsForDestination(targetId);
    assert.equal(after.verifiedTransports.length, 1);
    assert.equal(after.verifiedTransports[0].transportId, 'tr_disc');
    assert.equal(after.unverifiedExcludedCount, 4);
  } finally {
    await liveTcp.close();
    await liveHttp.close();
    await ctx.cleanup();
  }
});

// ============================================================================
// TEST 4: Connection Loss, Automatic Recovery & Failover with Session Continuity
// ============================================================================
test('Stage 2 Connections: detects live primary transport drop and automatically fails over to verified backup while preserving session continuity', async () => {
  const ctx = await createTempPlatform(true);
  const primaryServer = await startTcpServer();
  const backupServer = await startTcpServer();

  try {
    const ci = ctx.platform.connectionIntelligence;
    const targetId = 'sys.failover.node';

    await grantAccess(ctx.platform, ORCHESTRATOR_SYSTEM_ID, targetId, ['read', 'execute']);

    await ci.registerTransportCandidate({
      transportId: 'tr_primary',
      targetSystemId: targetId,
      label: 'Primary TCP Link',
      transportKind: 'tcp_socket',
      endpoint: `tcp://127.0.0.1:${primaryServer.port}`,
      priorityWeight: 95,
    });
    await ci.registerTransportCandidate({
      transportId: 'tr_backup',
      targetSystemId: targetId,
      label: 'Backup TCP Link',
      transportKind: 'tcp_socket',
      endpoint: `tcp://127.0.0.1:${backupServer.port}`,
      priorityWeight: 70,
    });

    const est = await ci.establishOptimalConnection({
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
      targetSystemId: targetId,
    });
    assert.equal(est.established, true);
    assert.equal(est.session?.activeTransportId, 'tr_primary');
    const originalSessionId = est.session!.sessionId;
    const originalContinuityToken = est.session!.continuityToken;

    // Simulate real network/transport drop: shut down Primary TCP server!
    await primaryServer.close();

    // Run health check / recovery
    const health = await ci.verifyOrRecoverSession(originalSessionId, 800);
    assert.equal(health.healthy, true, 'Session must recover over backup transport');
    assert.equal(health.recovered, true);
    assert.equal(health.failedOver, true);
    assert.equal(health.activeTransportId, 'tr_backup');
    assert.equal(health.session.sessionId, originalSessionId, 'Session ID continuity must be preserved');
    assert.equal(health.session.continuityToken, originalContinuityToken, 'Continuity token must be preserved');
    assert.equal(health.session.failoverCount, 1);
    assert.equal(health.session.failoverHistory[0].fromTransportId, 'tr_primary');
    assert.equal(health.session.failoverHistory[0].toTransportId, 'tr_backup');

    // Confirm primary transport was downgraded to 'failed' and excluded from verified-only selector
    const verifiedNow = ci.getVerifiedTransportsForDestination(targetId);
    assert.deepEqual(
      verifiedNow.verifiedTransports.map((t) => t.transportId),
      ['tr_backup']
    );
  } finally {
    await primaryServer.close().catch(() => {});
    await backupServer.close();
    await ctx.cleanup();
  }
});

// ============================================================================
// TEST 5: Concurrent Resource Contention & Occupied-Port URAL Arbitration
// ============================================================================
test('Stage 2 Connections: URAL arbitrates occupied-port contention deterministically and routes competing sessions safely', async () => {
  const ctx = await createTempPlatform(true);
  const portA = await startTcpServer();
  const portB = await startTcpServer();

  try {
    const ci = ctx.platform.connectionIntelligence;
    const targetId = 'sys.contended.plc';

    await grantAccess(ctx.platform, 'sys.caller.alpha', targetId, ['read', 'execute']);
    await grantAccess(ctx.platform, 'sys.caller.beta', targetId, ['read', 'execute']);

    await ci.registerTransportCandidate({
      transportId: 'tr_port_a',
      targetSystemId: targetId,
      label: 'Exclusive Port A',
      transportKind: 'tcp_socket',
      endpoint: `tcp://127.0.0.1:${portA.port}`,
      priorityWeight: 95,
    });
    await ci.registerTransportCandidate({
      transportId: 'tr_port_b',
      targetSystemId: targetId,
      label: 'Alternate Port B',
      transportKind: 'tcp_socket',
      endpoint: `tcp://127.0.0.1:${portB.port}`,
      priorityWeight: 70,
    });

    // Alpha claims exclusive lease on Port A
    const alpha = await ci.establishOptimalConnection({
      subjectSystemId: 'sys.caller.alpha',
      targetSystemId: targetId,
      leaseMode: 'exclusive',
    });
    assert.equal(alpha.established, true);
    assert.equal(alpha.session?.activeTransportId, 'tr_port_a');

    // Beta tries Port A with failover disabled -> MUST be denied by URAL contention!
    const betaBlocked = await ci.establishOptimalConnection({
      subjectSystemId: 'sys.caller.beta',
      targetSystemId: targetId,
      preferredTransportId: 'tr_port_a',
      leaseMode: 'exclusive',
      allowFailoverOnContention: false,
    });
    assert.equal(betaBlocked.established, false);
    assert.equal(betaBlocked.status, 'denied_contention');
    assert.ok(betaBlocked.contendedTransportIds.includes('tr_port_a'));

    // Beta retries with failover enabled -> URAL contention on Port A routes cleanly to Port B!
    const betaRouted = await ci.establishOptimalConnection({
      subjectSystemId: 'sys.caller.beta',
      targetSystemId: targetId,
      leaseMode: 'exclusive',
      allowFailoverOnContention: true,
    });
    assert.equal(betaRouted.established, true);
    assert.equal(betaRouted.session?.activeTransportId, 'tr_port_b');
    assert.ok(betaRouted.contendedTransportIds.includes('tr_port_a'));
  } finally {
    await portA.close();
    await portB.close();
    await ctx.cleanup();
  }
});

// ============================================================================
// TEST 6: Mid-Operation Permission Revocation & Non-Bypassable Authority Proof
// ============================================================================
test('Stage 2 Security: mid-operation grant revocation terminates active sessions & releases URAL leases immediately; KG/learning cannot bypass SecurityEngine', async () => {
  const ctx = await createTempPlatform(true);
  const liveTcp = await startTcpServer();

  try {
    const ci = ctx.platform.connectionIntelligence;
    const targetId = 'sys.secured.target';

    await ci.registerTransportCandidate({
      transportId: 'tr_sec_tcp',
      targetSystemId: targetId,
      label: 'Secured TCP Channel',
      transportKind: 'tcp_socket',
      endpoint: `tcp://127.0.0.1:${liveTcp.port}`,
    });

    // 1. Unauthorized actor MUST be denied even if Knowledge Graph has verified nodes/inferences
    await ctx.platform.knowledgeGraph.upsertNode({
      nodeId: `system:${targetId}`,
      kind: 'system',
      label: targetId,
      sourceSubsystem: 'registry',
      provenance: 'verified',
    });
    const unauthProbe = await ci.probeAndVerifyTransport({
      transportId: 'tr_sec_tcp',
      subjectSystemId: 'sys.untrusted.actor',
    });
    assert.equal(unauthProbe.authorized, false);
    assert.equal(unauthProbe.verified, false);

    const unauthConn = await ci.establishOptimalConnection({
      subjectSystemId: 'sys.untrusted.actor',
      targetSystemId: targetId,
    });
    assert.equal(unauthConn.authorized, false);
    assert.equal(unauthConn.established, false);
    assert.equal(unauthConn.status, 'denied_authority');

    // 2. Authorized actor establishes active session
    const grant = await grantAccess(ctx.platform, 'sys.revocable.actor', targetId, ['read', 'execute']);

    const est = await ci.establishOptimalConnection({
      subjectSystemId: 'sys.revocable.actor',
      targetSystemId: targetId,
    });
    assert.equal(est.established, true);
    const sessionId = est.session!.sessionId;
    const leaseId = est.session!.activeLeaseId!;
    assert.ok(
      ctx.platform.arbitrator.listLeases(false).some((l) => l.leaseId === leaseId && l.status === 'active'),
      'Expected active URAL lease for established session'
    );

    // 3. Revoke permission MID-OPERATION!
    await ctx.platform.security.revokeGrant(grant.grantId, 'test_admin', 'Operator revoked access mid-operation');

    // Session MUST be immediately revoked and URAL lease released!
    const updatedSession = ci.getSession(sessionId)!;
    assert.equal(updatedSession.status, 'revoked');
    assert.equal(updatedSession.activeLeaseId, undefined);
    assert.equal(
      ctx.platform.arbitrator.listLeases(false).some((l) => l.leaseId === leaseId && l.status === 'active'),
      false,
      'URAL lease MUST be released immediately upon revocation'
    );

    // Attempting recovery/verification after revocation MUST stay fail-closed!
    const postRevoke = await ci.verifyOrRecoverSession(sessionId);
    assert.equal(postRevoke.revoked, true);
    assert.equal(postRevoke.healthy, false);
    assert.equal(postRevoke.status, 'revoked');

    // 4. Verify Stage 3-6 contracts declare mandatory non-bypassable authority guards
    assert.equal(STAGE_3_TO_6_CONTRACT_DESCRIPTORS.length, 4);
    for (const desc of STAGE_3_TO_6_CONTRACT_DESCRIPTORS) {
      assert.equal(desc.guard.advisoryOrSandboxOnly, true);
      assert.equal(desc.guard.requiresSecurityEngineAuthorization, true);
      assert.equal(desc.guard.requiresUralResourceArbitration, true);
      assert.equal(desc.guard.forbidsRawProductionMutation, true);
    }
  } finally {
    await liveTcp.close();
    await ctx.cleanup();
  }
});

// ============================================================================
// TEST 7: Authenticated REST API Verification for Knowledge Graph & Connections
// ============================================================================
test('Stage 2 API: enforces operator authentication on mutating routes and serves KG + verified-only transport endpoints', async () => {
  const ctx = await createTempPlatform(true);
  const app = express();
  app.use(express.json());
  const { router } = createApiRouter(ctx.platform, {
    passcodeOverride: 'stage2-test-passcode',
  });
  app.use('/api/v1', router);

  const server = await new Promise<http.Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = (server.address() as net.AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}/api/v1`;

  try {
    // Unauthenticated mutations MUST fail closed with 401
    const unauthInfer = await fetch(`${baseUrl}/knowledge-graph/infer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(unauthInfer.status, 401);

    const unauthEstablish = await fetch(`${baseUrl}/connections/intelligence/establish`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetSystemId: 'sys.any' }),
    });
    assert.equal(unauthEstablish.status, 401);

    // Authenticate via real /api/v1/auth/login endpoint
    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'stage2-test-passcode', operatorId: 'stage2-operator' }),
    });
    assert.equal(loginRes.status, 200);
    const loginJson = (await loginRes.json()) as { token?: string };
    assert.ok(loginJson.token);
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${loginJson.token}`,
    };

    const kgOver = await fetch(`${baseUrl}/knowledge-graph/overview`);
    assert.equal(kgOver.status, 200);
    const kgJson = (await kgOver.json()) as any;
    assert.equal(kgJson.advisoryOnly, true);
    assert.equal(kgJson.canBypassSecurityEngine, false);

    const inferRes = await fetch(`${baseUrl}/knowledge-graph/infer`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    assert.equal(inferRes.status, 200);

    const connOver = await fetch(`${baseUrl}/connections/intelligence/overview`);
    assert.equal(connOver.status, 200);

    const verRes = await fetch(`${baseUrl}/connections/intelligence/verified/sys.nonexistent`);
    assert.equal(verRes.status, 200);
    const verJson = (await verRes.json()) as any;
    assert.deepEqual(verJson.verifiedTransports, []);

    // Capability Discovery Catalogue API + auth checks
    const catOver = await fetch(`${baseUrl}/capability-discovery/overview`);
    assert.equal(catOver.status, 200);
    const catJson = (await catOver.json()) as any;
    assert.equal(catJson.advisoryResearchPipelineOnly, true);
    assert.equal(catJson.canBypassSecurityEngine, false);
    assert.ok(catJson.totalEntries >= 12);

    const unauthPatch = await fetch(
      `${baseUrl}/capability-discovery/entries/capdisc.fiedler_spectral_partition_prediction/status`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lifecycleStatus: 'approved_for_implementation' }),
      }
    );
    assert.equal(unauthPatch.status, 401);

    const authPatch = await fetch(
      `${baseUrl}/capability-discovery/entries/capdisc.fiedler_spectral_partition_prediction/status`,
      {
        method: 'PATCH',
        headers: authHeaders,
        body: JSON.stringify({
          lifecycleStatus: 'approved_for_implementation',
          reviewerNote: 'Approved for Stage 3 wave 1',
        }),
      }
    );
    assert.equal(authPatch.status, 200);

    const reportRes = await fetch(`${baseUrl}/capability-discovery/report`);
    assert.equal(reportRes.status, 200);
    const reportJson = (await reportRes.json()) as any;
    assert.ok(reportJson.sectionA_allDiscoveredCapabilities.length >= 12);
    assert.ok(reportJson.sectionD_reusableSpecialistPrompts.length >= 12);
    assert.ok(reportJson.sectionG_implementationRoadmap.wave1_immediate_P0.length >= 1);
  } finally {
    await new Promise<void>((res) => server.close(() => res()));
    await ctx.cleanup();
  }
});

