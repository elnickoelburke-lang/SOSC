import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs/promises';
import express from 'express';
import { SoSCPlatform } from '../src/core/index.js';
import { HostRuntimeConnector } from '../src/core/connectors/adapters/host-runtime.js';
import { ExternalTextProcessorConnector } from '../src/core/connectors/adapters/external-sdk-text.js';
import { WorkspaceInboxConnector } from '../src/core/connectors/adapters/workspace-inbox.js';
import { ORCHESTRATOR_SYSTEM_ID } from '../src/core/orchestration/types.js';
import { MemoryStorageAdapter } from '../src/core/storage/storage.js';
import {
  analyzeIpv4CidrRoute,
  rankOperationPriorities,
} from '../src/core/coordination/index.js';
import { probeRuntimeCompatibilityEngines } from '../src/core/operations/index.js';
import { createApiRouter } from '../src/server/api.js';

async function createTempPlatform(storage = new MemoryStorageAdapter()) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-stage12-'));
  const platform = new SoSCPlatform({
    storage,
    workspaceRoot: tmpDir,
  });
  await platform.initialize();

  // Onboard real local connectors (HostRuntime + ExternalTextProcessor + WorkspaceInbox)
  const hostConn = new HostRuntimeConnector(
    path.join(tmpDir, 'exports'),
    'sys.host.linux-runtime',
    'conn.host.runtime-01'
  );
  const sdkConn = new ExternalTextProcessorConnector(
    'sys.sdk.text-processor-01',
    'conn.sdk.text-processor-01'
  );
  const inboxConn = new WorkspaceInboxConnector(
    path.join(tmpDir, 'inbox'),
    'sys.storage.workspace-inbox',
    'conn.storage.inbox-01'
  );
  await platform.onboardConnector(hostConn, true);
  await platform.onboardConnector(sdkConn, true);
  await platform.onboardConnector(inboxConn, true);

  // Grant orchestrator permissions matching canonical USIC & UOIC catalogue scopes
  const grantScopes = async (targetSystemId: string, capabilityId: string, requestedScopes: string[]) => {
    const req = await platform.security.requestPermission({
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
      targetSystemId,
      capabilityId,
      requestedScopes,
      justification: 'Stage 12 E2E authorized test grant',
      requestedBy: 'operator.stage12',
    });
    return platform.security.approvePermissionRequest(req.requestId, 'operator.stage12');
  };

  const hostTelGrant = await grantScopes('sys.host.linux-runtime', 'cap.host.telemetry', [
    'host:telemetry:read',
    'host.metrics.read',
  ]);
  const inboxGrant = await grantScopes('sys.storage.workspace-inbox', 'cap.workspace.file.receive', ['inbox:file:write']);
  const sdkGrant = await grantScopes('sys.sdk.text-processor-01', 'cap.text.normalize', ['data:transform']);

  await platform.topology.discoverLocalTopology();

  return { platform, tmpDir, storage, hostTelGrant, inboxGrant, sdkGrant };
}

test('Stage 1 & 2 & 11: UOIC multi-step DAG planning, cycle rejection, UECL execution rationale, FEX/Box64/QEMU probe & honest 6-state matrix', async () => {
  const { platform, tmpDir } = await createTempPlatform();
  try {
    // 1. Valid multi-step DAG with parallel wave + dependent step
    const plan = await platform.operations.uoic.compileMultiStepPlan({
      actorId: 'operator.stage12',
      intendedOutcome: 'Collect live host telemetry and normalize summary payload',
      tasks: [
        {
          taskId: 't_telemetry',
          title: 'Read live host telemetry',
          repeatable: true,
          compileRequest: {
            operationKey: 'op.host.inspect_telemetry',
            actorId: 'operator.stage12',
            targetSystemId: 'sys.host.linux-runtime',
          },
        },
        {
          taskId: 't_sdim',
          title: 'Verify local SDIM attestation',
          repeatable: true,
          compileRequest: {
            operationKey: 'op.security.verify_sdim_identity',
            actorId: 'operator.stage12',
          },
        },
        {
          taskId: 't_normalize',
          title: 'Normalize summary text via SDK connector',
          dependsOn: ['t_telemetry', 't_sdim'],
          repeatable: true,
          compileRequest: {
            operationKey: 'op.data.process_text_digest',
            actorId: 'operator.stage12',
            targetSystemId: 'sys.sdk.text-processor-01',
            parameters: { text: '  SoSC Stage 12 E2E  ' },
          },
        },
      ],
    });

    assert.equal(plan.executed, false, 'UOIC planning must never independently execute');
    assert.equal(plan.grantsAuthority, false, 'UOIC planning must never grant authority');
    assert.equal(plan.valid, true, `Expected valid plan, got errors: ${plan.validationErrors.join('; ')}`);
    assert.equal(plan.parallelWaves.length, 2);
    assert.deepEqual(plan.parallelWaves[0]?.sort(), ['t_sdim', 't_telemetry']);
    assert.deepEqual(plan.parallelWaves[1], ['t_normalize']);

    // 2. Invalid cyclic plan rejected cleanly without executing
    const cyclicPlan = await platform.operations.uoic.compileMultiStepPlan({
      actorId: 'operator.stage12',
      intendedOutcome: 'Cyclic invalid plan',
      tasks: [
        {
          taskId: 'a',
          dependsOn: ['b'],
          compileRequest: { operationKey: 'op.host.inspect_telemetry', actorId: 'operator.stage12' },
        },
        {
          taskId: 'b',
          dependsOn: ['a'],
          compileRequest: { operationKey: 'op.host.inspect_telemetry', actorId: 'operator.stage12' },
        },
      ],
    });
    assert.equal(cyclicPlan.valid, false);
    assert.ok(cyclicPlan.validationErrors.some((e) => /cyclic/i.test(e)));

    const refusedExec = await platform.operations.uecl.executeMultiStepPlan(cyclicPlan, {
      actorId: 'operator.stage12',
    });
    assert.equal(refusedExec.succeeded, false);
    assert.equal(refusedExec.completedTaskIds.length, 0);

    // 3. Stage 2 UECL selects native executor with rationale and executes valid plan wave-by-wave
    const execReport = await platform.operations.uecl.executeMultiStepPlan(plan, {
      actorId: 'operator.stage12',
      explicitApprovalGranted: true,
      approvedBy: 'operator.stage12',
    });
    assert.equal(
      execReport.succeeded,
      true,
      `${execReport.summary} :: ${JSON.stringify(execReport.taskResults.map((r) => ({ taskId: r.taskId, error: r.error, status: r.result?.status })))}`
    );
    assert.equal(execReport.completedTaskIds.length, 3);
    assert.equal(execReport.taskResults[0]!.executorChoice.supported, true);
    assert.equal(execReport.taskResults[0]!.executorChoice.preferredMode, 'native');

    // 4. Stage 1 replanning fails closed cleanly when the only host system becomes unavailable
    const replanned = await platform.operations.uoic.replanMultiStepPlan(plan, {
      unavailableSystemIds: ['sys.sdk.text-processor-01'],
      reason: 'Primary SDK processor disconnected',
    });
    assert.equal(replanned.replanHistory.length, 1);
    assert.equal(replanned.valid, false, 'Replan must fail closed when no alternate system exists');

    // 5. Stage 2 & 11 honest runtime probe (FEX/Box64/QEMU) and 6-state Support Matrix
    const compatProbe = probeRuntimeCompatibilityEngines();
    assert.ok(compatProbe.engines.some((e) => e.engineId === 'native_host' && e.installedOnThisHost));
    assert.ok(compatProbe.engines.some((e) => e.engineId === 'fex_emu'));
    assert.ok(compatProbe.engines.some((e) => e.engineId === 'box64'));
    assert.ok(compatProbe.engines.some((e) => e.engineId === 'qemu_user'));

    const matrix = await platform.operations.uecl.buildAdapterSupportMatrix();
    assert.ok(matrix.adapters.some((a) => a.integrationTier === 'application_and_service' && a.verificationStatus === 'software_tested'));
    assert.ok(matrix.adapters.some((a) => a.integrationTier === 'authorised_firmware_and_oem' && a.verificationStatus === 'declared_capability'));
    // Must not falsely claim physical USB/BLE/CAN hardware is hardware_verified when no physical UDCR device exists
    const hwAdapter = matrix.adapters.find((a) => a.adapterId === 'adapter.hardware.usb_ble_can_serial');
    assert.equal(hwAdapter?.verificationStatus, 'unavailable');
  } finally {
    await platform.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 3 & 6: /31 point-to-point & /32 host routes, advertised vs verified capabilities, and disappearance invalidation', async () => {
  // Pure RFC 3021 /31 point-to-point link & /32 host route checks
  const p2p31 = analyzeIpv4CidrRoute('10.200.0.0', '255.255.255.254', 'wg0');
  assert.equal(p2p31.routingKind, 'point_to_point_rfc3021');
  assert.equal(p2p31.usableHostCount, 2);
  assert.equal(p2p31.broadcastAddress, null, '/31 links must never assume a broadcast address');
  assert.equal(p2p31.peerAddress, '10.200.0.1');

  const host32 = analyzeIpv4CidrRoute('10.200.0.5', '255.255.255.255', 'tun0', { gatewayIp: '10.200.0.1' });
  assert.equal(host32.routingKind, 'host_route_32');
  assert.equal(host32.usableHostCount, 1);
  assert.equal(host32.peerAddress, '10.200.0.1');

  const conv24 = analyzeIpv4CidrRoute('192.168.10.42', '255.255.255.0', 'eth0');
  assert.equal(conv24.routingKind, 'conventional_subnet');
  assert.equal(conv24.networkAddress, '192.168.10.0');
  assert.equal(conv24.broadcastAddress, '192.168.10.255');
  assert.equal(conv24.usableHostCount, 254);

  const { platform, tmpDir } = await createTempPlatform();
  try {
    const localId = platform.nodeIdentity.getNodeId();
    const now = new Date().toISOString();
    const exp = new Date(Date.now() + 60_000).toISOString();

    platform.topology.upsertNode({
      nodeId: 'node.edge.sensor-1',
      identity: {
        nodeId: 'node.edge.sensor-1',
        displayName: 'Edge Sensor 1',
        origin: 'network_peer',
        trustLevel: 'provisional',
        verifiedIdentity: true,
      },
      discovery: {
        status: 'online',
        discoveredAt: now,
        lastSeenAt: now,
        freshnessTtlMs: 60_000,
        expiresAt: exp,
        provenance: 'mdns_direct_probe',
      },
      capabilities: [],
      intentRelay: {
        supportsRelay: false,
        relayAuthorized: false,
        supportedTransports: ['point_to_point_31'],
        supportsFormatTranslation: false,
        supportsStoreAndForward: false,
        maxConcurrentRelays: 0,
      },
      communicationMethods: ['wg0:10.200.0.1/31'],
    });
    platform.topology.upsertEdge({
      edgeId: 'edge:local->sensor1',
      fromNodeId: localId,
      toNodeId: 'node.edge.sensor-1',
      relationshipKind: 'communication_link',
      epistemicOrigin: 'directly_observed',
      provenance: 'p2p_wg0',
      confidence: 0.98,
      observedAt: now,
      freshnessTtlMs: 60_000,
      expiresAt: exp,
      transportKind: 'point_to_point_31',
      bidirectional: true,
      active: true,
      relayPermitted: false,
      metrics: { latencyMs: 6, bandwidthMbps: 150, reliability: 0.97, powerCost: 0.15, contentionPenalty: 0 },
    });

    // Advertised capability must NOT satisfy requireVerifiedCapability=true
    await platform.topology.advertiseCapability({
      nodeId: 'node.edge.sensor-1',
      capabilityId: 'cap.sensor.thermal',
      operations: ['op.sensor.read'],
    });

    const beforeVerify = await platform.pathSelector.selectBestPath({
      actorId: 'operator.stage12',
      sourceNodeId: localId,
      targetNodeId: 'node.edge.sensor-1',
      capabilityId: 'cap.sensor.thermal',
      requireVerifiedCapability: true,
    });
    assert.equal(beforeVerify.found, false, 'Advertised-only capability must not satisfy verified requirement');

    // Explicitly verify capability -> now eligible
    platform.topology.verifyCapabilityOnNode('node.edge.sensor-1', 'cap.sensor.thermal');
    const afterVerify = await platform.pathSelector.selectBestPath({
      actorId: 'operator.stage12',
      sourceNodeId: localId,
      targetNodeId: 'node.edge.sensor-1',
      capabilityId: 'cap.sensor.thermal',
      requireVerifiedCapability: true,
    });
    assert.equal(afterVerify.found, true);

    // Disappearance immediately invalidates topology & path selection
    let invalidatedCount = 0;
    platform.topology.onTopologyInvalidated(() => {
      invalidatedCount++;
    });
    platform.topology.markNodeUnavailable('node.edge.sensor-1', 'Link lost');
    assert.equal(invalidatedCount, 1);

    const afterGone = await platform.pathSelector.selectBestPath({
      actorId: 'operator.stage12',
      sourceNodeId: localId,
      targetNodeId: 'node.edge.sensor-1',
      capabilityId: 'cap.sensor.thermal',
      requireVerifiedCapability: true,
    });
    assert.equal(afterGone.found, false, 'Disappeared device must leave zero stale paths');
  } finally {
    await platform.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 4, 5, 8 & 9: Dynamic priority ranking, unauthorized path rejection, multi-hop pit-stop routing, safe replanning & adaptive outcome learning', async () => {
  // Stage 4 dynamic priority ranking: never lets priority override permissions or safety
  const ranked = rankOperationPriorities([
    {
      intentId: 'intent_unauth_crit',
      title: 'Unauthorized critical command',
      basePriority: 100,
      urgency: 'critical',
      safetyConstraint: 'nominal',
      authorized: false,
      missingPermissions: ['admin:override'],
    },
    {
      intentId: 'intent_normal_low_urgency',
      title: 'Routine telemetry sync',
      basePriority: 40,
      urgency: 'normal',
      safetyConstraint: 'nominal',
      authorized: true,
    },
    {
      intentId: 'intent_urgent_deadline',
      title: 'Time-critical diagnostic capture',
      basePriority: 70,
      urgency: 'high',
      deadlineMsRemaining: 3000,
      dependentTaskCount: 2,
      safetyConstraint: 'nominal',
      authorized: true,
    },
  ]);
  assert.equal(ranked.blocked.length, 1);
  assert.equal(ranked.blocked[0]!.intentId, 'intent_unauth_crit');
  assert.equal(ranked.rankedEligible[0]!.intentId, 'intent_urgent_deadline');

  const { platform, tmpDir } = await createTempPlatform();
  try {
    const localId = platform.nodeIdentity.getNodeId();
    const now = new Date().toISOString();
    const exp = new Date(Date.now() + 120_000).toISOString();

    const makeRelay = async (nodeId: string, relayAuthorized: boolean) => {
      platform.topology.upsertNode({
        nodeId,
        identity: {
          nodeId,
          systemId: nodeId,
          displayName: nodeId,
          origin: 'network_peer',
          trustLevel: 'verified',
          verifiedIdentity: true,
        },
        discovery: {
          status: 'online',
          discoveredAt: now,
          lastSeenAt: now,
          freshnessTtlMs: 120_000,
          expiresAt: exp,
          provenance: 'direct_probe',
        },
        capabilities: [],
        intentRelay: {
          supportsRelay: true,
          relayAuthorized,
          supportedTransports: ['lan_ethernet', 'wifi'],
          supportsFormatTranslation: true,
          supportsStoreAndForward: true,
          maxConcurrentRelays: 4,
        },
        communicationMethods: ['lan_ethernet'],
      });

      if (relayAuthorized) {
        await platform.security.registerIdentity(nodeId, nodeId, 'remote_network', 'verified');
        const permReq = await platform.security.requestPermission({
          subjectSystemId: nodeId,
          targetSystemId: 'sosc.atlas.relay',
          capabilityId: 'cap.atlas.relay',
          requestedScopes: ['relay:forward'],
          justification: `Stage 5/8 authorized relay fixture for ${nodeId}`,
          requestedBy: 'operator.stage12',
        });
        await platform.security.approvePermissionRequest(
          permReq.requestId,
          'operator.stage12',
          'Approved live relay:forward grant'
        );
        await platform.arbitrator.registerResource({
          resourceKey: `atlas:relay:${nodeId}`,
          ownerNodeId: localId,
          ownerSystemId: nodeId,
          resourceClass: 'custom',
          displayName: `Authorized Relay (${nodeId})`,
          accessPolicy: 'shared',
          capacity: 4,
          discoveredBy: 'explicit_registration',
        });
      }
    };

    // Fast UNAUTHORIZED relay vs two AUTHORIZED relays (relay_good_a slightly faster than relay_good_b)
    await makeRelay('relay.fast.unauth', false);
    await makeRelay('relay.auth.a', true);
    await makeRelay('relay.auth.b', true);
    platform.topology.upsertNode({
      nodeId: 'node.target.remote',
      identity: {
        nodeId: 'node.target.remote',
        displayName: 'Remote Target Device',
        origin: 'network_peer',
        trustLevel: 'verified',
        verifiedIdentity: true,
      },
      discovery: {
        status: 'online',
        discoveredAt: now,
        lastSeenAt: now,
        freshnessTtlMs: 120_000,
        expiresAt: exp,
        provenance: 'direct_probe',
      },
      capabilities: [
        {
          capabilityId: 'cap.remote.actuate',
          operations: ['op.remote.sync'],
          state: 'verified',
          requiredPermissions: [],
          updatedAt: now,
        },
      ],
      intentRelay: {
        supportsRelay: false,
        relayAuthorized: false,
        supportedTransports: ['wifi'],
        supportsFormatTranslation: false,
        supportsStoreAndForward: false,
        maxConcurrentRelays: 0,
      },
      communicationMethods: ['wifi'],
    });

    const addEdge = (from: string, to: string, latencyMs: number, relayPermitted: boolean) => {
      platform.topology.upsertEdge({
        edgeId: `edge:${from}->${to}`,
        fromNodeId: from,
        toNodeId: to,
        relationshipKind: 'eligible_relay',
        epistemicOrigin: 'directly_observed',
        provenance: 'direct_mesh_probe',
        confidence: 0.96,
        observedAt: now,
        freshnessTtlMs: 120_000,
        expiresAt: exp,
        transportKind: 'lan_ethernet',
        bidirectional: true,
        active: true,
        relayPermitted,
        metrics: { latencyMs, bandwidthMbps: 500, reliability: 0.96, powerCost: 0.15, contentionPenalty: 0 },
      });
    };

    // Ultra-fast 2ms unauthorized relay path (connectivity exists, relay authorization does NOT!)
    addEdge(localId, 'relay.fast.unauth', 1, false);
    addEdge('relay.fast.unauth', 'node.target.remote', 1, false);

    // Authorized relay A (10ms total)
    addEdge(localId, 'relay.auth.a', 5, true);
    addEdge('relay.auth.a', 'node.target.remote', 5, true);

    // Authorized relay B (18ms total)
    addEdge(localId, 'relay.auth.b', 9, true);
    addEdge('relay.auth.b', 'node.target.remote', 9, true);

    // Loop edge between A and B to verify loop prevention!
    addEdge('relay.auth.a', 'relay.auth.b', 2, true);

    // Stage 5: Selector MUST reject the faster unauthorized path and choose relay.auth.a
    const initialSelect = await platform.pathSelector.selectBestPath({
      actorId: 'operator.stage12',
      sourceNodeId: localId,
      targetNodeId: 'node.target.remote',
      capabilityId: 'cap.remote.actuate',
      requireVerifiedCapability: true,
      maxHops: 2,
    });
    assert.equal(initialSelect.found, true);
    assert.deepEqual(initialSelect.selectedPath?.path.nodeIds, [localId, 'relay.auth.a', 'node.target.remote']);
    const rejectedUnauth = initialSelect.rejectedPaths.find((r) =>
      r.path.nodeIds.includes('relay.fast.unauth')
    );
    assert.ok(rejectedUnauth, 'Unauthorized fast relay path must be explicitly recorded in rejectedPaths');
    assert.ok(
      rejectedUnauth.rawMetricScore > initialSelect.selectedPath!.rawMetricScore,
      'Proves unauthorized path was rejected despite having a higher raw metric score'
    );

    // Stage 8: Multi-hop Pit-Stop succeeds end-to-end via relay.auth.a, and safely replans to relay.auth.b if relay.auth.a fails mid-hop!
    const mhopReplan = await platform.multiHop.coordinateMultiHopOperation({
      actorId: 'operator.stage12',
      sourceNodeId: localId,
      targetNodeId: 'node.target.remote',
      capabilityId: 'cap.remote.actuate',
      requireVerifiedCapability: true,
      payload: { task: 'sync_state', seq: 1 },
      maxHops: 2,
      hopExecutor: async ({ toNodeId, payload }) => {
        if (toNodeId === 'relay.auth.a') {
          return { delivered: false, error: 'Simulated transient link drop on relay.auth.a' };
        }
        return { delivered: true, transformedPayload: { ...payload, lastHop: toNodeId } };
      },
    });
    assert.equal(mhopReplan.succeeded, true, mhopReplan.summary);
    assert.equal(mhopReplan.replanAttempts, 1);
    assert.deepEqual(mhopReplan.selectedPathNodeIds, [localId, 'relay.auth.b', 'node.target.remote']);
    assert.ok(mhopReplan.deliveryAckSha256);
    assert.ok(
      mhopReplan.hopRecords.every((h) => h.executionMode === 'injected_test_executor'),
      'Explicit test hopExecutor runs must be tagged injected_test_executor'
    );

    // Stage 9: Adaptive execution feedback measurably shifts ranking toward relay.auth.b after repeated failures on relay.auth.a
    for (let i = 0; i < 4; i++) {
      await platform.pathSelector.recordPathOutcome({
        actorId: 'operator.stage12',
        nodeIds: [localId, 'relay.auth.a', 'node.target.remote'],
        capabilityId: 'cap.remote.actuate',
        succeeded: false,
        durationMs: 120,
        errorCode: 'LINK_DROP',
      });
    }
    const learnedA = platform.pathSelector.getLearnedPerformance([localId, 'relay.auth.a', 'node.target.remote']);
    assert.equal(learnedA?.epistemicTag, 'learned_estimate');
    assert.ok((learnedA?.learnedReliability ?? 1) < 0.4);

    const adaptedSelect = await platform.pathSelector.selectBestPath({
      actorId: 'operator.stage12',
      sourceNodeId: localId,
      targetNodeId: 'node.target.remote',
      capabilityId: 'cap.remote.actuate',
      requireVerifiedCapability: true,
      maxHops: 2,
    });
    assert.equal(adaptedSelect.found, true);
    assert.deepEqual(
      adaptedSelect.selectedPath?.path.nodeIds,
      [localId, 'relay.auth.b', 'node.target.remote'],
      'Adaptive feedback must shift preference from degraded relay.auth.a to healthy relay.auth.b'
    );

    // Stage 8 DTN store-and-forward fallback when all authorized relays are revoked/unavailable
    platform.topology.revokeRelayAuthorization('relay.auth.a', 'maintenance');
    platform.topology.revokeRelayAuthorization('relay.auth.b', 'maintenance');
    const dtnFallback = await platform.multiHop.coordinateMultiHopOperation({
      actorId: 'operator.stage12',
      sourceNodeId: localId,
      targetNodeId: 'node.target.remote',
      capabilityId: 'cap.remote.actuate',
      payload: { task: 'delayed_delivery' },
      allowStoreAndForward: true,
    });
    assert.equal(dtnFallback.status, 'queued_store_and_forward');
    assert.ok(dtnFallback.dtnBundleId);

    // Stage 4 CAB re-arbitration verifies live state
    const reArb = await platform.brain.reArbitrateOnConditionChange({
      actorId: 'operator.stage12',
      capabilityId: 'cap.host.telemetry',
      operationId: 'op.host.telemetry.read',
      currentSystemId: 'sys.host.linux-runtime',
      reason: 'Periodic condition check',
    });
    assert.equal(reArb.decision, 'proceed_primary');
  } finally {
    await platform.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 7: Hardened Linda Tuple Space ownership, access control, idempotency deduplication, claims & restart persistence', async () => {
  const sharedStorage = new MemoryStorageAdapter();
  const { platform, tmpDir } = await createTempPlatform(sharedStorage);
  try {
    const ts = platform.distributedExtensions.tupleSpace;
    const first = await ts.outWithMetadata(
      'pending_work',
      { task: 'calibrate', target: 'arm_01' },
      'actor.owner',
      300,
      {
        ownerId: 'actor.owner',
        correlationId: 'corr-stage7-1',
        idempotencyKey: 'work:calibrate:arm_01',
        allowedReaders: ['actor.worker_a'],
        allowedConsumers: ['actor.worker_a'],
      }
    );
    assert.equal(first.deduplicated, false);

    // Duplicate publish with same idempotencyKey returns existing tuple without duplicating
    const dup = await ts.outWithMetadata(
      'pending_work',
      { task: 'calibrate', target: 'arm_01' },
      'actor.owner',
      300,
      { idempotencyKey: 'work:calibrate:arm_01' }
    );
    assert.equal(dup.deduplicated, true);
    assert.equal(dup.tuple.tupleId, first.tuple.tupleId);

    // Unauthorized actor cannot read or claim
    assert.equal(ts.rd('pending_work', { task: 'calibrate' }, { actorId: 'actor.intruder' }).length, 0);
    const deniedClaim = await ts.claim('pending_work', { task: 'calibrate' }, 'actor.intruder');
    assert.equal(deniedClaim.claimed, false);
    assert.equal(deniedClaim.deniedCount, 1);

    // Authorized worker can read and claim
    assert.equal(ts.rd('pending_work', { task: 'calibrate' }, { actorId: 'actor.worker_a' }).length, 1);
    const okClaim = await ts.claim('pending_work', { task: 'calibrate' }, 'actor.worker_a');
    assert.equal(okClaim.claimed, true);
    await ts.releaseClaim(okClaim.tuple!.tupleId, 'actor.worker_a');

    // Restart platform with same storage -> persisted tuple survives hydration!
    await platform.close();
    const restarted = new SoSCPlatform({ storage: sharedStorage, workspaceRoot: tmpDir });
    await restarted.initialize();
    const hydrated = restarted.distributedExtensions.tupleSpace.rd(
      'pending_work',
      { task: 'calibrate' },
      { actorId: 'actor.worker_a', correlationId: 'corr-stage7-1' }
    );
    assert.equal(hydrated.length, 1);
    assert.equal(hydrated[0]!.tupleId, first.tuple.tupleId);
    await restarted.close();
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 10 & REST APIs: Operation Continuity interruption, duplicate-execution prevention, live revocation block on resume, and authenticated HTTP endpoints', async () => {
  const { platform, tmpDir, sdkGrant } = await createTempPlatform();
  try {
    const plan = await platform.operations.uoic.compileMultiStepPlan({
      actorId: 'operator.stage12',
      intendedOutcome: 'Export audit artifact (non-repeatable) then normalize summary',
      tasks: [
        {
          taskId: 'step_export_once',
          title: 'Write one-shot workspace archive artifact',
          repeatable: false,
          compileRequest: {
            operationKey: 'op.storage.archive_artifact',
            actorId: 'operator.stage12',
            targetSystemId: 'sys.storage.workspace-inbox',
            parameters: { filename: 'continuity-once.txt', content: 'execute exactly once' },
          },
        },
        {
          taskId: 'step_normalize',
          title: 'Normalize completion tag',
          dependsOn: ['step_export_once'],
          repeatable: true,
          compileRequest: {
            operationKey: 'op.data.process_text_digest',
            actorId: 'operator.stage12',
            targetSystemId: 'sys.sdk.text-processor-01',
            parameters: { text: '  completed cleanly  ' },
          },
        },
      ],
    });
    assert.equal(plan.valid, true, plan.validationErrors.join('; '));

    // 1. Execute and interrupt cleanly right after non-repeatable step 1 completes
    const interrupted = await platform.continuity.executeTrackedPlan(plan, {
      actorId: 'operator.stage12',
      explicitApprovalGranted: true,
      approvedBy: 'operator.stage12',
      interruptAfterTaskId: 'step_export_once',
    });
    assert.equal(interrupted.status, 'interrupted');
    assert.equal(interrupted.checkpoints[0]!.status, 'completed');
    assert.equal(interrupted.checkpoints[0]!.executionCount, 1);
    assert.equal(interrupted.checkpoints[1]!.status, 'pending');

    // 2. Revoke SDK permission BEFORE resume -> live revalidation MUST block resume fail-closed!
    await platform.security.revokeGrant(sdkGrant.grant.grantId, 'operator.stage12', 'Simulated mid-operation revocation');
    const blockedResume = await platform.eac.resumeTrackedOperation(interrupted.operationId, 'operator.stage12', true);
    assert.equal(blockedResume.status, 'blocked_revalidation');
    assert.equal(blockedResume.checkpoints[0]!.executionCount, 1, 'Non-repeatable step must NEVER re-execute');
    assert.equal(blockedResume.checkpoints[1]!.executionCount, 0, 'Step 2 must not execute after revocation');

    // 3. Re-grant permission and resume via EAC -> step 1 is skipped (executionCount stays 1!), step 2 completes!
    const reReq = await platform.security.requestPermission({
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
      targetSystemId: 'sys.sdk.text-processor-01',
      capabilityId: 'cap.text.normalize',
      requestedScopes: ['data:transform'],
      justification: 'Re-authorize after audit review',
      requestedBy: 'operator.stage12',
    });
    await platform.security.approvePermissionRequest(reReq.requestId, 'operator.stage12');

    const resumed = await platform.eac.resumeTrackedOperation(interrupted.operationId, 'operator.stage12', true);
    assert.equal(resumed.status, 'completed');
    assert.equal(resumed.checkpoints[0]!.status, 'skipped_non_repeatable_completed');
    assert.equal(resumed.checkpoints[0]!.executionCount, 1, 'Strict duplicate-execution prevention verified');
    assert.equal(resumed.checkpoints[1]!.status, 'completed');
    assert.equal(resumed.checkpoints[1]!.executionCount, 1);

    // 4. Verify live authenticated REST endpoints (/api/v1/coordination/*)
    const app = express();
    app.use(express.json());
    const { router } = createApiRouter(platform);
    app.use('/api/v1', router);

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}/api/v1`;

    try {
      const claimRes = await fetch(`${base}/auth/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ operatorId: 'operator.stage12', password: 'Stage12!StrongPassword' }),
      });
      assert.equal(claimRes.status, 201);
      const { token } = (await claimRes.json()) as { token: string };

      const overviewRes = await fetch(`${base}/coordination/overview`);
      assert.equal(overviewRes.status, 200);
      const overviewJson = (await overviewRes.json()) as {
        connected: boolean;
        trackedOperations: Array<{ operationId: string }>;
        adapterMatrix: { adapters: unknown[] };
      };
      assert.equal(overviewJson.connected, true);
      assert.ok(overviewJson.trackedOperations.some((o) => o.operationId === interrupted.operationId));
      assert.ok(overviewJson.adapterMatrix.adapters.length >= 5);

      const unauthCompile = await fetch(`${base}/coordination/plans/compile`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intendedOutcome: 'test', tasks: [] }),
      });
      assert.equal(unauthCompile.status, 401, 'Coordination mutating routes must require operator session');

      const authDiscover = await fetch(`${base}/coordination/topology/discover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      });
      assert.equal(authDiscover.status, 200);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  } finally {
    await platform.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
