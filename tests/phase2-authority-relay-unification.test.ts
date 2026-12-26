import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  ATLAS_RELAY_RESOURCE_PREFIX,
  CentralIntelligenceEventBus,
  FileSystemStorageAdapter,
  formatAtlasRelayResourceKey,
  isAtlasRelayResourceKey,
  isSecurityCriticalEvent,
  MemoryStorageAdapter,
  ORCHESTRATOR_SYSTEM_ID,
  parseAtlasRelayResourceKey,
  SoSCPlatform,
} from '../src/core/index.js';

async function grantPermission(
  platform: SoSCPlatform,
  params: {
    subjectSystemId: string;
    targetSystemId: string;
    capabilityId: string;
    scopes: string[];
  }
): Promise<string> {
  const req = await platform.security.requestPermission({
    subjectSystemId: params.subjectSystemId,
    targetSystemId: params.targetSystemId,
    capabilityId: params.capabilityId,
    requestedScopes: params.scopes,
    justification: 'Phase 2 adversarial test grant',
    requestedBy: 'op.phase2',
  });
  const approved = await platform.security.approvePermissionRequest(
    req.requestId,
    'op.phase2',
    'Approved for Phase 2 test'
  );
  return approved.grant.grantId;
}

async function seedTwoHopRelayTopology(
  platform: SoSCPlatform,
  opts: {
    relayNodeId: string;
    relaySystemId?: string;
    targetNodeId: string;
    targetSystemId?: string;
    grantRelayForward?: boolean;
    registerCanonicalUral?: boolean;
  }
): Promise<{ localId: string; relayGrantId?: string }> {
  const localId = platform.nodeIdentity.getNodeId();
  const relaySystemId = opts.relaySystemId ?? opts.relayNodeId;
  const now = new Date().toISOString();
  const exp = new Date(Date.now() + 120_000).toISOString();

  platform.topology.upsertNode({
    nodeId: opts.relayNodeId,
    identity: {
      nodeId: opts.relayNodeId,
      systemId: relaySystemId,
      displayName: opts.relayNodeId,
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
      relayAuthorized: true,
      supportedTransports: ['lan_ethernet'],
      supportsFormatTranslation: false,
      supportsStoreAndForward: false,
      maxConcurrentRelays: 4,
    },
    communicationMethods: ['lan_ethernet'],
  });

  platform.topology.upsertNode({
    nodeId: opts.targetNodeId,
    identity: {
      nodeId: opts.targetNodeId,
      systemId: opts.targetSystemId ?? opts.targetNodeId,
      displayName: opts.targetNodeId,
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
        capabilityId: 'cap.target.exec',
        operations: ['op.target.run'],
        state: 'verified',
        requiredPermissions: ['execute'],
        updatedAt: now,
      },
    ],
    intentRelay: {
      supportsRelay: false,
      relayAuthorized: false,
      supportedTransports: ['lan_ethernet'],
      supportsFormatTranslation: false,
      supportsStoreAndForward: false,
      maxConcurrentRelays: 0,
    },
    communicationMethods: ['lan_ethernet'],
  });

  const addEdge = (from: string, to: string) => {
    platform.topology.upsertEdge({
      edgeId: `edge:${from}->${to}`,
      fromNodeId: from,
      toNodeId: to,
      relationshipKind: 'eligible_relay',
      epistemicOrigin: 'directly_observed',
      provenance: 'direct_probe',
      confidence: 0.98,
      observedAt: now,
      freshnessTtlMs: 120_000,
      expiresAt: exp,
      transportKind: 'lan_ethernet',
      bidirectional: true,
      active: true,
      relayPermitted: true,
      metrics: { latencyMs: 5, bandwidthMbps: 500, reliability: 0.98, powerCost: 0.1, contentionPenalty: 0 },
    });
  };
  addEdge(localId, opts.relayNodeId);
  addEdge(opts.relayNodeId, opts.targetNodeId);

  let relayGrantId: string | undefined;
  if (opts.grantRelayForward) {
    await platform.security.registerIdentity(relaySystemId, opts.relayNodeId, 'remote_network', 'verified');
    relayGrantId = await grantPermission(platform, {
      subjectSystemId: relaySystemId,
      targetSystemId: 'sosc.atlas.relay',
      capabilityId: 'cap.atlas.relay',
      scopes: ['relay:forward'],
    });
  }

  if (opts.registerCanonicalUral) {
    await platform.arbitrator.registerResource({
      resourceKey: formatAtlasRelayResourceKey(opts.relayNodeId),
      ownerNodeId: localId,
      ownerSystemId: relaySystemId,
      resourceClass: 'custom',
      displayName: `Relay ${opts.relayNodeId}`,
      accessPolicy: 'shared',
      capacity: 4,
      discoveredBy: 'explicit_registration',
    });
  }

  return { localId, relayGrantId };
}

test('Phase 2.1: Canonical URAL relay resource key helper enforces atlas:relay:<nodeId> with zero legacy fallback', () => {
  assert.equal(ATLAS_RELAY_RESOURCE_PREFIX, 'atlas:relay:');
  assert.equal(formatAtlasRelayResourceKey('relay.eu1'), 'atlas:relay:relay.eu1');
  assert.equal(formatAtlasRelayResourceKey('  relay.eu1  '), 'atlas:relay:relay.eu1');
  assert.throws(() => formatAtlasRelayResourceKey(''), /non-empty nodeId/i);
  assert.throws(() => formatAtlasRelayResourceKey('   '), /non-empty nodeId/i);

  assert.equal(parseAtlasRelayResourceKey('atlas:relay:relay.eu1'), 'relay.eu1');
  assert.equal(isAtlasRelayResourceKey('atlas:relay:relay.eu1'), true);

  // Zero dual-key fallback: legacy `relay:<id>` and malformed keys MUST be rejected
  assert.equal(parseAtlasRelayResourceKey('relay:relay.eu1'), null);
  assert.equal(isAtlasRelayResourceKey('relay:relay.eu1'), false);
  assert.equal(parseAtlasRelayResourceKey('atlas:relay:'), null);
  assert.equal(parseAtlasRelayResourceKey('atlas:relay:   '), null);
});

test('Phase 2.2: Missing, spoofed, and unprivileged actors fail closed (no ORCHESTRATOR_SYSTEM_ID escalation)', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    const { localId } = await seedTwoHopRelayTopology(platform, {
      relayNodeId: 'relay.p2.actor',
      targetNodeId: 'target.p2.actor',
      targetSystemId: 'sys.target.p2',
      grantRelayForward: true,
      registerCanonicalUral: true,
    });

    // Grant target permission ONLY to ORCHESTRATOR_SYSTEM_ID and sys.caller.allowed, NOT to sys.caller.unprivileged
    await grantPermission(platform, {
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
      targetSystemId: 'sys.target.p2',
      capabilityId: 'cap.target.exec',
      scopes: ['execute'],
    });
    await platform.security.registerIdentity('sys.caller.unprivileged', 'Unprivileged Caller', 'remote_network', 'verified');
    await platform.security.registerIdentity('sys.caller.allowed', 'Allowed Caller', 'remote_network', 'verified');
    await grantPermission(platform, {
      subjectSystemId: 'sys.caller.allowed',
      targetSystemId: 'sys.target.p2',
      capabilityId: 'cap.target.exec',
      scopes: ['execute'],
    });

    // 1. Blank and whitespace actorId fail closed with MISSING_ACTOR_IDENTITY
    const emptySelect = await platform.pathSelector.selectBestPath({
      actorId: '   ',
      sourceNodeId: localId,
      targetNodeId: 'target.p2.actor',
      targetSystemId: 'sys.target.p2',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
    });
    assert.equal(emptySelect.found, false);
    assert.equal(emptySelect.errorCode, 'MISSING_ACTOR_IDENTITY');

    const emptyMultiHop = await platform.multiHop.coordinateMultiHopOperation({
      actorId: '',
      sourceNodeId: localId,
      targetNodeId: 'target.p2.actor',
      targetSystemId: 'sys.target.p2',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
      allowStoreAndForward: true, // Anonymous callers MUST NOT enqueue DTN bundles
      payload: { cmd: 'ping' },
    });
    assert.equal(emptyMultiHop.succeeded, false);
    assert.equal(emptyMultiHop.status, 'failed_no_authorized_path');
    assert.equal(emptyMultiHop.errorCode, 'MISSING_ACTOR_IDENTITY');
    assert.equal(emptyMultiHop.dtnBundleId, undefined);

    // 2. Spoofed unregistered actorId fails closed with ACTOR_IDENTITY_DENIED
    const spoofed = await platform.pathSelector.selectBestPath({
      actorId: 'attacker.spoofed.actor',
      sourceNodeId: localId,
      targetNodeId: 'target.p2.actor',
      targetSystemId: 'sys.target.p2',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
    });
    assert.equal(spoofed.found, false);
    assert.equal(spoofed.errorCode, 'ACTOR_IDENTITY_DENIED');

    // 3. Registered unprivileged caller is DENIED even though ORCHESTRATOR_SYSTEM_ID holds the grant
    const unpriv = await platform.pathSelector.selectBestPath({
      actorId: 'sys.caller.unprivileged',
      sourceNodeId: localId,
      targetNodeId: 'target.p2.actor',
      targetSystemId: 'sys.target.p2',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
    });
    assert.equal(unpriv.found, false);
    assert.ok(
      unpriv.rejectedPaths.some((r) => (r.rejectedReason ?? '').includes('sys.caller.unprivileged')),
      'Denial reason must reflect the actual caller subject, not ORCHESTRATOR_SYSTEM_ID'
    );

    // 4. Explicitly authorized caller succeeds
    const allowed = await platform.pathSelector.selectBestPath({
      actorId: 'sys.caller.allowed',
      sourceNodeId: localId,
      targetNodeId: 'target.p2.actor',
      targetSystemId: 'sys.target.p2',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
    });
    assert.equal(allowed.found, true);
    assert.deepEqual(allowed.selectedPath?.path.nodeIds, [localId, 'relay.p2.actor', 'target.p2.actor']);
  } finally {
    await platform.close();
  }
});

test('Phase 2.3: Topology relayAuthorized boolean alone is NOT authority; live relay:forward, SDIM revocation, and canonical URAL fencing enforced', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    // Seed relay with topology relayAuthorized=true + edge.relayPermitted=true, WITHOUT SecurityEngine relay:forward grant
    const { localId } = await seedTwoHopRelayTopology(platform, {
      relayNodeId: 'relay.bool.only',
      targetNodeId: 'target.bool.only',
      grantRelayForward: false,
      registerCanonicalUral: true,
    });

    const deniedNoGrant = await platform.pathSelector.selectBestPath({
      actorId: 'op.phase2',
      sourceNodeId: localId,
      targetNodeId: 'target.bool.only',
    });
    assert.equal(deniedNoGrant.found, false);
    assert.match(deniedNoGrant.rejectedPaths[0]?.rejectedReason ?? '', /SecurityEngine|identity|relay:forward/i);

    // Now provision live relay:forward grant -> becomes eligible
    await platform.security.registerIdentity('relay.bool.only', 'Bool Relay', 'remote_network', 'verified');
    await grantPermission(platform, {
      subjectSystemId: 'relay.bool.only',
      targetSystemId: 'sosc.atlas.relay',
      capabilityId: 'cap.atlas.relay',
      scopes: ['relay:forward'],
    });
    const allowedNow = await platform.pathSelector.selectBestPath({
      actorId: 'op.phase2',
      sourceNodeId: localId,
      targetNodeId: 'target.bool.only',
    });
    assert.equal(allowedNow.found, true);

    // Fencing LEGACY key `relay:relay.bool.only` must NOT alias canonical `atlas:relay:relay.bool.only`
    const legacyFenceLease = await platform.arbitrator.requestLease({
      resourceKey: 'relay:relay.bool.only',
      ownerSystemId: 'relay.bool.only',
      requesterSystemId: 'op.phase2',
      mode: 'exclusive',
      priority: 50,
      ttlSeconds: 60,
      purpose: 'Legacy key test',
    });
    assert.equal(legacyFenceLease.granted, true);
    await platform.arbitrator.yieldConflictingLocalLease(
      legacyFenceLease.lease!.leaseId,
      'rem_legacy_1',
      'peer.remote.1',
      'Legacy key split-brain fence test',
      {
        priority: 99,
        acquiredAt: new Date(Date.now() - 5000).toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      }
    );
    assert.equal(platform.arbitrator.isResourceFenced('relay:relay.bool.only'), true);
    const unaffectedByLegacyFence = await platform.pathSelector.selectBestPath({
      actorId: 'op.phase2',
      sourceNodeId: localId,
      targetNodeId: 'target.bool.only',
    });
    assert.equal(unaffectedByLegacyFence.found, true, 'Legacy relay:<id> fence must not alias canonical atlas:relay:<id>');

    // Fencing CANONICAL key `atlas:relay:relay.bool.only` MUST reject the relay at selection time!
    const canonicalKey = formatAtlasRelayResourceKey('relay.bool.only');
    const localCanonLease = await platform.arbitrator.requestLease({
      resourceKey: canonicalKey,
      ownerSystemId: 'relay.bool.only',
      requesterSystemId: 'op.phase2',
      mode: 'exclusive',
      priority: 50,
      ttlSeconds: 60,
      purpose: 'Canonical lease to trigger split-brain fence',
    });
    assert.equal(localCanonLease.granted, true);
    await platform.arbitrator.yieldConflictingLocalLease(
      localCanonLease.lease!.leaseId,
      'rem_canon_1',
      'peer.remote.1',
      'Canonical relay split-brain fence test',
      {
        priority: 99,
        acquiredAt: new Date(Date.now() - 5000).toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      }
    );
    assert.equal(platform.arbitrator.isResourceFenced(canonicalKey), true);

    const deniedByCanonicalFence = await platform.pathSelector.selectBestPath({
      actorId: 'op.phase2',
      sourceNodeId: localId,
      targetNodeId: 'target.bool.only',
    });
    assert.equal(deniedByCanonicalFence.found, false);
    assert.match(deniedByCanonicalFence.rejectedPaths[0]?.rejectedReason ?? '', /fence/i);

    // Clear canonical fence, then revoke relay in SDIM -> MUST be rejected fail-closed!
    const fenceCleared = await platform.arbitrator.acknowledgeHardwareFence(
      canonicalKey,
      localCanonLease.lease!.leaseId,
      true
    );
    assert.equal(fenceCleared, true);
    assert.equal(platform.arbitrator.isResourceFenced(canonicalKey), false);
    await platform.sdim.issueRevocationRecord({
      targetNodeId: 'relay.bool.only',
      scope: 'all_keys',
      reason: 'Compromised relay key',
    });
    const deniedBySdim = await platform.pathSelector.selectBestPath({
      actorId: 'op.phase2',
      sourceNodeId: localId,
      targetNodeId: 'target.bool.only',
    });
    assert.equal(deniedBySdim.found, false);
    assert.match(deniedBySdim.rejectedPaths[0]?.rejectedReason ?? '', /revoked in SDIM/i);
  } finally {
    await platform.close();
  }
});

test('Phase 2.4: No implicit simulated delivery + mid-execution TOCTOU revocation & lease invalidation abort forwarding + CAB multihop_relay receipts', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    const { localId, relayGrantId } = await seedTwoHopRelayTopology(platform, {
      relayNodeId: 'relay.toctou.1',
      targetNodeId: 'target.toctou.1',
      targetSystemId: 'sys.target.toctou',
      grantRelayForward: true,
      registerCanonicalUral: true,
    });
    await platform.security.registerIdentity('sys.caller.toctou', 'TOCTOU Caller', 'remote_network', 'verified');
    const callerGrantId = await grantPermission(platform, {
      subjectSystemId: 'sys.caller.toctou',
      targetSystemId: 'sys.target.toctou',
      capabilityId: 'cap.target.exec',
      scopes: ['execute'],
    });

    // 1. Omitting hopExecutor MUST fail closed with HOP_TRANSPORT_UNAVAILABLE (no simulated delivery or fabricated ACK!)
    const noTransport = await platform.multiHop.coordinateMultiHopOperation({
      actorId: 'sys.caller.toctou',
      correlationId: 'corr_no_transport_1',
      sourceNodeId: localId,
      targetNodeId: 'target.toctou.1',
      targetSystemId: 'sys.target.toctou',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
      payload: { step: 'must_fail_closed' },
    });
    assert.equal(noTransport.succeeded, false);
    assert.equal(noTransport.status, 'failed_hop_delivery');
    assert.equal(noTransport.errorCode, 'HOP_TRANSPORT_UNAVAILABLE');
    assert.equal(noTransport.deliveryAckSha256, undefined);
    assert.equal(noTransport.hopRecords[0]?.executionMode, 'unavailable');

    // CAB must have recorded a correlated multihop_relay failure receipt
    const noTransportCab = platform.brain
      .listDecisions(50)
      .find((d) => d.sourcePath === 'multihop_relay' && d.correlationId === 'corr_no_transport_1');
    assert.ok(noTransportCab, 'CAB must record correlated multihop_relay authority receipt');
    assert.equal(noTransportCab.succeeded, false);

    // 2. TOCTOU Attack A: URAL lease revoked/released between hop 0 and hop 1 -> hop 1 ABORTS BEFORE hopExecutor runs!
    const executedHopsLeaseTest: number[] = [];
    const leaseDropRes = await platform.multiHop.coordinateMultiHopOperation({
      actorId: 'sys.caller.toctou',
      correlationId: 'corr_toctou_lease',
      sourceNodeId: localId,
      targetNodeId: 'target.toctou.1',
      targetSystemId: 'sys.target.toctou',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
      payload: { step: 'lease_drop' },
      hopExecutor: async ({ hopIndex }) => {
        executedHopsLeaseTest.push(hopIndex);
        if (hopIndex === 0) {
          // Simulate URAL reclaiming the relay lease mid-flight before hop 1!
          const activeLeases = platform.arbitrator
            .listLeases(false)
            .filter((l) => l.resourceKey === formatAtlasRelayResourceKey('relay.toctou.1'));
          assert.equal(activeLeases.length, 1, 'Active canonical atlas:relay:<nodeId> lease must exist during hop 0');
          await platform.arbitrator.releaseLeaseWithPromotion(activeLeases[0]!.leaseId, {
            actorSystemId: 'op.phase2',
            operatorOverride: true,
          });
        }
        return { delivered: true, ackId: `ack_${hopIndex}` };
      },
    });
    assert.equal(leaseDropRes.succeeded, false);
    assert.equal(leaseDropRes.errorCode, 'RELAY_LEASE_INACTIVE');
    assert.deepEqual(executedHopsLeaseTest, [0], 'hopExecutor must NEVER be invoked for hop 1 after lease invalidation');
    assert.equal(leaseDropRes.hopRecords[1]?.status, 'blocked_unauthorized');

    // 3. TOCTOU Attack B: Relay grant revoked between hop 0 and hop 1 -> hop 1 ABORTS BEFORE hopExecutor runs!
    const executedHopsRelayRevoke: number[] = [];
    const relayRevokeRes = await platform.multiHop.coordinateMultiHopOperation({
      actorId: 'sys.caller.toctou',
      correlationId: 'corr_toctou_relay_revoke',
      sourceNodeId: localId,
      targetNodeId: 'target.toctou.1',
      targetSystemId: 'sys.target.toctou',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
      payload: { step: 'relay_revoke' },
      hopExecutor: async ({ hopIndex }) => {
        executedHopsRelayRevoke.push(hopIndex);
        if (hopIndex === 0 && relayGrantId) {
          await platform.security.revokeGrant(relayGrantId, 'op.phase2', 'Mid-hop relay compromise');
        }
        return { delivered: true, ackId: `ack_${hopIndex}` };
      },
    });
    assert.equal(relayRevokeRes.succeeded, false);
    assert.equal(relayRevokeRes.errorCode, 'RELAY_NOT_AUTHORIZED');
    assert.deepEqual(executedHopsRelayRevoke, [0], 'hopExecutor must NEVER be invoked for hop 1 after relay grant revocation');
    assert.equal(relayRevokeRes.hopRecords[1]?.status, 'blocked_unauthorized');

    // Re-grant relay, then test TOCTOU Attack C: Caller grant revoked between hop 0 and hop 1!
    await grantPermission(platform, {
      subjectSystemId: 'relay.toctou.1',
      targetSystemId: 'sosc.atlas.relay',
      capabilityId: 'cap.atlas.relay',
      scopes: ['relay:forward'],
    });
    platform.topology.grantRelayAuthorization({
      nodeId: 'relay.toctou.1',
      grantId: 'regranted_for_caller_test',
      authorizedBy: 'op.phase2',
      permitOnConnectedEdges: true,
    });
    const executedHopsCallerRevoke: number[] = [];
    const callerRevokeRes = await platform.multiHop.coordinateMultiHopOperation({
      actorId: 'sys.caller.toctou',
      correlationId: 'corr_toctou_caller_revoke',
      sourceNodeId: localId,
      targetNodeId: 'target.toctou.1',
      targetSystemId: 'sys.target.toctou',
      capabilityId: 'cap.target.exec',
      requiredPermissions: ['execute'],
      payload: { step: 'caller_revoke' },
      hopExecutor: async ({ hopIndex }) => {
        executedHopsCallerRevoke.push(hopIndex);
        if (hopIndex === 0) {
          await platform.security.revokeGrant(callerGrantId, 'op.phase2', 'Mid-hop caller revocation');
        }
        return { delivered: true, ackId: `ack_${hopIndex}` };
      },
    });
    assert.equal(callerRevokeRes.succeeded, false);
    assert.equal(callerRevokeRes.errorCode, 'CALLER_PERMISSION_DENIED');
    assert.deepEqual(executedHopsCallerRevoke, [0], 'hopExecutor must NEVER be invoked for hop 1 after caller revocation');
    assert.equal(callerRevokeRes.hopRecords[1]?.status, 'blocked_unauthorized');
  } finally {
    await platform.close();
  }
});

test('Phase 2.5: Security-critical revocation events survive ordinary event floods in bounded EventBus & Supervisor queues', async () => {
  const storage = new MemoryStorageAdapter();
  const bus = new CentralIntelligenceEventBus(80, storage);

  // Publish all 4 security-critical revocation event types
  const criticalTypes = [
    { type: 'security_revocation' as const, subjectId: 'sys.rev.1' },
    { type: 'permission_revoked' as const, subjectId: 'sys.rev.2' },
    { type: 'binary_revoked' as const, subjectId: 'bin.rev.3' },
    { type: 'autonomy_envelope_revoked' as const, subjectId: 'env.rev.4' },
  ];
  const criticalIds = new Set<string>();
  for (const c of criticalTypes) {
    const evt = bus.publish({
      source: c.type === 'autonomy_envelope_revoked' ? 'supervisor' : 'security',
      type: c.type,
      severity: 'critical',
      subjectId: c.subjectId,
      summary: `Critical revocation ${c.type} for ${c.subjectId}`,
    });
    assert.equal(isSecurityCriticalEvent(evt), true);
    criticalIds.add(evt.eventId);
  }

  // Flood with 350 ordinary info events (4x+ maxHistory=80 and 7x MAX_PERSISTED_EVENTS=50)
  for (let i = 0; i < 350; i++) {
    bus.publish({
      source: 'operations',
      type: 'telemetry_updated',
      severity: 'info',
      subjectId: `noise.${i}`,
      summary: `Ordinary telemetry burst #${i}`,
    });
  }

  // 1. EventBus memory stays strictly bounded at maxHistory=80 AND preserves ALL 4 critical events
  const stats = bus.getStats();
  assert.equal(stats.totalBuffered, 80);
  assert.equal(stats.criticalBuffered, 4);
  assert.ok(stats.droppedNormalEvents >= 270);
  assert.equal(stats.droppedCriticalEvents, 0);
  const recentAll = bus.listRecent(100);
  for (const id of criticalIds) {
    assert.ok(
      recentAll.some((e) => e.eventId === id),
      `EventBus history must retain critical event ${id} under info burst`
    );
  }

  // 2. Persisted snapshot survives flush() + hydrate() on fresh bus instance
  await bus.flush();
  const bus2 = new CentralIntelligenceEventBus(80, storage);
  await bus2.hydrate();
  const hydrated = bus2.listRecent(100);
  assert.ok(hydrated.length <= 50, 'Persisted snapshot stays strictly bounded at MAX_PERSISTED_EVENTS=50');
  for (const id of criticalIds) {
    assert.ok(
      hydrated.some((e) => e.eventId === id),
      `Hydrated EventBus snapshot must retain critical event ${id}`
    );
  }

  // 3. Supervisor bounded dual-lane queue preserves ALL 4 critical events under a 350-event ordinary flood
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  try {
    for (const c of criticalTypes) {
      platform.supervisor.enqueueEvent({
        eventId: `crit_${c.subjectId}`,
        timestamp: new Date().toISOString(),
        source: c.type === 'autonomy_envelope_revoked' ? 'supervisor' : 'security',
        type: c.type,
        severity: 'critical',
        subjectId: c.subjectId,
        summary: `Revocation flood test for ${c.subjectId}`,
        payload: {},
      });
    }
    for (let i = 0; i < 350; i++) {
      platform.supervisor.enqueueEvent({
        eventId: `norm_${i}`,
        timestamp: new Date().toISOString(),
        source: 'operations',
        type: 'telemetry_updated',
        severity: 'info',
        subjectId: `noise.${i}`,
        summary: `Ordinary burst ${i}`,
        payload: {},
      });
    }

    const qStats = platform.supervisor.getPendingQueueStats();
    assert.equal(qStats.pendingCriticalCount, 4, 'All 4 critical events must remain in critical lane');
    assert.equal(qStats.pendingNormalCount, 100, 'Normal lane remains strictly bounded at 100');
    assert.equal(qStats.droppedNormalEvents, 250);
    assert.equal(qStats.droppedCriticalOverflowEvents, 0);

    const trace = await platform.supervisor.runCycle('phase2_revocation_flood_test');
    assert.equal(trace.criticalEventsProcessedCount, 4);
    assert.equal(trace.proposalsCreated.length, 4, 'All 4 distinct security-critical revocations must produce review proposals');
    const snap = platform.supervisor.getStatusSnapshot();
    for (const c of criticalTypes) {
      assert.ok(
        snap.proposals.some((p) => p.targetRef === c.subjectId),
        `Supervisor must create operator review proposal for revoked target ${c.subjectId}`
      );
    }
  } finally {
    await platform.close();
  }
});

test('Phase 2.6: Atlas tier-aware expiry excludes expired T4/T5 fail-closed, excludes T1-T3 by default with stale opt-in, and prunes deterministically across restart', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-phase2-atlas-expiry-'));
  const dataDir = path.join(tempRoot, 'data');

  const platform = new SoSCPlatform({ storage: new FileSystemStorageAdapter(dataDir) });
  await platform.initialize();

  try {
    // Seed Tier 1-3 public BGP prefix + CAIDA relationship + RIPE Atlas observation
    await platform.atlas.ingestRipeRisBgp([
      { prefix: '198.51.100.0/24', originAsn: 64600, asPath: [3356, 64600], rpkiStatus: 'valid' },
    ]);
    await platform.atlas.ingestCaidaAsRelationships('3356|64600|-1|bgp\n3356|64601|-1|bgp');
    await platform.atlas.ingestRipeAtlasMeasurements([
      {
        measurementId: 8801,
        probeId: 6001,
        probeAsn: 64600,
        targetRef: '198.51.100.10',
        targetNodeId: 'atlas:prefix:198.51.100.0/24',
        reachable: true,
        avgRttMs: 5.5,
      },
    ]);

    // Seed Tier 4-5 executable corridor: sosc.exp.src -> relay.exp.1 -> sosc.exp.dst
    await platform.atlas.registerMediumSegment({
      fromNodeId: 'sosc.exp.src',
      toNodeId: 'relay.exp.1',
      medium: 'wired_ethernet',
      epistemicTier: 'verified_capability',
      latencyMs: 4,
    });
    await platform.atlas.registerMediumSegment({
      fromNodeId: 'relay.exp.1',
      toNodeId: 'sosc.exp.dst',
      medium: 'wired_ethernet',
      epistemicTier: 'verified_capability',
      latencyMs: 4,
    });
    await platform.security.registerIdentity('sys.relay.exp.1', 'Expiry Relay', 'remote_network', 'verified');
    await grantPermission(platform, {
      subjectSystemId: 'sys.relay.exp.1',
      targetSystemId: 'sosc.atlas.relay',
      capabilityId: 'cap.atlas.relay',
      scopes: ['relay:forward'],
    });
    const reg = await platform.atlas.registerParticipatingRelay({
      nodeId: 'relay.exp.1',
      systemId: 'sys.relay.exp.1',
      displayName: 'Expiry Relay',
      actorId: 'op.phase2',
      allowedMedia: ['wired_ethernet'],
    });
    assert.equal(reg.registered, true);

    // Sanity check: before expiry, both T1-T3 lookup and T4-T5 executable corridor succeed
    const freshNow = Date.now();
    const freshPrefix = platform.atlas.lookupPrefix('198.51.100.10', { nowMs: freshNow });
    assert.equal(freshPrefix.longestPrefixMatch?.cidr, '198.51.100.0/24');
    assert.equal(freshPrefix.stale, false);

    const freshCorridor = await platform.atlas.planCorridors({
      sourceNodeId: 'sosc.exp.src',
      targetNodeId: 'sosc.exp.dst',
      nowMs: freshNow,
    });
    assert.ok(freshCorridor.authorizedExecutableCorridor);
    assert.equal(freshCorridor.authorizedExecutableCorridor.executable, true);

    // Jump 45 days into the future -> ALL records (including 30-day CAIDA TTL) are now expired!
    const futureNow = freshNow + 45 * 24 * 60 * 60 * 1000;

    // 1. Default T1-T3 lookups exclude expired records
    const expiredPrefixDefault = platform.atlas.lookupPrefix('198.51.100.10', { nowMs: futureNow });
    assert.equal(expiredPrefixDefault.longestPrefixMatch, null);
    assert.equal(expiredPrefixDefault.matchedPrefixes.length, 0);

    const expiredAsnDefault = platform.atlas.lookupAsn(64600, { nowMs: futureNow });
    assert.equal(expiredAsnDefault.node, null);
    assert.equal(expiredAsnDefault.originatedPrefixes.length, 0);

    // 2. Explicit opt-in returns stale T1-T3 public baseline AND flags stale=true
    const stalePrefixOptIn = platform.atlas.lookupPrefix('198.51.100.10', {
      nowMs: futureNow,
      includeStalePublicBaseline: true,
    });
    assert.equal(stalePrefixOptIn.longestPrefixMatch?.cidr, '198.51.100.0/24');
    assert.equal(stalePrefixOptIn.stale, true);
    assert.ok(stalePrefixOptIn.staleRecordIds.length > 0);
    assert.equal(stalePrefixOptIn.matchedPrefixes[0]?.stale, true);

    const staleAsnOptIn = platform.atlas.lookupAsn(64600, {
      nowMs: futureNow,
      includeStalePublicBaseline: true,
    });
    assert.equal(staleAsnOptIn.node?.asn, 64600);
    assert.equal(staleAsnOptIn.stale, true);

    const stalePublicCorridor = await platform.atlas.planCorridors({
      sourceNodeId: 'atlas:asn:64600',
      targetNodeId: 'atlas:asn:64601',
      nowMs: futureNow,
      includeStalePublicBaseline: true,
    });
    assert.ok(stalePublicCorridor.publicMacroCorridor);
    assert.equal(stalePublicCorridor.publicMacroCorridor.executable, false);
    assert.equal(stalePublicCorridor.publicMacroCorridor.stale, true);
    assert.equal(stalePublicCorridor.authorizedExecutableCorridor, null);

    // 3. Expired Tier 4/5 records MUST be excluded fail-closed from authorizedExecutableCorridor EVEN WITH includeStalePublicBaseline=true!
    const expiredExecCorridor = await platform.atlas.planCorridors({
      sourceNodeId: 'sosc.exp.src',
      targetNodeId: 'sosc.exp.dst',
      nowMs: futureNow,
      includeStalePublicBaseline: true,
    });
    assert.equal(expiredExecCorridor.authorizedExecutableCorridor, null);
    assert.ok(
      expiredExecCorridor.rejectedRelayCandidates.some((r) => /expired/i.test(r.reason)),
      'Expired T4/T5 endpoints or relays must be recorded in rejectedRelayCandidates'
    );

    // 4. Deterministic pruning removes expired records from memory AND persisted StorageAdapter
    const pruneRes = await platform.atlas.pruneExpiredRecords({ nowMs: futureNow });
    assert.ok(pruneRes.prunedNodeIds.length >= 5);
    assert.ok(pruneRes.prunedEdgeIds.length >= 3);
    assert.ok(pruneRes.prunedObservationIds.length >= 1);
    assert.equal(platform.atlas.getOverview().totalNodes, 0);
    assert.equal(platform.atlas.getOverview().totalEdges, 0);
    assert.equal(platform.atlas.getOverview().totalObservations, 0);
  } finally {
    await platform.close();
  }

  // Verify pruned records stay absent after full platform restart on the same FileSystemStorageAdapter
  const platform2 = new SoSCPlatform({ storage: new FileSystemStorageAdapter(dataDir) });
  await platform2.initialize();
  try {
    assert.equal(platform2.atlas.getOverview().totalNodes, 0);
    assert.equal(platform2.atlas.getOverview().totalEdges, 0);
    assert.equal(platform2.atlas.getOverview().totalObservations, 0);
  } finally {
    await platform2.close();
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});
