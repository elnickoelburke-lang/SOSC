import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  FileSystemStorageAdapter,
  MemoryStorageAdapter,
  SoSCPlatform,
  verifySignedNodeManifest,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

describe('UDCA v1.0 — Universal Distributed Coordination Architecture', () => {
  it('generates persistent Ed25519 universal node identities, verifies manifests, and rejects tampered payloads', async () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-udca-id-'));
    const dataDirA = path.join(tempRoot, 'node-a');
    const dataDirB = path.join(tempRoot, 'node-b');

    const nodeA = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(dataDirA),
      workspaceRoot: path.join(tempRoot, 'ws-a'),
    });
    const nodeB = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(dataDirB),
      workspaceRoot: path.join(tempRoot, 'ws-b'),
    });

    try {
      await nodeA.initialize();
      await nodeB.initialize();

      const manifestA = nodeA.getSignedNodeManifest();
      const manifestB = nodeB.getSignedNodeManifest();

      assert.match(manifestA.payload.nodeId, /^udca:node:[0-9a-f]{24}$/);
      assert.match(manifestB.payload.nodeId, /^udca:node:[0-9a-f]{24}$/);
      assert.notEqual(manifestA.payload.nodeId, manifestB.payload.nodeId);
      assert.equal(manifestA.payload.keyAlgorithm, 'Ed25519');

      // Valid cryptographic verification
      const verifyA = verifySignedNodeManifest(manifestA);
      assert.equal(verifyA.valid, true, verifyA.reason);

      // Tampering with any payload field must fail signature & hash verification
      const tampered = structuredClone(manifestA);
      tampered.payload.displayName = 'tampered-node-name';
      const verifyTampered = verifySignedNodeManifest(tampered);
      assert.equal(verifyTampered.valid, false);

      // Restarting Node A against the same storage preserves identical Ed25519 identity
      await nodeA.close();
      const nodeARestarted = new SoSCPlatform({
        storage: new FileSystemStorageAdapter(dataDirA),
        workspaceRoot: path.join(tempRoot, 'ws-a'),
      });
      try {
        await nodeARestarted.initialize();
        assert.equal(nodeARestarted.nodeIdentity.getNodeId(), manifestA.payload.nodeId);
        assert.equal(
          nodeARestarted.getSignedNodeManifest().payload.publicKeyPem,
          manifestA.payload.publicKeyPem
        );
      } finally {
        await nodeARestarted.close();
      }
    } finally {
      await nodeA.close();
      await nodeB.close();
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('federates independent Ed25519-verified nodes, syncs HybridCoordinator peer count, and rejects self-peering or breaking major versions', async () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-udca-fed-'));
    const nodeA = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempRoot, 'ws-a'),
    });
    const nodeB = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempRoot, 'ws-b'),
    });

    try {
      await nodeA.initialize();
      await nodeB.initialize();

      // Zero simulated peers on startup
      assert.equal(nodeA.federation.getVerifiedPeerCount(), 0);
      assert.equal(nodeA.hybrid.getState().peerNodesCount, 0);

      const activeTransports = nodeA.bus
        .getLiveTransportCatalog()
        .filter((t) => t.status === 'active_bus_transport')
        .map((t) => t.protocol);

      // Self-peering must be rejected
      await assert.rejects(
        () =>
          nodeA.federation.registerVerifiedPeer({
            manifest: nodeA.getSignedNodeManifest(),
            localNodeId: nodeA.nodeIdentity.getNodeId(),
            localTransports: activeTransports,
            discoveryMethod: 'direct_signed_manifest',
          }),
        /Cannot register this local node as a remote peer/i
      );

      // Genuine Node B registration succeeds and updates HybridCoordinator peerNodesCount
      const peerB = await nodeA.federation.registerVerifiedPeer({
        manifest: nodeB.getSignedNodeManifest(),
        localNodeId: nodeA.nodeIdentity.getNodeId(),
        localTransports: activeTransports,
        discoveryMethod: 'direct_signed_manifest',
      });
      assert.equal(peerB.signatureVerified, true);
      assert.equal(peerB.status, 'verified_online');
      assert.equal(peerB.negotiatedProtocolVersion, '1.0.0');
      assert.ok(peerB.compatibleTransports.includes('tcp'));
      assert.equal(nodeA.federation.getVerifiedPeerCount(), 1);
      assert.equal(nodeA.hybrid.getState().peerNodesCount, 1);

      // Breaking major version manifest (signed by Node B with major 2.0.0) must be rejected
      const incompatibleManifest = nodeB.nodeIdentity.buildSignedManifest({
        displayName: 'node-b-v2',
        supportedProtocolVersions: ['2.0.0'],
        supportedTransports: ['tcp'],
        supportedEncodings: ['json'],
        registeredSystemCount: 0,
        registeredCapabilityIds: [],
      });
      await assert.rejects(
        () =>
          nodeA.federation.registerVerifiedPeer({
            manifest: incompatibleManifest,
            localNodeId: nodeA.nodeIdentity.getNodeId(),
            localTransports: activeTransports,
            discoveryMethod: 'direct_signed_manifest',
          }),
        /incompatible/i
      );

      // Removing peer resets HybridCoordinator peer count to 0
      const removed = await nodeA.federation.removePeer(peerB.nodeId);
      assert.equal(removed, true);
      assert.equal(nodeA.federation.getVerifiedPeerCount(), 0);
      assert.equal(nodeA.hybrid.getState().peerNodesCount, 0);
    } finally {
      await nodeA.close();
      await nodeB.close();
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('enforces independent capability execution verification and graceful optional degradation during negotiation', async () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-udca-neg-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempRoot, 'ws'),
    });

    try {
      await platform.initialize();
      await platform.registerConnectorByType('host_runtime');
      await platform.registerConnectorByType('workspace_inbox');

      // Before running live capability verification, advertising a capability does NOT prove execution capability.
      const strictBeforeVerify = await platform.negotiator.negotiate({
        initiatorSystemId: 'sys.storage.workspace-inbox',
        targetSystemId: 'sys.host.linux-runtime',
        requiredCapabilities: ['cap.host.telemetry'],
        optionalCapabilities: [],
        requireVerifiedCapabilities: true,
      });
      assert.equal(strictBeforeVerify.status, 'incompatible');
      assert.deepEqual(strictBeforeVerify.unverifiedRequired, ['cap.host.telemetry']);
      assert.equal(strictBeforeVerify.matchedRequired[0].executionValidated, false);

      // Non-strict negotiation with an unavailable optional capability must gracefully degrade
      const degraded = await platform.negotiator.negotiate({
        initiatorSystemId: 'sys.storage.workspace-inbox',
        targetSystemId: 'sys.host.linux-runtime',
        requiredCapabilities: ['cap.host.telemetry'],
        optionalCapabilities: ['cap.optional.ble_gatt_sensor'],
        requireVerifiedCapabilities: false,
      });
      assert.equal(degraded.status, 'negotiated_degraded');
      assert.equal(degraded.degradedOptional.length, 1);
      assert.equal(degraded.degradedOptional[0].capabilityId, 'cap.optional.ble_gatt_sensor');
      assert.equal(degraded.degradedOptional[0].reason, 'not_advertised');

      // Run genuine live execution verification on cap.host.telemetry
      const verifiedCap = await platform.verifyCapability('sys.host.linux-runtime', 'cap.host.telemetry');
      assert.equal(verifiedCap.verificationStatus, 'VERIFIED');

      // Now strict negotiation MUST pass as negotiated_verified
      const strictAfterVerify = await platform.negotiator.negotiate({
        initiatorSystemId: 'sys.storage.workspace-inbox',
        targetSystemId: 'sys.host.linux-runtime',
        requiredCapabilities: ['cap.host.telemetry'],
        optionalCapabilities: [],
        preferredTransports: ['tcp', 'websocket'],
        preferredEncodings: ['gzip+json'],
        requireVerifiedCapabilities: true,
      });
      assert.equal(strictAfterVerify.status, 'negotiated_verified');
      assert.equal(strictAfterVerify.selectedTransport, 'tcp');
      assert.equal(strictAfterVerify.selectedEncoding, 'gzip+json');
      assert.equal(strictAfterVerify.matchedRequired[0].executionValidated, true);
    } finally {
      await platform.close();
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('arbitrates distributed resource ownership under contention with conflict denial, shared coexistence, and priority preemption', async () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-udca-arb-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempRoot, 'ws'),
    });

    try {
      await platform.initialize();

      // 1. Exclusive lease acquired
      const first = await platform.arbitrator.requestLease({
        resourceKey: 'resource:storage:export-bus',
        ownerSystemId: 'sys.host.linux-runtime',
        requesterSystemId: 'sys.worker.alpha',
        mode: 'exclusive',
        priority: 40,
        ttlSeconds: 60,
        purpose: 'Exclusive batch export',
      });
      assert.equal(first.granted, true);
      assert.ok(first.lease);

      // 2. Conflicting lower/equal-priority exclusive request denied
      const conflictExclusive = await platform.arbitrator.requestLease({
        resourceKey: 'resource:storage:export-bus',
        ownerSystemId: 'sys.host.linux-runtime',
        requesterSystemId: 'sys.worker.beta',
        mode: 'exclusive',
        priority: 40,
        ttlSeconds: 60,
        purpose: 'Competing write',
        allowPreemption: false,
      });
      assert.equal(conflictExclusive.granted, false);
      assert.deepEqual(conflictExclusive.conflictLeaseIds, [first.lease.leaseId]);

      // 3. Conflicting shared request also denied while exclusive lease active
      const conflictShared = await platform.arbitrator.requestLease({
        resourceKey: 'resource:storage:export-bus',
        ownerSystemId: 'sys.host.linux-runtime',
        requesterSystemId: 'sys.worker.reader',
        mode: 'shared',
        priority: 50,
        ttlSeconds: 60,
        purpose: 'Read telemetry',
      });
      assert.equal(conflictShared.granted, false);

      // 4. Higher-priority request with allowPreemption preempts the active exclusive lease
      const preempt = await platform.arbitrator.requestLease({
        resourceKey: 'resource:storage:export-bus',
        ownerSystemId: 'sys.host.linux-runtime',
        requesterSystemId: 'sys.worker.critical',
        mode: 'exclusive',
        priority: 95,
        ttlSeconds: 60,
        purpose: 'Emergency safety override',
        allowPreemption: true,
      });
      assert.equal(preempt.granted, true);
      assert.deepEqual(preempt.preemptedLeaseIds, [first.lease.leaseId]);
      assert.ok(preempt.lease);

      // 5. Releasing exclusive lease permits multiple simultaneous shared leases
      const released = await platform.arbitrator.releaseLease(preempt.lease.leaseId);
      assert.equal(released?.status, 'released');

      const shared1 = await platform.arbitrator.requestLease({
        resourceKey: 'resource:storage:export-bus',
        ownerSystemId: 'sys.host.linux-runtime',
        requesterSystemId: 'sys.reader.one',
        mode: 'shared',
        priority: 30,
        ttlSeconds: 60,
        purpose: 'Concurrent read 1',
      });
      const shared2 = await platform.arbitrator.requestLease({
        resourceKey: 'resource:storage:export-bus',
        ownerSystemId: 'sys.host.linux-runtime',
        requesterSystemId: 'sys.reader.two',
        mode: 'shared',
        priority: 30,
        ttlSeconds: 60,
        purpose: 'Concurrent read 2',
      });
      assert.equal(shared1.granted, true);
      assert.equal(shared2.granted, true);
      assert.equal(platform.arbitrator.listLeases(false).length, 2);
    } finally {
      await platform.close();
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('maintains distributed local autonomy during central/federation outage and recovers cleanly', async () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-udca-autonomy-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempRoot, 'ws'),
    });

    try {
      await platform.initialize();
      await platform.registerConnectorByType('host_runtime');
      await platform.registerConnectorByType('workspace_inbox');

      // Switch to local_fallback (central coordination unreachable)
      const fallbackState = platform.hybrid.reportCentralServiceAvailability(false);
      assert.equal(fallbackState.mode, 'local_fallback');
      assert.ok(fallbackState.localSubsystems.every((s) => s.localStatus === 'autonomous_ready'));

      // Local negotiation and local resource arbitration continue operating without central coordinator
      const localNeg = await platform.negotiator.negotiate({
        initiatorSystemId: 'sys.storage.workspace-inbox',
        targetSystemId: 'sys.host.linux-runtime',
        requiredCapabilities: ['cap.host.telemetry'],
        requireVerifiedCapabilities: false,
      });
      assert.notEqual(localNeg.status, 'incompatible');

      const localLease = await platform.arbitrator.requestLease({
        resourceKey: 'resource:local:cpu-budget',
        ownerSystemId: 'sys.host.linux-runtime',
        requesterSystemId: 'sys.storage.workspace-inbox',
        mode: 'exclusive',
        priority: 60,
        ttlSeconds: 60,
        purpose: 'Autonomous local operation during outage',
      });
      assert.equal(localLease.granted, true);

      // Queue offline mutation and then restore central availability
      platform.hybrid.enqueueOfflineMutation('registry', 'sys.host.linux-runtime', 'upsert');
      assert.equal(platform.hybrid.getState().pendingSyncMutations.length, 1);

      platform.hybrid.reportCentralServiceAvailability(true);
      const reconciled = platform.hybrid.reconcilePendingMutations();
      assert.equal(reconciled.reconciledCount, 1);
      assert.equal(reconciled.remaining, 0);
      assert.equal(platform.hybrid.getState().mode, 'hybrid');
      assert.equal(
        platform.hybrid.getState().pendingSyncMutations.filter((m) => !m.synced).length,
        0
      );
    } finally {
      await platform.close();
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('exposes authenticated /api/v1/udca/* endpoints and reports honest conformance results with zero fabricated passes', async () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-udca-api-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempRoot, 'ws'),
    });
    const peerPlatform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempRoot, 'ws-peer'),
    });

    await platform.initialize();
    await peerPlatform.initialize();

    const app = express();
    app.use(express.json());
    const { router, sessionGuard } = createApiRouter(platform, {
      passcodeOverride: 'UdcaTestPasscode!2026',
    });
    await sessionGuard.hydrate();
    app.use('/api/v1', router);

    let server!: http.Server;
    let baseUrl = '';

    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
        }
        resolve();
      });
    });

    try {
      // 1. Public read endpoints work and start with 0 peers
      const manifestRes = await fetch(`${baseUrl}/udca/node-manifest`);
      assert.equal(manifestRes.status, 200);
      const manifest = (await manifestRes.json()) as any;
      assert.equal(verifySignedNodeManifest(manifest).valid, true);

      const ovRes = await fetch(`${baseUrl}/udca/overview`);
      assert.equal(ovRes.status, 200);
      const ov = (await ovRes.json()) as any;
      assert.equal(ov.verifiedPeerCount, 0);
      assert.equal(ov.peers.length, 0);
      assert.ok(Array.isArray(ov.discoveryAdapters) && ov.discoveryAdapters.length >= 5);
      assert.ok(Array.isArray(ov.nativeAgentSpecs) && ov.nativeAgentSpecs.length === 6);

      // 2. Unauthenticated mutating UDCA route must fail with 401
      const unauthConf = await fetch(`${baseUrl}/udca/conformance/run`, { method: 'POST' });
      assert.equal(unauthConf.status, 401);

      // 3. Authenticate operator
      const loginRes = await fetch(`${baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ operatorId: 'udca.tester', password: 'UdcaTestPasscode!2026' }),
      });
      assert.equal(loginRes.status, 200);
      const { token } = (await loginRes.json()) as { token: string };
      const authHeaders = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      };

      // 4. Conformance with 0 registered systems must honestly report 'not_available' for system-dependent checks (0 fabricated passes)
      const confEmptyRes = await fetch(`${baseUrl}/udca/conformance/run`, {
        method: 'POST',
        headers: authHeaders,
      });
      assert.equal(confEmptyRes.status, 200);
      const confEmpty = (await confEmptyRes.json()) as any;
      assert.equal(confEmpty.summary.failed, 0);
      assert.ok(confEmpty.summary.notAvailable >= 2);
      assert.equal(
        confEmpty.checks.find((c: any) => c.checkId === 'udca.negotiation.graceful_degradation').status,
        'not_available'
      );

      // 5. Register genuine host_runtime + workspace_inbox and re-run conformance: all checks now pass
      await fetch(`${baseUrl}/discovery/register`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ type: 'host_runtime' }),
      });
      await fetch(`${baseUrl}/discovery/register`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ type: 'workspace_inbox' }),
      });

      const confLiveRes = await fetch(`${baseUrl}/udca/conformance/run`, {
        method: 'POST',
        headers: authHeaders,
      });
      assert.equal(confLiveRes.status, 200);
      const confLive = (await confLiveRes.json()) as any;
      assert.equal(confLive.summary.failed, 0);
      assert.equal(confLive.summary.notAvailable, 0);
      assert.equal(confLive.summary.passed, confLive.summary.total);

      // 6. Enroll verified peer manifest over REST API & verify conflict + release on leases
      const peerRegRes = await fetch(`${baseUrl}/udca/peers/register`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          manifest: peerPlatform.getSignedNodeManifest(),
          discoveryMethod: 'direct_signed_manifest',
        }),
      });
      assert.equal(peerRegRes.status, 201);

      const leaseRes = await fetch(`${baseUrl}/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'resource:api:exclusive-lock',
          ownerSystemId: 'sys.host.linux-runtime',
          requesterSystemId: 'sys.storage.workspace-inbox',
          mode: 'exclusive',
          priority: 50,
          ttlSeconds: 120,
          purpose: 'API lease verification',
        }),
      });
      assert.equal(leaseRes.status, 201);
      const leaseDecision = (await leaseRes.json()) as any;
      assert.equal(leaseDecision.granted, true);

      // Conflicting lease returns 409
      const leaseConflict = await fetch(`${baseUrl}/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'resource:api:exclusive-lock',
          ownerSystemId: 'sys.host.linux-runtime',
          requesterSystemId: 'sys.other.caller',
          mode: 'exclusive',
          priority: 40,
          ttlSeconds: 120,
          purpose: 'Should conflict',
        }),
      });
      assert.equal(leaseConflict.status, 409);

      // Release lease
      const releaseRes = await fetch(
        `${baseUrl}/udca/leases/${encodeURIComponent(leaseDecision.lease.leaseId)}/release`,
        { method: 'POST', headers: authHeaders }
      );
      assert.equal(releaseRes.status, 200);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await platform.close();
      await peerPlatform.close();
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  });
});
