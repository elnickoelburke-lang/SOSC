import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  MemoryStorageAdapter,
  ORCHESTRATOR_SYSTEM_ID,
  SoSCPlatform,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function startNodeServer(platform: SoSCPlatform, passcode: string) {
  const app = express();
  app.use(express.json());
  const { router, sessionGuard } = createApiRouter(platform, { passcodeOverride: passcode });
  await sessionGuard.hydrate();
  app.use('/api/v1', router);

  const server = await new Promise<http.Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: passcode }),
  });
  assert.equal(loginRes.status, 200);
  const { token } = (await loginRes.json()) as { token: string };

  return {
    baseUrl,
    token,
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('CAB + Complete URAL + Remote Orchestration + Executable Failover + Federated Hybrid Sync + Multi-Transport Discovery E2E', () => {
  it('enforces full URAL lifecycle: resource registry, ownership checks, renewal, preemption telemetry, reservations, cooperative handoff, migration, and split-brain fencing', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-ural-full-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'ws'),
    });
    await platform.initialize();
    const srv = await startNodeServer(platform, 'UralComplete!2026');

    try {
      // 1. Auto-discovered host resources + formal custom resource registration
      const initialResources = platform.arbitrator.listResources();
      assert.ok(initialResources.length >= 2, 'Host resources should be discovered on initialize()');

      const regRes = await fetch(`${srv.baseUrl}/api/v1/udca/resources/register`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({
          resourceKey: 'hw.camera.primary',
          displayName: 'Primary Optical Camera',
          category: 'hardware',
          exclusiveByDefault: true,
        }),
      });
      assert.equal(regRes.status, 201);

      // 2. Acquire exclusive lease, reject unauthorized renewal/release, allow owner renewal
      const req1 = await platform.arbitrator.requestLease({
        resourceKey: 'hw.camera.primary',
        ownerSystemId: 'sys.cam.driver',
        requesterSystemId: 'sys.app.holder',
        holderNodeId: platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 40,
        ttlSeconds: 30,
        purpose: 'Capture calibration frames',
      });
      assert.equal(req1.granted, true);
      const leaseId = req1.lease!.leaseId;

      const badRenew = await fetch(`${srv.baseUrl}/api/v1/udca/leases/${leaseId}/renew`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({ actorSystemId: 'sys.imposter', ttlSeconds: 60 }),
      });
      assert.equal(badRenew.status, 403, 'Non-owner must be denied lease renewal');

      const badRelease = await fetch(`${srv.baseUrl}/api/v1/udca/leases/${leaseId}/release`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({ actorSystemId: 'sys.imposter', operatorOverride: false }),
      });
      assert.equal(badRelease.status, 403, 'Non-owner must be denied lease release');

      const goodRenew = await fetch(`${srv.baseUrl}/api/v1/udca/leases/${leaseId}/renew`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({ actorSystemId: 'sys.app.holder', ttlSeconds: 90 }),
      });
      assert.equal(goodRenew.status, 200);

      // 3. Cooperative handoff with drain confirmation
      const initHo = await fetch(`${srv.baseUrl}/api/v1/udca/leases/${leaseId}/handoff`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({
          toSystemId: 'sys.app.successor',
          actorSystemId: 'sys.app.holder',
          ttlSeconds: 90,
        }),
      });
      assert.equal(initHo.status, 201);
      const hoInitData = (await initHo.json()) as { handoff: { handoffId: string } };

      const compHo = await fetch(
        `${srv.baseUrl}/api/v1/udca/leases/handoffs/${hoInitData.handoff.handoffId}/complete`,
        {
          method: 'POST',
          headers: srv.headers,
          body: JSON.stringify({ drainConfirmed: true, actorSystemId: 'sys.app.holder' }),
        }
      );
      assert.equal(compHo.status, 200);
      const compHoData = (await compHo.json()) as { completed: boolean; newLease: { leaseId: string; holderSystemId: string } };
      assert.equal(compHoData.completed, true);
      assert.equal(compHoData.newLease.holderSystemId, 'sys.app.successor');

      // 4. Atomic live lease migration
      const migRes = await fetch(`${srv.baseUrl}/api/v1/udca/leases/${compHoData.newLease.leaseId}/migrate`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({
          targetNodeId: 'udca-node-edge-02',
          targetSystemId: 'sys.edge.cam-consumer',
          reason: 'Thermal load rebalancing',
        }),
      });
      assert.equal(migRes.status, 200);
      const migData = (await migRes.json()) as { migrated: boolean; migratedLease: { leaseId: string; holderNodeId: string } };
      assert.equal(migData.migrated, true);
      assert.equal(migData.migratedLease.holderNodeId, 'udca-node-edge-02');

      // 5. Preemption emits telemetry to SAIE
      const beforeObs = platform.saie.getOverviewSnapshot().liveTelemetry.observationsIngested;
      const preemptReq = await platform.arbitrator.requestLease({
        resourceKey: 'hw.camera.primary',
        ownerSystemId: 'sys.cam.driver',
        requesterSystemId: 'sys.safety.override',
        holderNodeId: platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 95,
        ttlSeconds: 60,
        purpose: 'Safety priority capture',
        allowPreemption: true,
      });
      assert.equal(preemptReq.granted, true);
      assert.equal(preemptReq.preemptedLeaseIds.length, 1);
      const afterObs = platform.saie.getOverviewSnapshot().liveTelemetry.observationsIngested;
      assert.ok(afterObs > beforeObs, 'Preemption must emit live telemetry to SAIE');

      // 6. Split-brain hardware fence quarantine + explicit hardware fence clearance
      await platform.arbitrator.yieldConflictingLocalLease(
        preemptReq.lease!.leaseId,
        'udca-node-winner',
        'lease_remote_winner',
        'Split-brain yield to remote priority winner'
      );
      assert.equal(platform.arbitrator.isResourceFenced('hw.camera.primary'), true);

      // New local lease must be rejected while fenced
      const blockedByFence = await platform.arbitrator.requestLease({
        resourceKey: 'hw.camera.primary',
        ownerSystemId: 'sys.cam.driver',
        requesterSystemId: 'sys.app.late',
        holderNodeId: platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 99,
        ttlSeconds: 30,
        purpose: 'Should be blocked by fence',
      });
      assert.equal(blockedByFence.granted, false);
      assert.match(blockedByFence.reason, /fenced/i);

      // Acknowledge hardware fence -> local leasing resumes
      const ackRes = await fetch(`${srv.baseUrl}/api/v1/udca/leases/fence-ack`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({ resourceKey: 'hw.camera.primary' }),
      });
      assert.equal(ackRes.status, 200);
      assert.equal(platform.arbitrator.isResourceFenced('hw.camera.primary'), false);

      // 7. Scheduled time-window reservations + overlap rejection
      const start1 = new Date(Date.now() + 60_000).toISOString();
      const end1 = new Date(Date.now() + 180_000).toISOString();
      const res1 = await fetch(`${srv.baseUrl}/api/v1/udca/reservations`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({
          resourceKey: 'hw.camera.primary',
          ownerSystemId: 'sys.cam.driver',
          requesterSystemId: 'sys.scheduler.a',
          mode: 'exclusive',
          priority: 60,
          startAt: start1,
          endAt: end1,
          purpose: 'Scheduled inspection window',
        }),
      });
      assert.equal(res1.status, 201);

      const resOverlap = await fetch(`${srv.baseUrl}/api/v1/udca/reservations`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({
          resourceKey: 'hw.camera.primary',
          ownerSystemId: 'sys.cam.driver',
          requesterSystemId: 'sys.scheduler.b',
          mode: 'exclusive',
          priority: 70,
          startAt: new Date(Date.now() + 90_000).toISOString(),
          endAt: new Date(Date.now() + 210_000).toISOString(),
          purpose: 'Overlapping reservation should be rejected',
        }),
      });
      assert.equal(resOverlap.status, 409);
    } finally {
      await srv.close();
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('unifies OrchestrationEngine and EAC onto CentralApplicationBrain with CommunicationBus receipts, URAL leases, and empirical SAIE learning', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-cab-unify-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'ws'),
    });
    await platform.initialize();

    try {
      await platform.registerConnectorByType('external_sdk');
      await platform.verifyCapability('sys.sdk.text-processor-01', 'cap.text.normalize');

      // 0. Unauthorized EAC execution without explicit data:transform grant MUST fail closed
      const deniedExec = await platform.eac.submitCommand({
        title: 'Unauthorized normalize attempt',
        requestedBy: 'operator.admin',
        priority: 65,
        steps: [
          {
            actionId: 'usic:sys.sdk.text-processor-01:op.sdk.normalize',
            targetSystemId: 'sys.sdk.text-processor-01',
            parameters: { text: 'should be denied' },
          },
        ],
      });
      assert.equal(deniedExec.status, 'failed');

      // Grant explicit capability permission for ORCHESTRATOR_SYSTEM_ID -> sys.sdk.text-processor-01
      const localPerm = await platform.security.requestPermission({
        subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
        targetSystemId: 'sys.sdk.text-processor-01',
        capabilityId: 'cap.text.normalize',
        requestedScopes: ['data:transform'],
        justification: 'Authorize CAB/EAC text normalization E2E test',
        requestedBy: 'operator.admin',
      });
      await platform.security.approvePermissionRequest(localPerm.requestId, 'operator.admin', 'Approved for E2E');

      const initialBusCount = platform.bus.getStats().totalMessages;

      // 1. Execute via EAC -> must flow through CAB + CommunicationBus + URAL + SAIE
      const eacExec = await platform.eac.submitCommand({
        title: 'Normalize telemetry via EAC -> CAB',
        requestedBy: 'operator.admin',
        priority: 65,
        steps: [
          {
            actionId: 'usic:sys.sdk.text-processor-01:op.sdk.normalize',
            targetSystemId: 'sys.sdk.text-processor-01',
            parameters: { text: '  SoSC Unified Brain Test  ' },
          },
        ],
      });
      assert.equal(eacExec.status, 'completed');
      const eacOut = eacExec.stepResults[0]?.output as Record<string, unknown>;
      assert.ok(eacOut?._cabCoordination, 'EAC USIC operation must route through CentralApplicationBrain');
      assert.ok(
        platform.bus.getStats().totalMessages > initialBusCount,
        'EAC USIC operation must traverse CommunicationBus via CAB'
      );

      // 2. Execute direct CAB operations to accumulate >= 6 live outcomes for empirical learning delta
      for (let i = 0; i < 6; i++) {
        const res = await platform.brain.executeCoordinatedOperation({
          actorId: 'operator.admin',
          sourcePath: 'direct_cab',
          capabilityId: 'cap.text.normalize',
          operationId: 'op.sdk.normalize',
          input: { text: `sample ${i}` },
        });
        assert.equal(res.succeeded, true);
        assert.ok(res.deliveryReceiptId);
        assert.ok(res.leaseId);
      }

      // Confirm temporary CAB leases were cleanly released
      assert.equal(platform.arbitrator.listLeases(false).length, 0);

      // Confirm CAB environment assessment separates live_measured and predicted
      const env = platform.brain.assessEnvironment();
      assert.equal(env.observedEnvironment.evaluationMode, 'live_measured');
      assert.equal(env.predictiveIntelligence.evaluationMode, 'predicted');
      assert.ok(platform.brain.listDecisions().length >= 7);

      // Confirm empirical live continuous learning metrics are measured (not synthetic)
      const learning = platform.saie.getLearningEffectivenessMetrics();
      assert.equal(learning.evaluationMode, 'live_measured');
      assert.equal(learning.status, 'measured');
      assert.ok(learning.totalVerifiedOutcomes >= 6);
    } finally {
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('executes signed Ed25519 remote orchestration across live HTTP nodes, rejects replays, runs executable failover on node failure, and replays offline hybrid mutations', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-remote-failover-'));

    const nodeA = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'nodeA'),
      allowPrivateLanFederation: true,
    });
    const nodeB = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'nodeB'),
      allowPrivateLanFederation: true,
    });
    const nodeC = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'nodeC'),
      allowPrivateLanFederation: true,
    });

    await Promise.all([nodeA.initialize(), nodeB.initialize(), nodeC.initialize()]);

    // Register External SDK capability ONLY on Node B and Node C (NOT on Node A)
    await nodeB.registerConnectorByType('external_sdk');
    await nodeB.verifyCapability('sys.sdk.text-processor-01', 'cap.text.normalize');
    await nodeC.registerConnectorByType('external_sdk');
    await nodeC.verifyCapability('sys.sdk.text-processor-01', 'cap.text.normalize');

    const srvA = await startNodeServer(nodeA, 'NodeAPass!2026');
    const srvB = await startNodeServer(nodeB, 'NodeBPass!2026');
    const srvC = await startNodeServer(nodeC, 'NodeCPass!2026');

    let srvBClosed = false;
    try {
      // Mutual cryptographic Ed25519 enrollment: A <-> B and A <-> C
      await nodeA.federation.registerVerifiedPeer({
        manifest: nodeB.getSignedNodeManifest(),
        localNodeId: nodeA.nodeIdentity.getNodeId(),
        localTransports: ['http', 'tcp'],
        endpointUrl: srvB.baseUrl,
      });
      await nodeB.federation.registerVerifiedPeer({
        manifest: nodeA.getSignedNodeManifest(),
        localNodeId: nodeB.nodeIdentity.getNodeId(),
        localTransports: ['http', 'tcp'],
        endpointUrl: srvA.baseUrl,
      });
      await nodeA.federation.registerVerifiedPeer({
        manifest: nodeC.getSignedNodeManifest(),
        localNodeId: nodeA.nodeIdentity.getNodeId(),
        localTransports: ['http', 'tcp'],
        endpointUrl: srvC.baseUrl,
      });
      await nodeC.federation.registerVerifiedPeer({
        manifest: nodeA.getSignedNodeManifest(),
        localNodeId: nodeC.nodeIdentity.getNodeId(),
        localTransports: ['http', 'tcp'],
        endpointUrl: srvA.baseUrl,
      });

      // Sync state snapshots so Node A learns verified capabilities on B and C
      const syncAll = await nodeA.coordinator.syncAllPeers();
      assert.equal(syncAll.outcomes.filter((o) => o.synced).length, 2);

      // 0. Remote peer execution WITHOUT explicit peer:<nodeA> capability grant MUST fail closed
      const ungrantedRemote = await nodeA.brain.executeCoordinatedOperation({
        actorId: 'operator.admin',
        sourcePath: 'orchestration',
        capabilityId: 'cap.text.normalize',
        operationId: 'op.sdk.normalize',
        input: { text: 'should be denied' },
        preferredNodeId: nodeB.nodeIdentity.getNodeId(),
        allowRemote: true,
        allowFailover: false,
      });
      assert.equal(ungrantedRemote.succeeded, false);

      // Explicitly register verified peer identity and grant capability-scoped permission on Node B & Node C
      const peerSubjectA = `peer:${nodeA.nodeIdentity.getNodeId()}`;
      for (const targetNode of [nodeB, nodeC]) {
        await targetNode.security.registerIdentity(peerSubjectA, 'Federated Peer Node A', 'remote_network', 'verified');
        const perm = await targetNode.security.requestPermission({
          subjectSystemId: peerSubjectA,
          targetSystemId: 'sys.sdk.text-processor-01',
          capabilityId: 'cap.text.normalize',
          requestedScopes: ['data:transform'],
          justification: 'Authorize federated execution from verified peer Node A',
          requestedBy: 'operator.admin',
        });
        await targetNode.security.approvePermissionRequest(perm.requestId, 'operator.admin', 'Approved');
      }

      // 1. Live Remote Execution via CAB: Node A invokes cap.text.normalize hosted on Node B over signed Ed25519 HTTP
      const remoteExec = await nodeA.brain.executeCoordinatedOperation({
        actorId: 'operator.admin',
        sourcePath: 'orchestration',
        capabilityId: 'cap.text.normalize',
        operationId: 'op.sdk.normalize',
        input: { text: '  Federated   Remote   Step  ' },
        preferredNodeId: nodeB.nodeIdentity.getNodeId(),
        allowRemote: true,
        allowFailover: false,
      });
      assert.equal(remoteExec.succeeded, true, remoteExec.error?.message);
      assert.equal(remoteExec.targetType, 'remote');
      assert.equal(remoteExec.executedOnNodeId, nodeB.nodeIdentity.getNodeId());
      assert.equal(remoteExec.output?.normalized, 'Federated Remote Step');

      // 2. Anti-replay security check: replaying a captured signed remote envelope must fail closed (403)
      const signedEnvelope = nodeA.sdim.signDomainPayload('sdim.fed.v1', {
          requestId: 'rem_replay_test',
          correlationId: 'corr_replay',
          initiatorNodeId: nodeA.nodeIdentity.getNodeId(),
          targetNodeId: nodeB.nodeIdentity.getNodeId(),
          targetSystemId: 'sys.sdk.text-processor-01',
          capabilityId: 'cap.text.normalize',
          operationId: 'op.sdk.normalize',
          input: { text: 'once only' },
          plane: 'control' as const,
          priority: 50,
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          nonce: 'unique-single-use-nonce-001',
      });
      const firstHit = await fetch(`${srvB.baseUrl}/api/v1/udca/federation/execute-step`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ envelope: signedEnvelope }),
      });
      assert.equal(firstHit.status, 200);

      const replayHit = await fetch(`${srvB.baseUrl}/api/v1/udca/federation/execute-step`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ envelope: signedEnvelope }),
      });
      assert.equal(replayHit.status, 403, 'Replayed remote execution envelope MUST be rejected fail-closed');

      // 3. Executable Automatic Failover: Shut down Node B -> Node A targets Node B -> CAB automatically fails over to Node C!
      await srvB.close();
      srvBClosed = true;

      const failoverExec = await nodeA.brain.executeCoordinatedOperation({
        actorId: 'operator.admin',
        sourcePath: 'orchestration',
        capabilityId: 'cap.text.normalize',
        operationId: 'op.sdk.normalize',
        input: { text: '  Failover   Verified  ' },
        preferredNodeId: nodeB.nodeIdentity.getNodeId(),
        allowRemote: true,
        allowFailover: true,
      });
      assert.equal(failoverExec.succeeded, true, failoverExec.error?.message);
      assert.equal(failoverExec.failoverUsed, true);
      assert.equal(failoverExec.executedOnNodeId, nodeC.nodeIdentity.getNodeId());
      assert.equal(failoverExec.output?.normalized, 'Failover Verified');
      assert.equal(failoverExec.failoverPlan?.executed, true);
      assert.equal(failoverExec.failoverPlan?.executionSucceeded, true);

      // 4. Real Federated Hybrid Offline Mutation Replay: Node A goes offline, queues mutation, reconnects -> replays to live Node C!
      nodeA.hybrid.reportCentralServiceAvailability(false);
      nodeA.hybrid.enqueueOfflineMutation('orchestration', 'plan_offline_123', 'upsert');
      assert.equal(nodeA.hybrid.getState().pendingSyncMutations.filter((m) => !m.synced).length, 1);

      nodeA.hybrid.reportCentralServiceAvailability(true);
      const rec = await nodeA.reconcileHybridMutations();
      assert.equal(rec.scope, 'federated_peer_replay');
      assert.equal(rec.reconciledCount, 1);
      assert.equal(rec.remaining, 0);
      assert.ok(rec.replayedToPeers.includes(nodeC.nodeIdentity.getNodeId()));
    } finally {
      await srvA.close();
      if (!srvBClosed) await srvB.close();
      await srvC.close();
      await Promise.all([nodeA.close(), nodeB.close(), nodeC.close()]);
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('supports expanded real multi-transport device discovery (reverse hotspot/gateway, LAN mDNS+SSDP, socket probe with metadata SSRF block, and browser BLE/USB hardware recording)', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-discovery-multi-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'ws'),
    });
    await platform.initialize();
    const srv = await startNodeServer(platform, 'DiscoveryMulti!2026');

    try {
      // 1. Reverse Hotspot / USB Tether / WAN Interface Scan
      const hotspotRes = await fetch(`${srv.baseUrl}/api/v1/discovery/reverse-hotspot`, {
        method: 'POST',
        headers: srv.headers,
        body: '{}',
      });
      assert.equal(hotspotRes.status, 200);
      const hotspotEvt = (await hotspotRes.json()) as { mode: string; probeSucceeded: boolean };
      assert.equal(hotspotEvt.mode, 'reverse_hotspot');
      assert.equal(hotspotEvt.probeSucceeded, true);

      // 2. LAN mDNS + SSDP/UPnP Multicast Scan
      const lanRes = await fetch(`${srv.baseUrl}/api/v1/discovery/lan-mdns`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({ timeoutMs: 400 }),
      });
      assert.equal(lanRes.status, 200);
      const lanEvt = (await lanRes.json()) as { mode: string };
      assert.equal(lanEvt.mode, 'lan_mdns');

      // 3. Socket Probe SSRF Guard: cloud metadata 169.254.169.254 MUST always be rejected
      const ssrfRes = await fetch(`${srv.baseUrl}/api/v1/discovery/socket-probe`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({ host: '169.254.169.254', port: 80, protocol: 'tcp' }),
      });
      assert.equal(ssrfRes.status, 400);

      // 4. Browser Bluetooth LE Discovery Event Recording
      const bleRes = await fetch(`${srv.baseUrl}/api/v1/discovery/browser-hardware`, {
        method: 'POST',
        headers: srv.headers,
        body: JSON.stringify({
          channel: 'web_bluetooth',
          source: 'Web Bluetooth LE GATT Scan (SensorTag)',
          notes: 'Paired BLE device via browser chooser.',
          devices: [
            {
              systemId: 'sys.ble.sensortag-01',
              name: 'TI SensorTag BLE',
              classification: 'iot_device',
              connectorCategory: 'web_bluetooth',
              endpointUri: 'ble://sensortag-01',
            },
          ],
        }),
      });
      assert.equal(bleRes.status, 201);
      const bleEvt = (await bleRes.json()) as { mode: string; discoveredSystems: unknown[] };
      assert.equal(bleEvt.mode, 'browser_hardware');
      assert.equal(bleEvt.discoveredSystems.length, 1);
    } finally {
      await srv.close();
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
