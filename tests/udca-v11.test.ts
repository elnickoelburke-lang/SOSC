import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { MemoryStorageAdapter, SoSCPlatform, verifySignedNodeStateSnapshot } from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

interface TestNodeHarness {
  platform: SoSCPlatform;
  server: http.Server;
  port: number;
  baseUrl: string;
  tempDir: string;
  closeServer: () => Promise<void>;
  restartServer: () => Promise<void>;
  destroy: () => Promise<void>;
}

async function createLiveNodeHarness(label: string): Promise<TestNodeHarness> {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `sosc-v11-${label}-`));
  const platform = new SoSCPlatform({
    storage: new MemoryStorageAdapter(),
    workspaceRoot: path.join(tempDir, 'workspace'),
    allowPrivateLanFederation: true,
  });
  await platform.initialize();

  const app = express();
  app.use(express.json());
  const { router, sessionGuard } = createApiRouter(platform, {
    passcodeOverride: 'V11MultiNodePass!2026',
  });
  await sessionGuard.hydrate();
  app.use('/api/v1', router);

  let server!: http.Server;
  let port = 0;

  const startOnPort = (desiredPort: number) =>
    new Promise<void>((resolve) => {
      server = app.listen(desiredPort, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          port = addr.port;
        }
        resolve();
      });
    });

  await startOnPort(0);

  return {
    platform,
    get server() {
      return server;
    },
    get port() {
      return port;
    },
    get baseUrl() {
      return `http://127.0.0.1:${port}`;
    },
    tempDir,
    closeServer: async () => {
      if (server.listening) {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    },
    restartServer: async () => {
      await startOnPort(port);
    },
    destroy: async () => {
      if (server.listening) {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    },
  };
}

describe('UDCA v1.1 — Multi-Node Live Federation, Autonomous Arbitration, Fault Tolerance & Android APK Packager', () => {
  it('converges cross-node exclusive lease conflicts autonomously over real HTTP peer sync and passes Federation Conformance', async () => {
    const nodeA = await createLiveNodeHarness('a');
    const nodeB = await createLiveNodeHarness('b');

    try {
      const transportsA = nodeA.platform.bus
        .getLiveTransportCatalog()
        .filter((t) => t.status === 'active_bus_transport')
        .map((t) => t.protocol);

      // 1. Live HTTP manifest probe & mutual Ed25519 enrollment
      const probeB = await nodeA.platform.federation.probeRemotePeer(
        nodeB.baseUrl,
        nodeA.platform.nodeIdentity.getNodeId(),
        transportsA
      );
      assert.equal(probeB.reachable, true, probeB.error);
      assert.equal(probeB.signatureVerified, true);
      assert.equal(probeB.negotiatedProtocolVersion, '1.1.0');

      await nodeA.platform.federation.registerVerifiedPeer({
        manifest: probeB.manifest!,
        localNodeId: nodeA.platform.nodeIdentity.getNodeId(),
        localTransports: transportsA,
        endpointUrl: nodeB.baseUrl,
        rttMs: probeB.rttMs,
        discoveryMethod: 'http_manifest_probe',
      });

      const probeA = await nodeB.platform.federation.probeRemotePeer(
        nodeA.baseUrl,
        nodeB.platform.nodeIdentity.getNodeId(),
        transportsA
      );
      assert.equal(probeA.signatureVerified, true);
      await nodeB.platform.federation.registerVerifiedPeer({
        manifest: probeA.manifest!,
        localNodeId: nodeB.platform.nodeIdentity.getNodeId(),
        localTransports: transportsA,
        endpointUrl: nodeA.baseUrl,
        rttMs: probeA.rttMs,
        discoveryMethod: 'http_manifest_probe',
      });

      // 2. Induce conflicting exclusive leases on the same resourceKey across Node A (p=40) and Node B (p=90)
      const leaseA = await nodeA.platform.arbitrator.requestLease({
        resourceKey: 'shared.rf.spectrum.ch1',
        ownerSystemId: 'sys.radio.shared',
        requesterSystemId: 'sys.nodeA.worker',
        holderNodeId: nodeA.platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 40,
        ttlSeconds: 120,
        purpose: 'Lower-priority scan on Node A',
      });
      const leaseB = await nodeB.platform.arbitrator.requestLease({
        resourceKey: 'shared.rf.spectrum.ch1',
        ownerSystemId: 'sys.radio.shared',
        requesterSystemId: 'sys.nodeB.priority',
        holderNodeId: nodeB.platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 90,
        ttlSeconds: 120,
        purpose: 'High-priority emergency relay on Node B',
      });
      assert.equal(leaseA.granted, true);
      assert.equal(leaseB.granted, true);

      // 3. Real bi-directional HTTP state sync: Node A must autonomously yield its lower-priority lease
      const syncRes = await nodeA.platform.coordinator.syncAllPeers();
      assert.equal(syncRes.outcomes.length, 1);
      assert.equal(syncRes.outcomes[0].synced, true);

      const activeA = nodeA.platform.arbitrator.listLeases(false);
      const activeB = nodeB.platform.arbitrator.listLeases(false);
      assert.equal(activeA.length, 0, 'Node A should have yielded its lower-priority lease autonomously');
      assert.equal(activeB.length, 1, 'Node B should retain its higher-priority exclusive lease');

      const allA = nodeA.platform.arbitrator.listLeases(true);
      assert.equal(allA[0].status, 'preempted');
      assert.equal(allA[0].preemptedByLeaseId, leaseB.lease!.leaseId);

      const eventsA = nodeA.platform.coordinator.listCoordinationEvents(20);
      assert.ok(eventsA.some((e) => e.kind === 'lease_conflict_arbitrated'));

      // 4. Federation-Wide Conformance on Node A must pass consistency & peer mesh checks
      const fedConf = await nodeA.platform.runFederationConformance();
      assert.equal(fedConf.scope, 'federation_wide');
      assert.equal(fedConf.summary.failed, 0);
      assert.equal(
        fedConf.checks.find((c) => c.checkId === 'udca.fed.cross_node_lease_consistency')?.status,
        'pass'
      );
      assert.equal(
        fedConf.checks.find((c) => c.checkId === 'udca.fed.peer_mesh_verification')?.status,
        'pass'
      );
    } finally {
      await nodeA.destroy();
      await nodeB.destroy();
    }
  });

  it('reclaims stale leases, evaluates dynamic capability failover across a 3-node mesh on peer failure, and recovers on reconnect', async () => {
    const nodeA = await createLiveNodeHarness('mesh-a');
    const nodeB = await createLiveNodeHarness('mesh-b');
    const nodeC = await createLiveNodeHarness('mesh-c');

    try {
      // Register & live-verify cap.host.telemetry on BOTH Node B and Node C
      await nodeB.platform.registerConnectorByType('host_runtime');
      await nodeB.platform.verifyCapability('sys.host.linux-runtime', 'cap.host.telemetry');
      await nodeC.platform.registerConnectorByType('host_runtime');
      await nodeC.platform.verifyCapability('sys.host.linux-runtime', 'cap.host.telemetry');

      const transports = nodeA.platform.bus
        .getLiveTransportCatalog()
        .filter((t) => t.status === 'active_bus_transport')
        .map((t) => t.protocol);

      // Mutual enrollment: A <-> B and A <-> C
      for (const peer of [nodeB, nodeC]) {
        await nodeA.platform.federation.registerVerifiedPeer({
          manifest: peer.platform.getSignedNodeManifest(),
          localNodeId: nodeA.platform.nodeIdentity.getNodeId(),
          localTransports: transports,
          endpointUrl: peer.baseUrl,
          discoveryMethod: 'http_manifest_probe',
        });
        await peer.platform.federation.registerVerifiedPeer({
          manifest: nodeA.platform.getSignedNodeManifest(),
          localNodeId: peer.platform.nodeIdentity.getNodeId(),
          localTransports: transports,
          endpointUrl: nodeA.baseUrl,
          discoveryMethod: 'http_manifest_probe',
        });
      }

      // Initial healthy live sync across all 3 nodes
      const initialSync = await nodeA.platform.coordinator.syncAllPeers();
      assert.equal(initialSync.outcomes.filter((o) => o.synced).length, 2);

      // Node A grants a local resource lease held by Node B
      const heldByB = await nodeA.platform.arbitrator.requestLease({
        resourceKey: 'edge.gpu.slot0',
        ownerSystemId: 'sys.nodeA.edge',
        requesterSystemId: 'sys.nodeB.inference',
        holderNodeId: nodeB.platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 85,
        ttlSeconds: 300,
        purpose: 'Remote inference job from Node B',
      });
      assert.equal(heldByB.granted, true);

      // Simulate real network/node outage: shut down Node B HTTP server
      await nodeB.closeServer();

      // 2 failed live probes mark Node B unreachable & trigger autonomous recovery
      await nodeA.platform.coordinator.syncWithPeer(nodeB.platform.nodeIdentity.getNodeId());
      const secondFail = await nodeA.platform.coordinator.syncWithPeer(
        nodeB.platform.nodeIdentity.getNodeId()
      );
      assert.equal(secondFail.synced, false);
      assert.equal(secondFail.peerStatus, 'unreachable');

      // 1) Node B's stale lease must be autonomously reclaimed so Node A can re-lease edge.gpu.slot0
      const reacquire = await nodeA.platform.arbitrator.requestLease({
        resourceKey: 'edge.gpu.slot0',
        ownerSystemId: 'sys.nodeA.edge',
        requesterSystemId: 'sys.nodeA.recovery',
        holderNodeId: nodeA.platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 30,
        ttlSeconds: 60,
        purpose: 'Reclaimed slot after peer fault',
      });
      assert.equal(reacquire.granted, true);

      // 2) Capability failover plan for Node B's cap.host.telemetry must locate VERIFIED Node C
      const failovers = nodeA.platform.coordinator.listFailoverPlans();
      const telemetryFailover = failovers.find(
        (f) =>
          f.capabilityId === 'cap.host.telemetry' &&
          f.unavailableNodeId === nodeB.platform.nodeIdentity.getNodeId()
      );
      assert.ok(telemetryFailover, 'Expected autonomous failover plan for lost capability');
      assert.equal(telemetryFailover.status, 'alternate_verified_found');
      assert.equal(telemetryFailover.candidateNodeId, nodeC.platform.nodeIdentity.getNodeId());

      // 3) Restart Node B HTTP server on same port -> live sync recovers peer cleanly
      await nodeB.restartServer();
      const recoveredSync = await nodeA.platform.coordinator.syncWithPeer(
        nodeB.platform.nodeIdentity.getNodeId()
      );
      assert.equal(recoveredSync.synced, true);
      assert.equal(recoveredSync.peerStatus, 'verified_online');
      assert.ok(
        nodeA.platform.coordinator
          .listCoordinationEvents(30)
          .some((e) => e.kind === 'peer_recovered' && e.sourceNodeId === nodeB.platform.nodeIdentity.getNodeId())
      );
    } finally {
      await nodeA.destroy();
      await nodeB.destroy();
      await nodeC.destroy();
    }
  });

  it('rejects unregistered or tampered state sync snapshots with HTTP 403 and preserves v1.0 backward compatibility', async () => {
    const nodeA = await createLiveNodeHarness('sec-a');
    const rogue = await createLiveNodeHarness('sec-rogue');

    try {
      // Unregistered rogue node rejected with 403
      const rogueSnap = rogue.platform.getSignedNodeState();
      assert.equal(verifySignedNodeStateSnapshot(rogueSnap).valid, true);

      const unregRes = await fetch(`${nodeA.baseUrl}/api/v1/udca/federation/sync-state`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ snapshot: rogueSnap }),
      });
      assert.equal(unregRes.status, 403);

      // Enroll rogue node as a v1.0-only legacy manifest -> negotiates backward-compatible 1.0.0
      const v10Manifest = rogue.platform.nodeIdentity.buildSignedManifest({
        supportedProtocolVersions: ['1.0.0'],
        supportedTransports: ['http', 'tcp'],
        supportedEncodings: ['json'],
        registeredSystemCount: 0,
        registeredCapabilityIds: [],
      });
      const enrolled = await nodeA.platform.federation.registerVerifiedPeer({
        manifest: v10Manifest,
        localNodeId: nodeA.platform.nodeIdentity.getNodeId(),
        localTransports: ['http', 'tcp'],
      });
      assert.equal(enrolled.negotiatedProtocolVersion, '1.0.0');

      // Tampering with signed state snapshot from enrolled peer rejected with 403
      const tampered = structuredClone(rogueSnap);
      tampered.payload.health = 'overloaded';
      const tamperedRes = await fetch(`${nodeA.baseUrl}/api/v1/udca/federation/sync-state`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ snapshot: tampered }),
      });
      assert.equal(tamperedRes.status, 403);
    } finally {
      await nodeA.destroy();
      await rogue.destroy();
    }
  });

  it('exposes honest Android APK toolchain status, refuses fake APK binaries (503), and serves a valid CRC-verified Android Studio project ZIP', async () => {
    const node = await createLiveNodeHarness('android-pkg');
    const zipTmp = path.join(node.tempDir, 'bundle.zip');

    try {
      // 1. Live Android packaging status
      const statusRes = await fetch(`${node.baseUrl}/api/v1/android/status`);
      assert.equal(statusRes.status, 200);
      const status = (await statusRes.json()) as any;
      assert.equal(status.sourceProjectPresent, true);
      assert.equal(status.githubWorkflowPresent, true);
      assert.ok(status.sourceFileCount >= 10);
      assert.ok(Array.isArray(status.declaredHardwareCapabilities) && status.declaredHardwareCapabilities.length >= 10);

      // 2. When no genuine APK binary exists on host, /sosc-udca-agent.apk MUST return 503 (never a fake APK)
      if (!status.compiledApkAvailable) {
        const apkRes = await fetch(`${node.baseUrl}/api/v1/android/sosc-udca-agent.apk`);
        assert.equal(apkRes.status, 503);
      }

      // 3. Download project ZIP and verify PKZIP CRC-32 integrity & required Android files via Python zipfile
      const zipRes = await fetch(`${node.baseUrl}/api/v1/android/project-bundle.zip`);
      assert.equal(zipRes.status, 200);
      assert.equal(zipRes.headers.get('content-type'), 'application/zip');
      const buf = Buffer.from(await zipRes.arrayBuffer());
      assert.equal(buf[0], 0x50); // 'P'
      assert.equal(buf[1], 0x4b); // 'K'
      fs.writeFileSync(zipTmp, buf);

      const pyCheck = execFileSync(
        'python3',
        [
          '-c',
          `import zipfile, sys; z = zipfile.ZipFile(sys.argv[1]); bad = z.testzip(); assert bad is None, f"CRC error: {bad}"; names = z.namelist(); assert "android-agent/app/src/main/AndroidManifest.xml" in names; assert "android-agent/app/src/main/java/org/sosc/udca/agent/NodeIdentityManager.kt" in names; assert ".github/workflows/build-android-apk.yml" in names; print(len(names))`,
          zipTmp,
        ],
        { encoding: 'utf8' }
      ).trim();
      assert.ok(Number(pyCheck) >= 11);
    } finally {
      await node.destroy();
    }
  });
});
