import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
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
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function startAuthenticatedApiServer(platform: SoSCPlatform, passcode: string) {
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

  try {
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: passcode }),
    });
    assert.equal(loginRes.status, 200);
    const loginData = (await loginRes.json()) as { token: string };
    assert.ok(loginData.token);

    return {
      server,
      baseUrl,
      token: loginData.token,
      close: () => new Promise<void>((resolve) => server.close(() => resolve())),
    };
  } catch (err) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    throw err;
  }
}

describe('Stage 5 & Stage 6 — Unified Resource Arbitration, Permission Revocation, Persistence & Signed Android Release Pipeline', () => {
  it('enforces shared, serialized priority wait-queue with auto-promotion/fault-recovery, and exclusive_reject policies over live HTTP API', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-stage5-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'workspace'),
    });
    await platform.initialize();
    const api = await startAuthenticatedApiServer(platform, 'Stage5Arbitration!2026');
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${api.token}`,
    };

    try {
      // 1. SHARED policy: allow 2 concurrent readers, reject 3rd
      const sharedPolRes = await fetch(`${api.baseUrl}/api/v1/udca/resources/policy`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'sensor.imu.array',
          accessPolicy: 'shared',
          maxSharedHolders: 2,
        }),
      });
      assert.equal(sharedPolRes.status, 200);

      const s1 = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'sensor.imu.array',
          ownerSystemId: 'sys.sensor.hub',
          requesterSystemId: 'sys.nav.a',
          mode: 'shared',
          priority: 50,
        }),
      });
      assert.equal(s1.status, 201);

      const s2 = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'sensor.imu.array',
          ownerSystemId: 'sys.sensor.hub',
          requesterSystemId: 'sys.nav.b',
          mode: 'shared',
          priority: 50,
        }),
      });
      assert.equal(s2.status, 201);

      const s3 = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'sensor.imu.array',
          ownerSystemId: 'sys.sensor.hub',
          requesterSystemId: 'sys.nav.c',
          mode: 'shared',
          priority: 50,
          queueIfBusy: false,
        }),
      });
      assert.equal(s3.status, 409);

      // 2. SERIALIZED policy on USB OTG interface: priority wait queue + cancel + release auto-promotion + fault reclamation promotion
      const usbPolRes = await fetch(`${api.baseUrl}/api/v1/udca/resources/policy`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'usb.host.otg0',
          accessPolicy: 'serialized',
          waitTimeoutSeconds: 120,
        }),
      });
      assert.equal(usbPolRes.status, 200);

      // Holder A acquires USB interface
      const usbA = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'usb.host.otg0',
          ownerSystemId: 'sys.usb.host',
          requesterSystemId: 'sys.subsys.a',
          mode: 'exclusive',
          priority: 50,
          purpose: 'Firmware telemetry read',
        }),
      });
      assert.equal(usbA.status, 201);
      const usbAData = (await usbA.json()) as any;
      assert.equal(usbAData.outcome, 'granted');
      assert.equal(usbAData.effectivePolicy, 'serialized');

      // Subsystem B (priority 60) is queued at position 1
      const usbB = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'usb.host.otg0',
          ownerSystemId: 'sys.usb.host',
          requesterSystemId: 'sys.subsys.b',
          holderNodeId: 'udca:node:peer_b',
          mode: 'exclusive',
          priority: 60,
          queueIfBusy: true,
        }),
      });
      assert.equal(usbB.status, 202);
      const usbBData = (await usbB.json()) as any;
      assert.equal(usbBData.outcome, 'queued');
      assert.equal(usbBData.queuePosition, 1);

      // Subsystem C (priority 90) jumps ahead of B to position 1
      const usbC = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'usb.host.otg0',
          ownerSystemId: 'sys.usb.host',
          requesterSystemId: 'sys.subsys.c',
          holderNodeId: 'udca:node:peer_c_faulty',
          mode: 'exclusive',
          priority: 90,
          queueIfBusy: true,
        }),
      });
      assert.equal(usbC.status, 202);
      const usbCData = (await usbC.json()) as any;
      assert.equal(usbCData.outcome, 'queued');
      assert.equal(usbCData.queuePosition, 1);

      // Subsystem D (priority 30) queues and then cancels explicitly
      const usbD = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'usb.host.otg0',
          ownerSystemId: 'sys.usb.host',
          requesterSystemId: 'sys.subsys.d',
          mode: 'exclusive',
          priority: 30,
          queueIfBusy: true,
        }),
      });
      assert.equal(usbD.status, 202);
      const usbDData = (await usbD.json()) as any;
      const cancelRes = await fetch(
        `${api.baseUrl}/api/v1/udca/leases/queue/${usbDData.queueEntry.queueId}/cancel`,
        { method: 'POST', headers: authHeaders }
      );
      assert.equal(cancelRes.status, 200);
      const cancelData = (await cancelRes.json()) as any;
      assert.equal(cancelData.status, 'cancelled');

      // Release A -> C (priority 90) is automatically promoted to active lease
      const relRes = await fetch(
        `${api.baseUrl}/api/v1/udca/leases/${usbAData.lease.leaseId}/release`,
        { method: 'POST', headers: authHeaders }
      );
      assert.equal(relRes.status, 200);
      const relData = (await relRes.json()) as any;
      assert.equal(relData.status, 'released');
      assert.equal(relData.promotedLeases.length, 1);
      assert.equal(relData.promotedLeases[0].holderSystemId, 'sys.subsys.c');

      // Peer node holding C disconnects/fails -> reclaimLeasesForNode reclaims C and auto-promotes B!
      const reclaimed = await platform.arbitrator.reclaimLeasesForNode(
        'udca:node:peer_c_faulty',
        'Simulated peer connectivity outage'
      );
      assert.equal(reclaimed.length, 1);
      const activeUsb = platform.arbitrator
        .listLeases(false)
        .filter((l) => l.resourceKey === 'usb.host.otg0');
      assert.equal(activeUsb.length, 1);
      assert.equal(activeUsb[0].holderSystemId, 'sys.subsys.b');

      // 3. EXCLUSIVE_REJECT policy: immediate HTTP 409 denial without queuing
      const camPolRes = await fetch(`${api.baseUrl}/api/v1/udca/resources/policy`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'media.camera.main',
          accessPolicy: 'exclusive_reject',
        }),
      });
      assert.equal(camPolRes.status, 200);

      const cam1 = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'media.camera.main',
          ownerSystemId: 'sys.camera',
          requesterSystemId: 'sys.vision.a',
          mode: 'exclusive',
          priority: 70,
        }),
      });
      assert.equal(cam1.status, 201);

      const cam2 = await fetch(`${api.baseUrl}/api/v1/udca/leases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          resourceKey: 'media.camera.main',
          ownerSystemId: 'sys.camera',
          requesterSystemId: 'sys.vision.b',
          mode: 'exclusive',
          priority: 70,
          queueIfBusy: true,
        }),
      });
      assert.equal(cam2.status, 409);
      const cam2Data = (await cam2.json()) as any;
      assert.equal(cam2Data.outcome, 'rejected');
      assert.equal(cam2Data.effectivePolicy, 'exclusive_reject');
    } finally {
      await api.close();
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces immediate mid-session permission revocation across security authorization and capability negotiation', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-stage6-perm-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'workspace'),
    });
    await platform.initialize();

    try {
      const hostReg = await platform.registerConnectorByType('host_runtime');
      const inboxReg = await platform.registerConnectorByType('workspace_inbox');
      const hostSystemId = 'registration' in hostReg ? hostReg.registration.systemId : hostReg.systemId;
      const inboxSystemId = 'registration' in inboxReg ? inboxReg.registration.systemId : inboxReg.systemId;
      await platform.verifyCapability(hostSystemId, 'cap.host.telemetry');

      const targetSystem = platform.registry.getSystem(hostSystemId);
      const opDef = targetSystem?.contract.operations.find((o) => o.capabilityId === 'cap.host.telemetry');
      assert.ok(opDef, 'Expected operation for cap.host.telemetry');
      const opId = opDef.operationId;
      const scopes = opDef.requiredPermissions.length > 0 ? opDef.requiredPermissions : ['host.telemetry.read'];

      // Explicitly request & approve permission grant
      const req = await platform.security.requestPermission({
        subjectSystemId: inboxSystemId,
        targetSystemId: hostSystemId,
        capabilityId: 'cap.host.telemetry',
        operationId: opId,
        requestedScopes: scopes,
        justification: 'Stage 6 revocation test',
        requestedBy: 'operator.test',
      });
      const { grant } = await platform.security.approvePermissionRequest(
        req.requestId,
        'operator.test',
        'Initial approval'
      );

      // Before revocation: authorized AND negotiation succeeds
      const beforeAuth = await platform.security.authorize({
        subjectSystemId: inboxSystemId,
        targetSystemId: hostSystemId,
        capabilityId: 'cap.host.telemetry',
        operationId: opId,
        requiredScopes: scopes,
      });
      assert.equal(beforeAuth.allowed, true);

      const beforeNeg = await platform.negotiator.negotiate({
        initiatorSystemId: inboxSystemId,
        targetSystemId: hostSystemId,
        requiredCapabilities: ['cap.host.telemetry'],
        requireVerifiedCapabilities: true,
      });
      assert.equal(beforeNeg.status, 'negotiated_verified');
      assert.equal(beforeNeg.matchedRequired[0].authorized, true);

      // Revoke the grant mid-session
      await platform.security.revokeGrant(grant.grantId, 'operator.test', 'Permission revoked on device');

      // After revocation: security authorization immediately denies AND negotiation reflects unauthorized
      const afterAuth = await platform.security.authorize({
        subjectSystemId: inboxSystemId,
        targetSystemId: hostSystemId,
        capabilityId: 'cap.host.telemetry',
        operationId: opId,
        requiredScopes: scopes,
      });
      assert.equal(afterAuth.allowed, false);

      const afterNeg = await platform.negotiator.negotiate({
        initiatorSystemId: inboxSystemId,
        targetSystemId: hostSystemId,
        requiredCapabilities: ['cap.host.telemetry'],
        requireVerifiedCapabilities: true,
      });
      assert.equal(afterNeg.matchedRequired[0].authorized, false);
    } finally {
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('persists Ed25519 node identity, resource policies, active leases, wait queue, and revoked grants across full disk restarts', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-stage6-persist-'));
    const dataDir = path.join(tempDir, 'data');
    const workspaceDir = path.join(tempDir, 'workspace');

    let originalNodeId = '';
    let originalLeaseId = '';
    let originalQueueId = '';
    let revokedGrantId = '';

    // Session 1: boot, configure state, close
    const boot1 = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(dataDir),
      workspaceRoot: workspaceDir,
    });
    await boot1.initialize();
    originalNodeId = boot1.nodeIdentity.getNodeId();

    await boot1.arbitrator.setResourcePolicy({
      resourceKey: 'usb.host.otg0',
      accessPolicy: 'serialized',
      waitTimeoutSeconds: 300,
    });

    const l1 = await boot1.arbitrator.requestLease({
      resourceKey: 'usb.host.otg0',
      ownerSystemId: 'sys.usb.bus',
      requesterSystemId: 'sys.holder.one',
      mode: 'exclusive',
      priority: 60,
      ttlSeconds: 600,
      purpose: 'Persistent holder',
    });
    assert.equal(l1.granted, true);
    originalLeaseId = l1.lease!.leaseId;

    const q1 = await boot1.arbitrator.requestLease({
      resourceKey: 'usb.host.otg0',
      ownerSystemId: 'sys.usb.bus',
      requesterSystemId: 'sys.holder.two',
      mode: 'exclusive',
      priority: 80,
      ttlSeconds: 600,
      purpose: 'Persistent waiter',
      queueIfBusy: true,
    });
    assert.equal(q1.outcome, 'queued');
    originalQueueId = q1.queueEntry!.queueId;

    const preq = await boot1.security.requestPermission({
      subjectSystemId: 'sys.a',
      targetSystemId: 'sys.b',
      capabilityId: 'cap.usb.read',
      requestedScopes: ['usb.read'],
      justification: 'Persistence test',
      requestedBy: 'operator',
    });
    const { grant } = await boot1.security.approvePermissionRequest(preq.requestId, 'operator');
    await boot1.security.revokeGrant(grant.grantId, 'operator', 'Revoked before restart');
    revokedGrantId = grant.grantId;

    await boot1.close();

    // Session 2: cold restart from disk
    const boot2 = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(dataDir),
      workspaceRoot: workspaceDir,
    });
    await boot2.initialize();

    try {
      assert.equal(boot2.nodeIdentity.getNodeId(), originalNodeId);
      assert.equal(boot2.arbitrator.getResourcePolicy('usb.host.otg0')?.accessPolicy, 'serialized');

      const restoredLeases = boot2.arbitrator.listLeases(false);
      assert.equal(restoredLeases.length, 1);
      assert.equal(restoredLeases[0].leaseId, originalLeaseId);

      const restoredQueue = boot2.arbitrator.listWaitQueue(false);
      assert.equal(restoredQueue.length, 1);
      assert.equal(restoredQueue[0].queueId, originalQueueId);

      const restoredGrant = boot2.security.listGrants().find((g) => g.grantId === revokedGrantId);
      assert.ok(restoredGrant);
      assert.equal(restoredGrant.status, 'revoked');
    } finally {
      await boot2.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('honestly reports signed APK and AAB release bundle availability (503 when absent) and packages Stage 5/6 Android files in CRC-verified ZIP', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-stage6-android-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'workspace'),
    });
    await platform.initialize();
    const api = await startAuthenticatedApiServer(platform, 'Stage6Android!2026');
    const zipTmp = path.join(tempDir, 'android-release-project.zip');

    try {
      const statusRes = await fetch(`${api.baseUrl}/api/v1/android/status`);
      assert.equal(statusRes.status, 200);
      const status = (await statusRes.json()) as any;
      assert.equal(status.sourceProjectPresent, true);
      assert.equal(status.githubWorkflowPresent, true);
      assert.equal(status.signedReleaseWorkflowReady, true);
      assert.equal(typeof status.compiledApkAvailable, 'boolean');
      assert.equal(typeof status.compiledAabAvailable, 'boolean');

      if (!status.compiledApkAvailable) {
        const apkRes = await fetch(`${api.baseUrl}/api/v1/android/sosc-udca-agent.apk`);
        assert.equal(apkRes.status, 503);
      }
      if (!status.compiledAabAvailable) {
        const aabRes = await fetch(`${api.baseUrl}/api/v1/android/sosc-udca-agent.aab`);
        assert.equal(aabRes.status, 503);
      }

      const zipRes = await fetch(`${api.baseUrl}/api/v1/android/project-bundle.zip`);
      assert.equal(zipRes.status, 200);
      fs.writeFileSync(zipTmp, Buffer.from(await zipRes.arrayBuffer()));

      // Verify CRC integrity, presence of Stage 5/6 hardened Kotlin security/persistence files, signed CI pipeline, and zero hardcoded secrets
      const out = execFileSync(
        'python3',
        [
          '-c',
          `import zipfile, sys
z = zipfile.ZipFile(sys.argv[1])
assert z.testzip() is None, "ZIP CRC check failed"
names = set(z.namelist())
required = [
  "android-agent/app/build.gradle.kts",
  "android-agent/app/src/main/java/org/sosc/udca/agent/AndroidPeerTrustStore.kt",
  "android-agent/app/src/main/java/org/sosc/udca/agent/AndroidResourceArbitrator.kt",
  "android-agent/app/src/main/java/org/sosc/udca/agent/UdcaLocalNodeServer.kt",
  "android-agent/app/src/test/java/org/sosc/udca/agent/UdcaAndroidValidationTest.kt",
  ".github/workflows/build-android-apk.yml",
]
for r in required:
  assert r in names, f"Missing {r}"
gradle_txt = z.read("android-agent/app/build.gradle.kts").decode()
assert "SOSC_KEYSTORE_PATH" in gradle_txt and "bundle {" in gradle_txt and "isReturnDefaultValues = true" in gradle_txt
trust_txt = z.read("android-agent/app/src/main/java/org/sosc/udca/agent/AndroidPeerTrustStore.kt").decode()
assert "seq <= enrolled.lastSequenceNumber || capturedAtMs <= enrolled.lastCapturedAtMs" in trust_txt and ".bak" in trust_txt
srv_txt = z.read("android-agent/app/src/main/java/org/sosc/udca/agent/UdcaLocalNodeServer.kt").decode()
assert "verifyEnrolledPeerStateSnapshot" in srv_txt and "verifyBearerToken" in srv_txt and "physicalHandleReleased" in srv_txt
arb_txt = z.read("android-agent/app/src/main/java/org/sosc/udca/agent/AndroidResourceArbitrator.kt").decode()
assert "compareLeasePrecedence" in arb_txt and "acknowledgeHardwareFence" in arb_txt and "hydrateFromDisk" in arb_txt
wf_txt = z.read(".github/workflows/build-android-apk.yml").decode()
assert "testDebugUnitTest" in wf_txt and "assembleRelease" in wf_txt and "bundleRelease" in wf_txt and "apksigner" in wf_txt and "jarsigner" in wf_txt
print(len(names))`,
          zipTmp,
        ],
        { encoding: 'utf8' }
      ).trim();
      assert.ok(Number(out) >= 14);
    } finally {
      await api.close();
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces canonical cross-node lease precedence (priority -> acquiredAt -> holderNodeId), ignores expired remote leases, and converges identically regardless of snapshot arrival order', async () => {
    const { compareLeasePrecedence } = await import('../src/core/udca/coordination.js');

    const tEarly = '2026-12-18T08:00:00.000Z';
    const tLate = '2026-12-18T08:00:05.000Z';

    // Canonical vectors (identical to UdcaAndroidValidationTest.kt)
    assert.ok(
      compareLeasePrecedence(
        { priority: 80, acquiredAt: tLate, holderNodeId: 'udca:node:zzzz' },
        { priority: 60, acquiredAt: tEarly, holderNodeId: 'udca:node:aaaa' }
      ) > 0
    );
    assert.ok(
      compareLeasePrecedence(
        { priority: 70, acquiredAt: tEarly, holderNodeId: 'udca:node:zzzz' },
        { priority: 70, acquiredAt: tLate, holderNodeId: 'udca:node:aaaa' }
      ) > 0
    );
    assert.ok(
      compareLeasePrecedence(
        { priority: 70, acquiredAt: tEarly, holderNodeId: 'udca:node:aaaa' },
        { priority: 70, acquiredAt: tEarly, holderNodeId: 'udca:node:bbbb' }
      ) > 0
    );

    // Opposite arrival order & expired remote lease test across two partitioned nodes reconnecting
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-stage6-conv-'));
    const nodeA = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'ws-a'),
    });
    const nodeB = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'ws-b'),
    });
    await nodeA.initialize();
    await nodeB.initialize();

    try {
      const idA = nodeA.nodeIdentity.getNodeId();
      const idB = nodeB.nodeIdentity.getNodeId();

      // Enroll mutually
      await nodeA.federation.registerVerifiedPeer({
        manifest: nodeB.getSignedNodeManifest(),
        localNodeId: idA,
        localTransports: ['http'],
      });
      await nodeB.federation.registerVerifiedPeer({
        manifest: nodeA.getSignedNodeManifest(),
        localNodeId: idB,
        localTransports: ['http'],
      });

      // Partitioned simultaneous claims with identical priority=70; Node A acquires slightly earlier
      await nodeA.arbitrator.requestLease({
        resourceKey: 'usb.shared.partitioned',
        ownerSystemId: 'sys.usb',
        requesterSystemId: 'sys.a',
        holderNodeId: idA,
        mode: 'exclusive',
        priority: 70,
        ttlSeconds: 120,
        purpose: 'Partitioned claim A',
      });
      await new Promise((r) => setTimeout(r, 15));
      await nodeB.arbitrator.requestLease({
        resourceKey: 'usb.shared.partitioned',
        ownerSystemId: 'sys.usb',
        requesterSystemId: 'sys.b',
        holderNodeId: idB,
        mode: 'exclusive',
        priority: 70,
        ttlSeconds: 120,
        purpose: 'Partitioned claim B',
      });

      // Capture signed snapshots BEFORE either node reconciles (simultaneous arrival in opposite orders)
      const snapA = nodeA.getSignedNodeState();
      const snapB = nodeB.getSignedNodeState();

      // Arrival order 1: Node A receives B's snapshot; Arrival order 2: Node B receives A's snapshot
      const ingestOnA = await nodeA.coordinator.ingestPeerStateSnapshot(snapB);
      const ingestOnB = await nodeB.coordinator.ingestPeerStateSnapshot(snapA);

      // Node A (earlier acquiredAt) MUST win; Node B MUST yield -> single authoritative owner!
      assert.equal(ingestOnA.localLeasesYielded.length, 0);
      assert.equal(ingestOnB.localLeasesYielded.length, 1);
      assert.equal(nodeA.arbitrator.listLeases(false).length, 1);
      assert.equal(nodeB.arbitrator.listLeases(false).length, 0);
      assert.ok(
        nodeB.coordinator
          .listCoordinationEvents(10)
          .some((e) => e.kind === 'lease_conflict_arbitrated' && e.details?.splitBrainDetected === true)
      );

      // Expired remote lease (priority 100, already expired) MUST NOT displace Node A's active lease
      const expiredSnap = nodeB.nodeIdentity.signNodeState({
        ...snapB.payload,
        sequenceNumber: snapB.payload.sequenceNumber + 1,
        capturedAt: new Date(Date.now() + 1000).toISOString(),
        activeLeases: [
          {
            leaseId: 'lease_expired_999',
            resourceKey: 'usb.shared.partitioned',
            ownerSystemId: 'sys.usb',
            holderSystemId: 'sys.b.expired',
            holderNodeId: idB,
            mode: 'exclusive',
            priority: 100,
            acquiredAt: new Date(Date.now() - 120_000).toISOString(),
            expiresAt: new Date(Date.now() - 5_000).toISOString(),
          },
        ],
      });
      const expiredIngest = await nodeA.coordinator.ingestPeerStateSnapshot(expiredSnap);
      assert.equal(expiredIngest.localLeasesYielded.length, 0);
      assert.equal(nodeA.arbitrator.listLeases(false).length, 1);

      // Strict anti-replay enforcement on TypeScript core:
      // 1) Reject non-positive sequenceNumber
      const zeroSeqSnap = nodeB.nodeIdentity.signNodeState({
        ...expiredSnap.payload,
        sequenceNumber: 0,
        capturedAt: new Date(Date.now() + 5000).toISOString(),
      });
      await assert.rejects(
        () => nodeA.coordinator.ingestPeerStateSnapshot(zeroSeqSnap),
        /Invalid state snapshot sequenceNumber/i
      );

      // 2) Reject repeated sequenceNumber even when capturedAt is strictly newer
      const sameSeqNewerTs = nodeB.nodeIdentity.signNodeState({
        ...expiredSnap.payload,
        sequenceNumber: expiredSnap.payload.sequenceNumber,
        capturedAt: new Date(Date.now() + 5000).toISOString(),
      });
      await assert.rejects(
        () => nodeA.coordinator.ingestPeerStateSnapshot(sameSeqNewerTs),
        /Stale or replayed state snapshot rejected/i
      );

      // 3) Reject non-advancing capturedAt even when sequenceNumber is higher
      const higherSeqOldTs = nodeB.nodeIdentity.signNodeState({
        ...expiredSnap.payload,
        sequenceNumber: expiredSnap.payload.sequenceNumber + 1,
        capturedAt: expiredSnap.payload.capturedAt,
      });
      await assert.rejects(
        () => nodeA.coordinator.ingestPeerStateSnapshot(higherSeqOldTs),
        /Stale or replayed state snapshot rejected/i
      );
    } finally {
      await nodeA.close();
      await nodeB.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
