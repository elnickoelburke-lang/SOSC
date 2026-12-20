import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';
import express from 'express';
import { SoSCPlatform } from '../src/core/index.js';
import { MemoryStorageAdapter } from '../src/core/storage/storage.js';
import { createApiRouter } from '../src/server/api.js';

function startControllableModbusServer(options: {
  delayMs: number;
  dropTxIds?: Set<number>;
}) {
  let inFlight = 0;
  let maxConcurrentOnWire = 0;
  const seenTxIds: number[] = [];

  const server = net.createServer((socket) => {
    socket.on('data', (chunk) => {
      if (chunk.length < 12) return;
      const txId = chunk.readUInt16BE(0);
      const unitId = chunk[6]!;
      const funcCode = chunk[7]!;

      inFlight += 1;
      maxConcurrentOnWire = Math.max(maxConcurrentOnWire, inFlight);
      seenTxIds.push(txId);

      if (options.dropTxIds?.has(txId)) {
        setTimeout(() => {
          inFlight -= 1;
          socket.destroy();
        }, Math.min(25, options.delayMs));
        return;
      }

      setTimeout(() => {
        const resp = Buffer.from([
          (txId >> 8) & 0xff,
          txId & 0xff,
          0x00,
          0x00,
          0x00,
          0x07,
          unitId,
          funcCode,
          0x04,
          0x00,
          0x11,
          0x00,
          0x22,
        ]);
        inFlight -= 1;
        socket.end(resp);
      }, options.delayMs);
    });
  });

  return {
    start: async () => {
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      return (server.address() as { port: number }).port;
    },
    getMetrics: () => ({
      maxConcurrentOnWire,
      seenTxIds: [...seenTxIds],
    }),
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test('Stage 2 Priority 1: URAL high-concurrency stress test (20 competing workloads + mid-queue cancellations) maintains zero wire collisions and zero leaks', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const plc = startControllableModbusServer({ delayMs: 20 });
  const port = await plc.start();

  try {
    const controllers = new Map<number, AbortController>();
    const tasks: Array<Promise<{ id: number; cancelledTarget: boolean; succeeded: boolean; error?: string }>> = [];

    for (let i = 1; i <= 20; i++) {
      const shouldCancel = i === 6 || i === 10 || i === 14 || i === 18;
      const ctrl = new AbortController();
      if (shouldCancel) {
        controllers.set(i, ctrl);
      }
      const priority = i % 5 === 0 ? 85 : 30 + (i % 4) * 10;
      tasks.push(
        platform.upf
          .executeIndustrialTransport({
            protocolId: 'modbus_tcp',
            host: '127.0.0.1',
            port,
            operation: 'read_holding_registers',
            parameters: { transactionId: i, unitId: 1, startAddress: 0, quantity: 2 },
            actorId: `operator.stress-${i}`,
            priority,
            maxWaitMs: 8000,
            signal: ctrl.signal,
          })
          .then((res) => ({ id: i, cancelledTarget: shouldCancel, succeeded: res.succeeded, error: res.error }))
      );
    }

    // Cancel 4 queued workloads mid-flight while contention is active
    await new Promise((r) => setTimeout(r, 15));
    for (const ctrl of controllers.values()) {
      ctrl.abort();
    }

    const results = await Promise.all(tasks);
    const nonCancelled = results.filter((r) => !r.cancelledTarget);
    const cancelled = results.filter((r) => r.cancelledTarget);

    assert.equal(nonCancelled.length, 16);
    assert.ok(
      nonCancelled.every((r) => r.succeeded),
      `Expected all 16 non-cancelled stress workloads to succeed, failures=${JSON.stringify(nonCancelled.filter((r) => !r.succeeded))}`
    );
    assert.ok(
      cancelled.every((r) => !r.succeeded),
      'Expected all 4 mid-queue cancelled workloads to abort cleanly'
    );

    const metrics = plc.getMetrics();
    assert.equal(metrics.maxConcurrentOnWire, 1, 'URAL must prevent overlapping wire exchanges under 20x stress');
    assert.equal(metrics.seenTxIds.length, 16, 'Cancelled workloads must never touch the PLC wire');

    // Zero leaked leases, orphaned waiters, or stale contended flags
    assert.equal(platform.arbitrator.listLeases(false).length, 0);
    assert.equal(platform.arbitrator.listWaitQueue(false).length, 0);
    assert.equal(platform.arbitrator.getContendedResourceKeys().length, 0);
  } finally {
    await plc.close();
    await platform.close();
  }
});

test('Stage 2 Priority 2: Lease TTL expiry after simulated process crash, abrupt socket drop, and device disconnect all recover without deadlock or stale occupancy', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const plc = startControllableModbusServer({ delayMs: 40, dropTxIds: new Set([101]) });
  const port = await plc.start();
  const resourceKey = `industrial://modbus_tcp/127.0.0.1:${port}`;

  try {
    // --- Case A: Simulated process crash while holding an exclusive URAL lease (1s TTL, never released) ---
    await platform.arbitrator.registerResource({
      resourceKey,
      ownerNodeId: platform.nodeIdentity.getNodeId(),
      ownerSystemId: 'sosc.upf.industrial',
      resourceClass: 'network',
      displayName: 'Crash-Recovery PLC',
      accessPolicy: 'serialized',
      capacity: 1,
    });

    const crashedLease = await platform.arbitrator.requestLease({
      resourceKey,
      ownerSystemId: 'sosc.upf.industrial',
      requesterSystemId: 'crashed.worker.pid999',
      holderNodeId: platform.nodeIdentity.getNodeId(),
      mode: 'exclusive',
      priority: 70,
      ttlSeconds: 1,
      purpose: 'Simulated process that crashes before releasing lease',
    });
    assert.equal(crashedLease.granted, true);

    // Start maintenance loop with fast 250ms sweep so expired crash lease auto-promotes queued waiter
    platform.arbitrator.startMaintenanceLoop(250);

    const survivorPromise = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 100, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'operator.survivor',
      priority: 60,
      maxWaitMs: 3500,
    });

    const survivor = await survivorPromise;
    assert.equal(survivor.succeeded, true, `Expected survivor to auto-promote after crash TTL expiry: ${survivor.error}`);
    assert.equal(survivor.coordination?.wasQueued, true);
    assert.equal(platform.arbitrator.listLeases(false).length, 0);

    // --- Case B: Abrupt TCP socket reset mid-exchange must release lease and promote next waiter ---
    const dropReq = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 101, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'operator.dropper',
      priority: 60,
    });
    await new Promise((r) => setTimeout(r, 10));
    const afterDropReq = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 102, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'operator.after-drop',
      priority: 60,
    });

    const [dropRes, afterDropRes] = await Promise.all([dropReq, afterDropReq]);
    assert.equal(dropRes.succeeded, false, 'Abruptly destroyed socket exchange must fail honestly');
    assert.equal(afterDropRes.succeeded, true, 'Following waiter must still promote and succeed after socket drop');
    assert.equal(platform.arbitrator.listLeases(false).length, 0);

    // --- Case C: Physical/network device disconnect while holding a lease & with a queued waiter ---
    const devId = 'dev.plc.disconnect-test';
    await platform.udcr.ingestDiscoveredDevice({
      deviceId: devId,
      displayName: 'Line-4 Modbus PLC',
      discoverySource: 'industrial_tcp_exchange',
      ipAddress: '127.0.0.1',
      interfaces: ['lan_ip'],
      supportedProtocols: ['modbus_tcp'],
      endpointUri: `modbus_tcp://127.0.0.1:${port}`,
    });
    await platform.udcr.advanceVerificationStage({ deviceId: devId, stage: 'identified', method: 'probe', detail: 'id ok' });
    await platform.udcr.advanceVerificationStage({ deviceId: devId, stage: 'permitted', method: 'acl', detail: 'perm ok' });
    await platform.udcr.advanceVerificationStage({ deviceId: devId, stage: 'connected', method: 'tcp', detail: 'conn ok' });
    await platform.udcr.advanceVerificationStage({ deviceId: devId, stage: 'operational', method: 'modbus', detail: 'op ok' });

    const heldBeforeDisconnect = await platform.arbitrator.requestLease({
      resourceKey,
      ownerSystemId: 'sosc.upf.industrial',
      requesterSystemId: 'operator.active-before-disconnect',
      holderNodeId: platform.nodeIdentity.getNodeId(),
      mode: 'exclusive',
      priority: 60,
      ttlSeconds: 60,
      purpose: 'Holding PLC before cable pull',
    });
    assert.equal(heldBeforeDisconnect.granted, true);

    const queuedBeforeDisconnect = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 103, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'operator.queued-during-disconnect',
      maxWaitMs: 3000,
    });

    await new Promise((r) => setTimeout(r, 25));

    // Trigger coordinated device disconnect!
    const disconnectOutcome = await platform.handleDeviceDisconnect(devId, 'Ethernet cable unplugged');
    assert.equal(disconnectOutcome.reclaimedLeaseCount, 1);
    assert.equal(disconnectOutcome.cancelledQueueCount, 1);
    assert.equal(disconnectOutcome.device?.stageMatrix.connected.verified, false);
    assert.equal(disconnectOutcome.device?.stageMatrix.operational.verified, false);
    assert.equal(disconnectOutcome.device?.highestVerifiedStage, 'permitted');

    const queuedRes = await queuedBeforeDisconnect;
    assert.equal(queuedRes.succeeded, false);
    assert.equal(queuedRes.coordination?.deniedByArbitration, true);

    // CAB intelligence must immediately show ZERO stale occupancy or waiters
    const postIntel = await platform.brain.getUnifiedOperationalIntelligence();
    assert.equal(postIntel.occupiedInterfaces.length, 0);
    assert.equal(postIntel.competingOperations.waitingQueueDepth, 0);
    const devInIntel = postIntel.connectedHardware.discoveredDevices.find((d) => d.deviceId === devId);
    assert.equal(devInIntel?.highestVerifiedStage, 'permitted');
  } finally {
    platform.arbitrator.stopMaintenanceLoop();
    await plc.close();
    await platform.close();
  }
});

test('Stage 2 Priority 3: CAB Unified Operational Intelligence stays accurate across rapidly changing hardware states and lease churn', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    for (let cycle = 1; cycle <= 5; cycle++) {
      const devId = `dev.rapid.sensor-${cycle}`;
      const resKey = `industrial://modbus_tcp/10.0.0.${cycle}:502`;

      await platform.udcr.ingestDiscoveredDevice({
        deviceId: devId,
        displayName: `Rapid Sensor #${cycle}`,
        discoverySource: 'lan_scan',
        ipAddress: `10.0.0.${cycle}`,
        interfaces: ['lan_ip'],
        supportedProtocols: ['modbus_tcp'],
        endpointUri: `modbus_tcp://10.0.0.${cycle}:502`,
      });
      await platform.udcr.advanceVerificationStage({ deviceId: devId, stage: 'identified', method: 'scan', detail: 'ok' });
      await platform.udcr.advanceVerificationStage({ deviceId: devId, stage: 'permitted', method: 'acl', detail: 'ok' });
      await platform.udcr.advanceVerificationStage({ deviceId: devId, stage: 'connected', method: 'tcp', detail: 'ok' });
      await platform.udcr.advanceVerificationStage({ deviceId: devId, stage: 'operational', method: 'modbus', detail: 'ok' });

      const lease = await platform.arbitrator.requestLease({
        resourceKey: resKey,
        ownerSystemId: 'sosc.upf.industrial',
        requesterSystemId: `worker.rapid.${cycle}`,
        holderNodeId: platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 60,
        ttlSeconds: 30,
        purpose: `Rapid cycle ${cycle}`,
      });
      assert.equal(lease.granted, true);

      const busySnap = await platform.brain.getUnifiedOperationalIntelligence();
      assert.equal(busySnap.occupiedInterfaces.length, 1);
      assert.equal(busySnap.occupiedInterfaces[0]?.resourceKey, resKey);
      assert.equal(
        busySnap.connectedHardware.discoveredDevices.find((d) => d.deviceId === devId)?.highestVerifiedStage,
        'operational'
      );

      await platform.handleDeviceDisconnect(devId, `Rapid disconnect cycle ${cycle}`);

      const clearedSnap = await platform.brain.getUnifiedOperationalIntelligence();
      assert.equal(clearedSnap.occupiedInterfaces.length, 0);
      assert.equal(
        clearedSnap.connectedHardware.discoveredDevices.find((d) => d.deviceId === devId)?.highestVerifiedStage,
        'permitted'
      );
    }
  } finally {
    await platform.close();
  }
});

test('Stage 2 Priority 4: Mid-session permission revocation immediately cancels queued executions and reclaims active leases so legitimate workloads proceed', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const plc = startControllableModbusServer({ delayMs: 110 });
  const port = await plc.start();

  try {
    // Register identities & grant permissions in SecurityEngine
    await platform.security.registerIdentity(
      'sys.plc.revoked_queued',
      'Queued Revocation Subject',
      'local_host',
      'verified'
    );
    await platform.security.registerIdentity(
      'sys.plc.revoked_active',
      'Active Revocation Subject',
      'local_host',
      'verified'
    );
    await platform.security.registerIdentity(
      'sys.plc.legit',
      'Legitimate Subject',
      'local_host',
      'verified'
    );

    const reqQueued = await platform.security.requestPermission({
      subjectSystemId: 'sys.plc.revoked_queued',
      targetSystemId: 'sosc.upf.industrial',
      capabilityId: 'cap.industrial.modbus',
      requestedScopes: ['industrial:read'],
      justification: 'Stage 2 queued revocation test',
      requestedBy: 'operator.security',
    });
    const { grant: grantQueued } = await platform.security.approvePermissionRequest(
      reqQueued.requestId,
      'operator.security'
    );

    const reqActive = await platform.security.requestPermission({
      subjectSystemId: 'sys.plc.revoked_active',
      targetSystemId: 'sosc.upf.industrial',
      capabilityId: 'cap.industrial.modbus',
      requestedScopes: ['industrial:read'],
      justification: 'Stage 2 active revocation test',
      requestedBy: 'operator.security',
    });
    const { grant: grantActive } = await platform.security.approvePermissionRequest(
      reqActive.requestId,
      'operator.security'
    );

    const reqLegit = await platform.security.requestPermission({
      subjectSystemId: 'sys.plc.legit',
      targetSystemId: 'sosc.upf.industrial',
      capabilityId: 'cap.industrial.modbus',
      requestedScopes: ['industrial:read'],
      justification: 'Stage 2 legitimate worker test',
      requestedBy: 'operator.security',
    });
    await platform.security.approvePermissionRequest(reqLegit.requestId, 'operator.security');

    // --- Subtest A: Revocation while QUEUED ---
    const holder = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 201, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'sys.plc.legit',
      priority: 50,
      requiredPermission: {
        subjectSystemId: 'sys.plc.legit',
        targetSystemId: 'sosc.upf.industrial',
        capabilityId: 'cap.industrial.modbus',
        operationId: 'read_holding_registers',
        requiredScopes: ['industrial:read'],
      },
    });

    await new Promise((r) => setTimeout(r, 20));

    // Enqueue higher-priority worker that will be revoked mid-queue + lower-priority legit worker
    const revokedQueuedPromise = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 202, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'sys.plc.revoked_queued',
      priority: 85,
      requiredPermission: {
        subjectSystemId: 'sys.plc.revoked_queued',
        targetSystemId: 'sosc.upf.industrial',
        capabilityId: 'cap.industrial.modbus',
        operationId: 'read_holding_registers',
        requiredScopes: ['industrial:read'],
      },
    });

    const legitQueuedPromise = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 203, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'sys.plc.legit',
      priority: 45,
      requiredPermission: {
        subjectSystemId: 'sys.plc.legit',
        targetSystemId: 'sosc.upf.industrial',
        capabilityId: 'cap.industrial.modbus',
        operationId: 'read_holding_registers',
        requiredScopes: ['industrial:read'],
      },
    });

    await new Promise((r) => setTimeout(r, 20));

    // Revoke sys.plc.revoked_queued WHILE it is sitting in the URAL wait queue!
    await platform.security.revokeGrant(grantQueued.grantId, 'operator.security', 'Revoked while queued');

    const [holderRes, revokedQueuedRes, legitQueuedRes] = await Promise.all([
      holder,
      revokedQueuedPromise,
      legitQueuedPromise,
    ]);

    assert.equal(holderRes.succeeded, true);
    assert.equal(revokedQueuedRes.succeeded, false, 'Revoked queued workload must fail closed');
    assert.equal(legitQueuedRes.succeeded, true, 'Legitimate queued workload must promote and succeed');
    assert.ok(
      !plc.getMetrics().seenTxIds.includes(202),
      'Revoked queued workload (TxID 202) must NEVER transmit on the wire'
    );

    // --- Subtest B: Revocation while ACTIVELY executing on the wire ---
    const activeRevokedPromise = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 204, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'sys.plc.revoked_active',
      priority: 60,
      requiredPermission: {
        subjectSystemId: 'sys.plc.revoked_active',
        targetSystemId: 'sosc.upf.industrial',
        capabilityId: 'cap.industrial.modbus',
        operationId: 'read_holding_registers',
        requiredScopes: ['industrial:read'],
      },
    });

    await new Promise((r) => setTimeout(r, 20));

    const waitingLegitPromise = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 205, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'sys.plc.legit',
      priority: 60,
      requiredPermission: {
        subjectSystemId: 'sys.plc.legit',
        targetSystemId: 'sosc.upf.industrial',
        capabilityId: 'cap.industrial.modbus',
        operationId: 'read_holding_registers',
        requiredScopes: ['industrial:read'],
      },
    });

    await new Promise((r) => setTimeout(r, 20));

    // Revoke active holder MID-EXECUTION!
    await platform.security.revokeGrant(grantActive.grantId, 'operator.security', 'Revoked during active execution');

    const [activeRevokedRes, waitingLegitRes] = await Promise.all([activeRevokedPromise, waitingLegitPromise]);

    assert.equal(activeRevokedRes.succeeded, false, 'Active workload whose grant was revoked mid-flight must fail closed');
    assert.match(activeRevokedRes.error ?? '', /REVOKED/i);
    assert.equal(waitingLegitRes.succeeded, true, 'Legitimate waiter must promote cleanly after active revocation');
    assert.equal(platform.arbitrator.listLeases(false).length, 0);
    assert.equal(platform.arbitrator.listWaitQueue(false).length, 0);
  } finally {
    await plc.close();
    await platform.close();
  }
});

test('Stage 2 Priority 5: Live Linux/Android pathway validation report honestly separates host-verified results from outstanding physical hardware checks', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  const app = express();
  app.use(express.json());
  const { router } = createApiRouter(platform, { passcodeOverride: 'test-stage2-pass' });
  app.use('/api/v1', router);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as { port: number };

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/v1/cab/stage2-validation`);
    assert.equal(res.status, 200);
    const report = (await res.json()) as {
      linuxPathwayCheck: {
        standardUserExecuted: boolean;
        standardUserOutput?: string;
        elevatedNonImplicationEnforced: boolean;
        androidNonImplicationEnforced: boolean;
      };
      uralInvariants: {
        activeLeases: number;
        waitingQueueDepth: number;
      };
      hardwareReadiness: {
        physicalSecureElementVerified: boolean;
        realtimeDeterministicEthernetVerified: boolean;
      };
      verifiedOnThisHost: string[];
      outstandingPhysicalHardwareValidation: string[];
    };

    assert.equal(report.linuxPathwayCheck.standardUserExecuted, true);
    assert.ok(report.linuxPathwayCheck.standardUserOutput && report.linuxPathwayCheck.standardUserOutput.length > 0);
    assert.equal(report.linuxPathwayCheck.elevatedNonImplicationEnforced, true);
    assert.equal(report.linuxPathwayCheck.androidNonImplicationEnforced, true);
    assert.equal(report.uralInvariants.activeLeases, 0);
    assert.equal(report.uralInvariants.waitingQueueDepth, 0);
    assert.equal(report.hardwareReadiness.physicalSecureElementVerified, false);
    assert.equal(report.hardwareReadiness.realtimeDeterministicEthernetVerified, false);
    assert.ok(report.verifiedOnThisHost.length >= 4);
    assert.ok(report.outstandingPhysicalHardwareValidation.length >= 3);

    // Also verify disconnect endpoint requires operator authentication (401 without token)
    const unauthDisconnect = await fetch(
      `http://127.0.0.1:${port}/api/v1/discovery/udcr/dev.test/disconnect`,
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({}) }
    );
    assert.equal(unauthDisconnect.status, 401);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await platform.close();
  }
});
