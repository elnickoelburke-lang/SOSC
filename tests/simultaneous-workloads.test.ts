import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';
import express from 'express';
import { SoSCPlatform } from '../src/core/index.js';
import { MemoryStorageAdapter } from '../src/core/storage/storage.js';
import { createApiRouter } from '../src/server/api.js';

function startDelayedModbusTcpServer(delayMs: number) {
  let inFlightNow = 0;
  let maxConcurrentOnWire = 0;
  const observedOrder: number[] = [];

  const server = net.createServer((socket) => {
    socket.on('data', (chunk) => {
      if (chunk.length < 12) return;
      const txId = chunk.readUInt16BE(0);
      const unitId = chunk[6]!;
      const funcCode = chunk[7]!;

      inFlightNow += 1;
      maxConcurrentOnWire = Math.max(maxConcurrentOnWire, inFlightNow);
      observedOrder.push(txId);

      setTimeout(() => {
        // Spec-valid Modbus TCP Read Holding Registers response (2 registers: 0x002A, 0x0064)
        const resp = Buffer.from([
          (txId >> 8) & 0xff,
          txId & 0xff,
          0x00,
          0x00, // Protocol ID = 0
          0x00,
          0x07, // Length = 7 bytes
          unitId,
          funcCode,
          0x04, // Byte count = 4
          0x00,
          0x2a,
          0x00,
          0x64,
        ]);
        inFlightNow -= 1;
        socket.end(resp);
      }, delayMs);
    });
  });

  return {
    start: async () => {
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const addr = server.address() as { port: number };
      return addr.port;
    },
    getMetrics: () => ({
      maxConcurrentOnWire,
      observedOrder: [...observedOrder],
    }),
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test('Simultaneous Workloads: UPF + EAC + URAL + CAB serialize competing industrial requests by priority with zero wire collisions', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const plc = startDelayedModbusTcpServer(90);
  const port = await plc.start();
  const endpointKey = `industrial://modbus_tcp/127.0.0.1:${port}`;

  try {
    // 1. Fire Request A (TxID=1, p=50) which acquires the URAL lease immediately
    const reqAPromise = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 1, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'operator.plc-a',
      priority: 50,
    });

    // Allow Request A to acquire the exclusive URAL lease and begin wire I/O
    await new Promise((r) => setTimeout(r, 20));

    // 2. Simultaneously fire lower-priority UPF Request B (TxID=2, p=40)
    //    AND higher-priority EAC Request C (TxID=3, p=80) against the SAME PLC endpoint!
    const reqBPromise = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 2, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'operator.plc-b',
      priority: 40,
    });

    const reqCPromise = platform.eac.submitCommand({
      requestedBy: 'operator.plc-c',
      title: 'High-priority industrial PLC poll via EAC',
      priority: 80,
      steps: [
        {
          actionId: 'eac.upf.industrial_exchange',
          parameters: {
            protocolId: 'modbus_tcp',
            host: '127.0.0.1',
            port,
            operation: 'read_holding_registers',
            parameters: { transactionId: 3, unitId: 1, startAddress: 0, quantity: 2 },
          },
        },
      ],
    });

    // Wait briefly so B and C are genuinely waiting in the URAL priority wait-queue while A holds the wire
    await new Promise((r) => setTimeout(r, 25));

    // 3. Snapshot CAB Unified Operational Intelligence mid-flight!
    const midFlightIntel = await platform.brain.getUnifiedOperationalIntelligence();
    assert.ok(
      midFlightIntel.occupiedInterfaces.some((i) => i.resourceKey === endpointKey),
      `Expected CAB mid-flight intelligence to report occupied interface ${endpointKey}`
    );
    assert.ok(
      midFlightIntel.competingOperations.waitingQueueDepth >= 2,
      `Expected at least 2 competing waiters mid-flight, got ${midFlightIntel.competingOperations.waitingQueueDepth}`
    );
    assert.ok(
      midFlightIntel.competingOperations.contendedResources.includes(endpointKey),
      `Expected ${endpointKey} to be flagged in contendedResources`
    );

    // 4. Wait for all 3 competing workloads to complete
    const [resA, resB, resC] = await Promise.all([reqAPromise, reqBPromise, reqCPromise]);

    assert.equal(resA.succeeded, true);
    assert.equal(resA.coordination?.wasQueued, false);
    assert.equal(resA.decodedResponse?.fields.transactionId, 1);

    assert.equal(resB.succeeded, true);
    assert.equal(resB.coordination?.wasQueued, true);
    assert.ok((resB.coordination?.queueWaitMs ?? 0) > 0);
    assert.equal(resB.decodedResponse?.fields.transactionId, 2);

    assert.equal(resC.status, 'completed');
    const cStepOut = resC.stepResults[0]?.output as {
      succeeded: boolean;
      decodedResponse?: { fields: Record<string, unknown> };
      coordination?: { wasQueued: boolean };
    };
    assert.equal(cStepOut?.succeeded, true);
    assert.equal(cStepOut?.coordination?.wasQueued, true);
    assert.equal(cStepOut?.decodedResponse?.fields.transactionId, 3);

    // 5. Mathematical proof of zero wire collisions AND strict priority promotion (1 -> 3 -> 2)
    const metrics = plc.getMetrics();
    assert.equal(
      metrics.maxConcurrentOnWire,
      1,
      `URAL must strictly serialize wire access (maxConcurrentOnWire expected 1, got ${metrics.maxConcurrentOnWire})`
    );
    assert.deepEqual(
      metrics.observedOrder,
      [1, 3, 2],
      `Expected URAL priority wait-queue to promote p=80 (TxID=3) before p=40 (TxID=2), got ${JSON.stringify(metrics.observedOrder)}`
    );

    // 6. Clean post-workload state: zero leaked leases or orphaned queue entries
    assert.equal(platform.arbitrator.listLeases(false).length, 0);
    assert.equal(platform.arbitrator.listWaitQueue(false).length, 0);
  } finally {
    await plc.close();
    await platform.close();
  }
});

test('Simultaneous Workloads: exclusive_reject arbitration, concurrent privilege pathway serialization & strict zero-implication integrity', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const plc = startDelayedModbusTcpServer(80);
  const port = await plc.start();
  const exclusiveKey = `industrial://modbus_tcp/127.0.0.1:${port}`;

  try {
    // Configure strict exclusive_reject policy on this endpoint
    await platform.arbitrator.registerResource({
      resourceKey: exclusiveKey,
      ownerNodeId: platform.nodeIdentity.getNodeId(),
      ownerSystemId: 'sosc.upf.industrial',
      resourceClass: 'network',
      displayName: 'Exclusive Safety PLC Endpoint',
      accessPolicy: 'exclusive_reject',
      capacity: 1,
    });

    // Fire 2 simultaneous requests against the exclusive_reject endpoint +
    // 2 simultaneous verified Linux standard-user pathway ops +
    // 1 unverified privileged operation (must be strictly refused!)
    const p1 = platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 10, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'operator.holder',
      priority: 60,
    });

    await new Promise((r) => setTimeout(r, 15));

    const [p2, priv1, priv2, privDenied] = await Promise.all([
      platform.upf.executeIndustrialTransport({
        protocolId: 'modbus_tcp',
        host: '127.0.0.1',
        port,
        operation: 'read_holding_registers',
        parameters: { transactionId: 11, unitId: 1, startAddress: 0, quantity: 2 },
        actorId: 'operator.contender',
        priority: 60,
      }),
      platform.eac.executePrivilegePathwayOperation({
        operationKey: 'linux.inspect.identity',
        actorId: 'operator.priv1',
      }),
      platform.eac.executePrivilegePathwayOperation({
        operationKey: 'linux.inspect.network_links',
        actorId: 'operator.priv2',
      }),
      platform.eac.executePrivilegePathwayOperation({
        operationKey: 'android.knox.inspect_container',
        targetDeviceId: 'dev.android.unverified',
        actorId: 'operator.unpriv',
      }),
    ]);

    const res1 = await p1;

    // Holder succeeded; contender cleanly rejected under exclusive_reject without disrupting holder
    assert.equal(res1.succeeded, true);
    assert.equal(p2.succeeded, false);
    assert.equal(p2.coordination?.deniedByArbitration, true);
    assert.equal(plc.getMetrics().maxConcurrentOnWire, 1);

    // Both standard Linux pathway operations succeeded under URAL lease coordination
    assert.equal(priv1.succeeded, true);
    assert.equal(priv1.coordination?.arbitratedBy, 'ural');
    assert.ok(priv1.coordination?.leaseId);

    assert.equal(priv2.succeeded, true);
    assert.equal(priv2.coordination?.arbitratedBy, 'ural');
    assert.ok(priv2.coordination?.leaseId);

    // Unverified Android Knox operation strictly refused (zero privilege inference under load)
    assert.equal(privDenied.succeeded, false);
    assert.equal(privDenied.executedLocally, false);
    assert.equal(privDenied.resolution.authorizedPathwayFound, false);

    // Zero leaked leases after mixed concurrent workload
    assert.equal(platform.arbitrator.listLeases(false).length, 0);
  } finally {
    await plc.close();
    await platform.close();
  }
});

test('Centralised Operational Intelligence HTTP API exposes all 8 dimensions and 5 enforced architectural principles', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  const app = express();
  app.use(express.json());
  const { router } = createApiRouter(platform, { passcodeOverride: 'test-intel-pass' });
  app.use('/api/v1', router);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as { port: number };

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/v1/cab/unified-intelligence`);
    assert.equal(res.status, 200);
    const intel = (await res.json()) as {
      connectedHardware: { secureElement: { physicalHardwareVerified: boolean } };
      protocolSupport: { nativeIndustrialProtocols: string[]; universalCatalogue: { totalDomains: number } };
      availablePermissions: { verifiedPathways: unknown[]; unverifiedOrUnavailablePathways: unknown[] };
      occupiedInterfaces: unknown[];
      competingOperations: { waitingQueueDepth: number };
      pathwayGuidance: unknown[];
      coordinationPolicy: { automaticCoordination: string[]; requiresAdditionalAuthorization: string[] };
      architecturalPrinciples: Array<{ principle: string; enforced: boolean }>;
    };

    assert.equal(intel.connectedHardware.secureElement.physicalHardwareVerified, false);
    assert.equal(intel.protocolSupport.nativeIndustrialProtocols.length, 8);
    assert.equal(intel.protocolSupport.universalCatalogue.totalDomains, 10);
    assert.ok(intel.availablePermissions.verifiedPathways.length >= 1);
    assert.ok(intel.availablePermissions.unverifiedOrUnavailablePathways.length >= 1);
    assert.ok(intel.pathwayGuidance.length >= 6);
    assert.ok(intel.coordinationPolicy.automaticCoordination.length >= 4);
    assert.ok(intel.coordinationPolicy.requiresAdditionalAuthorization.length >= 4);
    assert.deepEqual(
      intel.architecturalPrinciples.map((p) => p.principle),
      ['hardware_truth', 'permission_integrity', 'protocol_integrity', 'resource_coordination', 'extensibility']
    );
    assert.ok(intel.architecturalPrinciples.every((p) => p.enforced === true));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await platform.close();
  }
});
