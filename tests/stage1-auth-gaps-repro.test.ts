import assert from 'node:assert/strict';
import net from 'node:net';
import test from 'node:test';
import { MemoryStorageAdapter, ORCHESTRATOR_SYSTEM_ID, SoSCPlatform } from '../src/core/index.js';

function startMinimalModbusLoopback() {
  let wireHits = 0;
  const server = net.createServer((socket) => {
    socket.on('data', (reqBuf) => {
      if (reqBuf.length >= 12 && reqBuf.readUInt16BE(2) === 0x0000) {
        wireHits++;
        const txId = reqBuf.readUInt16BE(0);
        const unitId = reqBuf[6]!;
        const fc = reqBuf[7]!;
        const res = Buffer.alloc(13);
        res.writeUInt16BE(txId, 0);
        res.writeUInt16BE(0x0000, 2);
        res.writeUInt16BE(7, 4);
        res[6] = unitId;
        res[7] = fc;
        res[8] = 4;
        res.writeUInt16BE(111, 9);
        res.writeUInt16BE(222, 11);
        socket.write(res);
      }
    });
  });

  return {
    start: () =>
      new Promise<number>((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
          resolve((server.address() as net.AddressInfo).port);
        });
      }),
    getWireHits: () => wireHits,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test('Gap 1 (UPF Industrial Transport): ungranted actor omitting requiredPermission must be denied by SecurityEngine before touching the wire', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const plc = startMinimalModbusLoopback();
  const port = await plc.start();

  try {
    // Register an active identity with ZERO industrial grants
    await platform.security.registerIdentity('sys.rogue.plc_caller', 'Ungranted PLC Caller', 'local_host', 'provisional');

    const res = await platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 41, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'sys.rogue.plc_caller',
    });

    assert.equal(res.succeeded, false, 'Ungranted subject must be denied fail-closed even when requiredPermission is omitted');
    assert.match(String(res.error ?? ''), /PERMISSION_DENIED|denied|unauthorized/i);
    assert.equal(plc.getWireHits(), 0, 'Denied industrial request must never transmit bytes on the wire');
  } finally {
    await plc.close();
    await platform.close();
  }
});

test('Gap 2 (EAC Privilege Pathway): ungranted actor omitting requiredPermission must be denied by SecurityEngine before invoking host OS command', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    await platform.security.registerIdentity('sys.rogue.priv_caller', 'Ungranted Privilege Caller', 'local_host', 'provisional');

    const res = await platform.eac.executePrivilegePathwayOperation({
      operationKey: 'linux.inspect.identity',
      actorId: 'sys.rogue.priv_caller',
    });

    assert.equal(res.succeeded, false, 'Ungranted subject must be denied fail-closed on privilege pathway execution');
    assert.equal(res.executedLocally, false, 'Denied privilege pathway must never execute locally');
    assert.match(String(res.summary ?? ''), /PERMISSION_DENIED|denied|unauthorized/i);
  } finally {
    await platform.close();
  }
});

test('Gap 3 (UECL Non-USIC Execution): live SecurityEngine authorization must block non-USIC execution when subject lacks active grant', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    await platform.security.registerIdentity('sys.rogue.uecl_caller', 'Ungranted UECL Caller', 'local_host', 'provisional');

    const ir = await platform.operations.uoic.compile({
      operationKey: 'op.network.inspect_interfaces',
      actorId: 'sys.rogue.uecl_caller',
      mode: 'single_action',
      parameters: {},
    });

    const execRes = await platform.operations.uecl.executeCompiledIR(ir, {
      actorId: 'sys.rogue.uecl_caller',
    });

    assert.equal(execRes.status, 'denied', 'UECL non-USIC branch must run live SecurityEngine authorization and deny ungranted actor');
    assert.equal(execRes.error?.code, 'PERMISSION_DENIED');
  } finally {
    await platform.close();
  }
});

test('Gap 4 (WindowsHostAgent): planAuthorizedWindowsOperation must deny ungranted actors via SecurityEngine and never issue a URAL lease', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    await platform.windowsAgent.ingestWindowsAgentReport({
      agentId: 'win-agent-repro-01',
      hostname: 'WORKSTATION-WIN11',
      windowsVersion: '10.0.22631',
      architecture: 'x64',
      runningAsService: true,
      elevatedAdminVerified: true,
      driverSignatureEnforcementEnabled: true,
      secureBootEnabled: true,
      wmiCimAvailable: true,
      setupApiAvailable: true,
      ioctlBridgeEnabled: true,
      pnpDevices: [
        {
          instanceId: 'USB\\VID_1234&PID_5678\\0001',
          friendlyName: 'Test WinUSB Lab Instrument',
          vendorIdHex: '1234',
          productIdHex: '5678',
          boundServiceName: 'WinUSB',
          driverFramework: 'WinUSB',
          driverProvider: 'Microsoft',
          driverVersion: '10.0.22621.1',
          signatureStatus: 'whql_signed_verified',
          winUsbInterfaceClaimed: true,
          pnpStatus: 'OK',
        },
      ],
    });

    await platform.security.registerIdentity('sys.rogue.win_caller', 'Ungranted Windows Caller', 'local_host', 'provisional');

    const res = await platform.windowsAgent.planAuthorizedWindowsOperation({
      agentId: 'win-agent-repro-01',
      instanceId: 'USB\\VID_1234&PID_5678\\0001',
      operationKind: 'ioctl_readonly_query',
      actorId: 'sys.rogue.win_caller',
    });

    assert.equal(res.authorized, false, 'Ungranted actor must be denied by SecurityEngine on WindowsHostAgent dispatch');
    assert.equal(res.dispatchedToNativeAgent, false);
    assert.equal(res.uralLeaseId, undefined, 'Denied Windows operation must never acquire a URAL lease');
    assert.match(res.reason, /PERMISSION_DENIED|denied|unauthorized/i);
  } finally {
    await platform.close();
  }
});

test('Gap 5 (AutonomousTaskManager): unbacked builtin actionKind must fail closed instead of fabricating verified=true', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    // Grant an envelope explicitly allowing a fabricated unbacked action kind so we test executeBuiltinStep directly
    await platform.supervisor.upsertAutonomyEnvelope(
      'env.repro_unbacked_action',
      {
        label: 'Repro Envelope',
        expiresAt: null,
        maxAutonomyLevel: 4,
        allowedDomains: ['operations'],
        allowedActionKinds: ['unimplemented_phantom_action'],
        allowedTargetSystemIds: ['*'],
        allowedScopes: ['execute'],
        limits: {
          maxStepsPerTask: 5,
          maxConcurrentTasks: 3,
          maxRetriesPerStep: 0,
          maxTaskDurationMs: 15_000,
        },
      },
      'op.test'
    );

    const { task } = await platform.autonomousTasks.submitObjective({
      objective: 'Run an unimplemented phantom builtin action',
      domain: 'operations',
      operatorId: 'op.test',
      steps: [
        {
          title: 'Phantom unbacked step',
          stage: 'execute',
          domain: 'operations',
          actionKind: 'unimplemented_phantom_action',
          requiredLevel: 3,
          requiredScopes: ['execute'],
        },
      ],
    });

    assert.equal(
      task.status,
      'failed',
      'Unimplemented builtin action must fail closed instead of fabricating verified completion'
    );
    assert.notEqual(task.steps[0]?.status, 'verified');
    assert.doesNotMatch(String(task.steps[0]?.verificationEvidence ?? ''), /verified=true/i);
  } finally {
    await platform.close();
  }
});

test('Revocation proof (Inseparable Authority + URAL): revoking orchestrator industrial grant denies subsequent operator industrial calls fail-closed', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const plc = startMinimalModbusLoopback();
  const port = await plc.start();

  try {
    const activeGrants = platform.security
      .listGrants()
      .filter(
        (g) =>
          g.status === 'active' &&
          g.subjectSystemId === ORCHESTRATOR_SYSTEM_ID &&
          g.targetSystemId === 'sosc.upf.industrial'
      );

    // Must have an explicit revocable grant provisioned for orchestrator industrial access
    assert.ok(activeGrants.length >= 1, 'Orchestrator must rely on an explicit revocable SecurityEngine grant for industrial execution');

    for (const grant of activeGrants) {
      await platform.security.revokeGrant(grant.grantId, 'op.security', 'Stage 1 revocation proof');
    }

    const afterRevoke = await platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port,
      operation: 'read_holding_registers',
      parameters: { transactionId: 42, unitId: 1, startAddress: 0, quantity: 2 },
      actorId: 'operator.admin',
    });

    assert.equal(afterRevoke.succeeded, false, 'Revoking orchestrator industrial grant must immediately block industrial execution');
    assert.equal(plc.getWireHits(), 0);
  } finally {
    await plc.close();
    await platform.close();
  }
});

test('CAB Single Coordination Authority proof: non-USIC execution pathways record CAB-owned coordination receipts', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    await platform.security.registerIdentity('sys.rogue.cab_receipt_check', 'Receipt Probe', 'local_host', 'provisional');

    // Trigger denied EAC privilege pathway and denied UECL non-USIC pathway
    await platform.eac.executePrivilegePathwayOperation({
      operationKey: 'linux.inspect.identity',
      actorId: 'sys.rogue.cab_receipt_check',
    });

    const ir = await platform.operations.uoic.compile({
      operationKey: 'op.network.inspect_interfaces',
      actorId: 'sys.rogue.cab_receipt_check',
      mode: 'single_action',
      parameters: {},
    });
    await platform.operations.uecl.executeCompiledIR(ir, { actorId: 'sys.rogue.cab_receipt_check' });

    const decisions = platform.brain.listDecisions(50);
    const eacReceipt = decisions.find(
      (d) => d.sourcePath === 'eac_privilege' && d.actorId === 'sys.rogue.cab_receipt_check'
    );
    const ueclReceipt = decisions.find(
      (d) => d.sourcePath === 'uecl_runtime' && d.actorId === 'sys.rogue.cab_receipt_check'
    );

    assert.ok(eacReceipt, 'EAC privilege pathway must emit a CAB-owned coordination receipt');
    assert.equal(eacReceipt.terminalOutcome, 'denied');
    assert.equal(eacReceipt.authorizationChecked, true);

    assert.ok(ueclReceipt, 'UECL non-USIC pathway must emit a CAB-owned coordination receipt');
    assert.equal(ueclReceipt.terminalOutcome, 'denied');
    assert.equal(ueclReceipt.authorizationChecked, true);
  } finally {
    await platform.close();
  }
});
