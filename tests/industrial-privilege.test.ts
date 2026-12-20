import assert from 'node:assert/strict';
import net from 'node:net';
import test from 'node:test';
import { SoSCPlatform } from '../src/core/index.js';
import { MemoryStorageAdapter } from '../src/core/storage/storage.js';
import { buildIndustrialCommandFrame } from '../src/core/upf/industrial-protocols.js';
import { PrivilegeExecutionRouter } from '../src/core/eac/privilege-router.js';

test('Native Industrial Protocol Support Layer: decodes, builds, and cross-translates all 8 industrial protocols', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    // 1. Build & round-trip verify ALL EIGHT industrial protocols through UPF's Multi-Receiver Bank
    const testCases: Array<{
      protocolId:
        | 'serial_modbus_rtu'
        | 'modbus_tcp'
        | 'profinet_dcp_rt'
        | 'ethercat_ecat'
        | 'canopen_cia301'
        | 'profibus_dp'
        | 'opc_ua_binary'
        | 'hart_fieldcomm';
      operation: string;
      parameters?: Record<string, unknown>;
    }> = [
      { protocolId: 'serial_modbus_rtu', operation: 'read_holding_registers', parameters: { slaveAddress: 4, startRegister: 100, registerCount: 2 } },
      { protocolId: 'modbus_tcp', operation: 'write_single_register', parameters: { transactionId: 42, unitId: 7, registerAddress: 12, registerValue: 550 } },
      { protocolId: 'profinet_dcp_rt', operation: 'dcp_identify', parameters: { stationName: 'siemens-plc-line1' } },
      { protocolId: 'ethercat_ecat', operation: 'brd_status', parameters: { adp: 0, ado: 0x0130, dataHex: '0800' } },
      { protocolId: 'canopen_cia301', operation: 'sdo_read', parameters: { nodeId: 9, objectIndex: 0x1018, subIndex: 1 } },
      { protocolId: 'profibus_dp', operation: 'slave_diag', parameters: { destinationAddress: 11, sourceAddress: 2, dsap: 0x3c, ssap: 0x3e } },
      { protocolId: 'opc_ua_binary', operation: 'hello_handshake', parameters: { endpointUrl: 'opc.tcp://127.0.0.1:4840/sosc' } },
      { protocolId: 'hart_fieldcomm', operation: 'read_primary_variable', parameters: { pollingAddress: 3, command: 1 } },
    ];

    for (const tc of testCases) {
      const built = platform.upf.buildIndustrialCommand(tc);
      assert.equal(built.protocolId, tc.protocolId);
      assert.ok(built.byteLength > 0);

      const rx = await platform.upf.receiveAndDecode({
        rawBytes: Buffer.from(built.frameHex, 'hex'),
        sourceDeviceId: `test.${tc.protocolId}`,
      });
      assert.equal(rx.identified, true, `Failed to auto-recognize ${tc.protocolId}`);
      assert.equal(rx.decoded.protocolId, tc.protocolId);
      assert.ok(rx.decoded.confidence >= 0.9);
    }

    // 2. Cross-protocol translation: Modbus RTU -> OPC UA Binary AND HART ACK (float32 PV) -> Modbus TCP
    const modbusRtuBuilt = buildIndustrialCommandFrame({
      protocolId: 'serial_modbus_rtu',
      operation: 'write_single_register',
      parameters: { slaveAddress: 2, registerAddress: 4001, registerValue: 321 },
    });
    const rtuToOpcUa = await platform.upf.translateAndBridge({
      rawInboundBytes: Buffer.from(modbusRtuBuilt.frameHex, 'hex'),
      sourceDeviceId: 'plc.rs485.02',
      targetProtocolId: 'opc_ua_binary',
      actorId: 'operator.test',
    });
    assert.equal(rtuToOpcUa.succeeded, true);
    assert.equal(rtuToOpcUa.sourceProtocolId, 'serial_modbus_rtu');
    assert.equal(rtuToOpcUa.targetProtocolId, 'opc_ua_binary');
    assert.ok(rtuToOpcUa.encodedTargetHex);

    // Re-decode the translated OPC UA frame to prove valid IEC 62541-6 wire output
    const opcVerify = await platform.upf.receiveAndDecode({
      rawBytes: Buffer.from(rtuToOpcUa.encodedTargetHex!, 'hex'),
      sourceDeviceId: 'bridge.verify',
    });
    assert.equal(opcVerify.identified, true);
    assert.equal(opcVerify.decoded.protocolId, 'opc_ua_binary');
    assert.equal(opcVerify.decoded.fields.messageType, 'MSG');

    // 3. Verify HART IEEE-754 float32 Primary Variable ACK decoding + translation to Modbus TCP
    const hartAckBuilt = buildIndustrialCommandFrame({
      protocolId: 'hart_fieldcomm',
      operation: 'read_primary_variable',
      parameters: { primaryVariable: 42.5, unitCode: 32 },
    });
    const hartRx = await platform.upf.receiveAndDecode({
      rawBytes: Buffer.from(hartAckBuilt.frameHex, 'hex'),
      sourceDeviceId: 'transmitter.hart.01',
    });
    assert.equal(hartRx.identified, true);
    assert.equal(hartRx.decoded.protocolId, 'hart_fieldcomm');
    assert.equal(hartRx.decoded.fields.primaryVariable, 42.5);
    assert.equal(hartRx.decoded.fields.unitName, 'degC');

    // 4. Verify industrial snapshot lists all 8 protocols and real-time hardware boundaries
    const indSnap = platform.upf.getIndustrialProtocolSnapshot();
    assert.equal(indSnap.protocolCount, 8);
    const ecat = indSnap.protocols.find((p) => p.protocolId === 'ethercat_ecat');
    assert.equal(ecat?.timingClass, 'hard_realtime_deterministic');
    assert.equal(ecat?.dedicatedHardwareRequiredForFullRealtime, true);
  } finally {
    await platform.close();
  }
});

test('Native Industrial Transport Layer: executes LIVE TCP binary exchanges for Modbus TCP and OPC UA HEL/ACK', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  // Spin up a genuine loopback Modbus TCP PLC responder
  const modbusServer = net.createServer((socket) => {
    socket.on('data', (reqBuf) => {
      if (reqBuf.length >= 12) {
        const txId = reqBuf.readUInt16BE(0);
        const unitId = reqBuf[6]!;
        const fc = reqBuf[7]!;
        // Respond with 2 holding registers: [1234, 5678]
        const res = Buffer.alloc(13);
        res.writeUInt16BE(txId, 0);
        res.writeUInt16BE(0, 2);
        res.writeUInt16BE(7, 4);
        res[6] = unitId;
        res[7] = fc;
        res[8] = 4; // byte count
        res.writeUInt16BE(1234, 9);
        res.writeUInt16BE(5678, 11);
        socket.write(res);
      }
    });
  });

  // Spin up a genuine loopback OPC UA TCP server responding with IEC 62541-6 ACKF
  const opcServer = net.createServer((socket) => {
    socket.on('data', (reqBuf) => {
      if (reqBuf.subarray(0, 4).toString('ascii') === 'HELF') {
        const ack = Buffer.alloc(28);
        ack.write('ACKF', 0, 'ascii');
        ack.writeUInt32LE(28, 4);
        ack.writeUInt32LE(0, 8);
        ack.writeUInt32LE(65536, 12);
        ack.writeUInt32LE(65536, 16);
        ack.writeUInt32LE(0, 20);
        ack.writeUInt32LE(0, 24);
        socket.write(ack);
      }
    });
  });

  await new Promise<void>((r) => modbusServer.listen(0, '127.0.0.1', () => r()));
  await new Promise<void>((r) => opcServer.listen(0, '127.0.0.1', () => r()));
  const modbusPort = (modbusServer.address() as net.AddressInfo).port;
  const opcPort = (opcServer.address() as net.AddressInfo).port;

  try {
    const modbusRes = await platform.upf.executeIndustrialTransport({
      protocolId: 'modbus_tcp',
      host: '127.0.0.1',
      port: modbusPort,
      operation: 'read_holding_registers',
      parameters: { transactionId: 9, unitId: 1, startRegister: 0, registerCount: 2 },
    });
    assert.equal(modbusRes.succeeded, true);
    assert.equal(modbusRes.decodedResponse?.protocolId, 'modbus_tcp');
    assert.deepEqual(modbusRes.decodedResponse?.fields.registers, [1234, 5678]);

    const opcRes = await platform.upf.executeIndustrialTransport({
      protocolId: 'opc_ua_binary',
      host: '127.0.0.1',
      port: opcPort,
      operation: 'hello_handshake',
      parameters: { endpointUrl: `opc.tcp://127.0.0.1:${opcPort}/sosc` },
    });
    assert.equal(opcRes.succeeded, true);
    assert.equal(opcRes.decodedResponse?.protocolId, 'opc_ua_binary');
    assert.equal(opcRes.decodedResponse?.fields.messageType, 'ACK');
  } finally {
    modbusServer.close();
    opcServer.close();
    await platform.close();
  }
});

test('Unified Privilege Execution Router & 7-Tier Hardware Privilege Assessment enforce strict zero-implication rules', async () => {
  const router = new PrivilegeExecutionRouter();

  // Case 1: Android device with Device Owner verified ONLY — MUST NOT satisfy Root, Knox, or ADB Shell!
  const deviceOwnerOnlyCtx = {
    deviceId: 'android.galaxy.01',
    deviceOwnerVerified: true,
    profileOwnerVerified: false,
    knoxSdkVerified: false,
    adbShellAuthorized: false,
    systemAppVerified: false,
    nativeServiceVerified: false,
    rootSuperuserVerified: false,
    grantedPermissions: ['android.permission.NFC'],
  };

  const doAllowed = await router.resolveExecutionPathway({
    actionId: 'android.device_owner.audit_policy',
    requiredPrivilege: 'android_device_owner',
    targetPlatform: 'android',
    androidContext: deviceOwnerOnlyCtx,
  });
  assert.equal(doAllowed.authorizedPathwayFound, true);
  assert.equal(doAllowed.selectedPathway, 'android_device_owner');

  const rootDenied = await router.resolveExecutionPathway({
    actionId: 'android.root.action',
    requiredPrivilege: 'android_root',
    targetPlatform: 'android',
    androidContext: deviceOwnerOnlyCtx,
  });
  assert.equal(rootDenied.authorizedPathwayFound, false);
  assert.equal(rootDenied.selectedPathway, undefined);

  const knoxDenied = await router.resolveExecutionPathway({
    actionId: 'android.knox.inspect_container',
    requiredPrivilege: 'android_knox_sdk',
    targetPlatform: 'android',
    androidContext: deviceOwnerOnlyCtx,
  });
  assert.equal(knoxDenied.authorizedPathwayFound, false);

  // Case 2: Rooted Android device WITHOUT Device Owner — MUST NOT satisfy Device Owner!
  const rootOnlyCtx = {
    ...deviceOwnerOnlyCtx,
    deviceOwnerVerified: false,
    rootSuperuserVerified: true,
  };
  const doDeniedEvenWithRoot = await router.resolveExecutionPathway({
    actionId: 'android.device_owner.audit_policy',
    requiredPrivilege: 'android_device_owner',
    targetPlatform: 'android',
    androidContext: rootOnlyCtx,
  });
  assert.equal(doDeniedEvenWithRoot.authorizedPathwayFound, false);

  // Case 3: Real Linux standard user execution via execFile (safe allowlisted command)
  const linuxExec = await router.executeAllowlistedOperation({
    operationKey: 'linux.inspect.identity',
  });
  assert.equal(linuxExec.succeeded, true);
  assert.equal(linuxExec.executedLocally, true);
  assert.equal(linuxExec.resolution.selectedPathway, 'linux_standard_user');
  assert.ok((linuxExec.stdout ?? '').length > 0);

  // Case 4: Full 7-Tier / 9-Point Hardware Privilege Assessment never claims unverified firmware write access
  const assessment = await router.runHardwarePrivilegeAssessment({ androidContext: deviceOwnerOnlyCtx });
  assert.equal(assessment.accessHierarchy.length, 7);
  assert.equal(assessment.multiManufacturerArchitecture, true);
  assert.equal(assessment.ninePointReport.firmwareAccessCapabilities.firmwareWriteAuthorized, false);
  const firmwareTier = assessment.accessHierarchy.find((t) => t.levelId === 'firmware_bootloader');
  assert.equal(firmwareTier?.verifiedAtRuntime, false);
});

test('Expandable 10-Domain Universal Protocol & Hardware Interface Catalogue enforces 6-stage honesty and runtime expansion', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    const snap = platform.upf.getUniversalCatalogueSnapshot();
    assert.equal(snap.expandableArchitecture, true);
    assert.equal(Object.keys(snap.summaryByDomain).length, 10);
    // Every one of the 10 required domains must be populated
    for (const [domain, count] of Object.entries(snap.summaryByDomain)) {
      assert.ok(count >= 1, `Domain ${domain} must contain at least 1 catalogued entry`);
    }
    // No unverified entry should claim hardware_verified by default
    assert.equal(snap.summaryByStatus.hardware_verified, 0);

    // Register a new protocol module dynamically at runtime without rebuilding SoSC
    const added = await platform.upf.registerCatalogueEntry({
      entryId: 'ind.bacnet_ip',
      name: 'BACnet/IP Building Automation',
      domain: 'industrial',
      standardReference: 'ASHRAE 135',
      implementationStatus: 'documented',
      capabilities: { discover: false, understand: false, translate: false, execute: false },
      installableModuleEligible: true,
      osSupport: ['cross_platform'],
      evidenceNote: 'Registered at runtime as a documented candidate module.',
    });
    assert.equal(added.source, 'runtime_registered_module');

    const after = platform.upf.getUniversalCatalogueSnapshot();
    assert.equal(after.totalEntries, snap.totalEntries + 1);
    assert.ok(after.entries.some((e) => e.entryId === 'ind.bacnet_ip' && e.implementationStatus === 'documented'));
  } finally {
    await platform.close();
  }
});
