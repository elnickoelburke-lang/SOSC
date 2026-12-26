import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CrdtReplicatedStateStore,
  MemoryStorageAdapter,
  SoSCPlatform,
} from '../src/core/index.js';
import { createBuiltInProtocolLibrary } from '../src/core/upf/protocol-library.js';

test('CRDT consolidation compatibility: legacy CrdtReplicatedStateStore API preserves LWW + PN-Counter semantics', async () => {
  const store = new CrdtReplicatedStateStore(() => 'node.alpha', new MemoryStorageAdapter());
  await store.hydrate();

  await store.setRegister('telemetry.temp', 22.5, 1_000);
  await store.mergeSnapshot([
    { key: 'telemetry.temp', value: 24.1, timestampMs: 1_500, nodeId: 'node.beta', deleted: false },
    { key: 'telemetry.old', value: 'stale', timestampMs: 900, nodeId: 'node.beta', deleted: false },
  ]);

  // Older timestamp must not overwrite newer timestamp
  await store.mergeRegister({
    key: 'telemetry.temp',
    value: 19.0,
    timestampMs: 1_200,
    nodeId: 'node.gamma',
    deleted: false,
  });

  const active = store.getActiveValues();
  assert.equal(active['telemetry.temp'], 24.1);
  assert.equal(active['telemetry.old'], 'stale');

  // Tombstone deletion with newer timestamp removes from active values
  await store.deleteRegister('telemetry.old', 2_000);
  assert.equal('telemetry.old' in store.getActiveValues(), false);
  assert.ok(store.exportSnapshot().some((e) => e.key === 'telemetry.old' && e.deleted === true));

  // Synchronous PN-counter semantics preserved
  assert.equal(store.incrementCounter('sync.ops', 5, 'node.alpha'), 5);
  assert.equal(store.incrementCounter('sync.ops', -2, 'node.alpha'), 3);
  assert.equal(
    store.mergeCounterState('sync.ops', { 'node.alpha': 5, 'node.beta': 4 }, { 'node.beta': 1 }),
    6
  );
  assert.equal(store.getCounterValue('sync.ops'), 6);
});

test('CRDT consolidation shared store: platform.distributedExtensions.crdt and platform.crdtHlc share one canonical state', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    // Write through legacy DistributedExtensionsHub façade -> visible in canonical CrdtHlcConvergenceEngine
    await platform.distributedExtensions.crdt.setRegister('sensor.room1.humidity', 51);
    const hlcAfterLegacyWrite = platform.crdtHlc.getOverview();
    assert.equal(
      hlcAfterLegacyWrite.activeRegisters['sensor.room1.humidity'],
      51,
      'Legacy DistributedExtensions CRDT write must persist in canonical CrdtHlcConvergenceEngine'
    );

    // Write through canonical CrdtHlcConvergenceEngine -> visible in legacy DistributedExtensionsHub façade
    await platform.crdtHlc.setRegister('sensor.room2.status', 'nominal');
    const legacyActive = platform.distributedExtensions.crdt.getActiveValues();
    assert.equal(
      legacyActive['sensor.room2.status'],
      'nominal',
      'Canonical CrdtHlcConvergenceEngine write must be visible through legacy DistributedExtensions CRDT façade'
    );

    // PN-Counter updates converge across both APIs
    platform.distributedExtensions.crdt.incrementCounter('shared.events', 3);
    await platform.crdtHlc.incrementCounter('shared.events', 2);
    assert.equal(platform.distributedExtensions.crdt.getCounterValue('shared.events'), 5);
    assert.equal(platform.crdtHlc.getOverview().counters['shared.events'], 5);
  } finally {
    await platform.close();
  }
});

test('UBDE / UPF codec consolidation compatibility: single Modbus RTU adapter and aligned Modbus / ASN.1 DER / Protobuf round-trips', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const upf = platform.upf;
  const ubde = platform.ubde;
  const builtIns = createBuiltInProtocolLibrary();

  try {
    // 1. UPF protocol library must register each protocolId once (no duplicate serial_modbus_rtu)
    const adapters = upf.listAdapters();
    const modbusRtuAdapters = adapters.filter((a) => a.protocolId === 'serial_modbus_rtu');
    assert.equal(modbusRtuAdapters.length, 1, 'UPF must expose exactly one canonical serial_modbus_rtu adapter');
    assert.equal(
      builtIns.filter((a) => a.protocolId === 'serial_modbus_rtu').length,
      1,
      'Built-in UPF protocol library must contain only one serial_modbus_rtu definition'
    );

    const rtuAdapter = builtIns.find((a) => a.protocolId === 'serial_modbus_rtu')!;
    const asn1Adapter = builtIns.find((a) => a.protocolId === 'asn1_der_tlv')!;
    const protoAdapter = builtIns.find((a) => a.protocolId === 'protobuf_wire')!;
    const makeUniversalMsg = (params: {
      sourceDeviceId: string;
      sourceProtocolId: string;
      action: string;
      topicOrTarget: string;
      attributes: Record<string, unknown>;
    }) => ({
      universalId: `u_${params.sourceDeviceId}_${params.action}`,
      timestamp: new Date().toISOString(),
      sourceDeviceId: params.sourceDeviceId,
      sourceProtocolId: params.sourceProtocolId,
      sourceOsiLayer: 7 as const,
      messageClass: 'command' as const,
      topicOrTarget: params.topicOrTarget,
      action: params.action,
      attributes: params.attributes,
      payloadHex: '',
      confidence: 1,
      verifiedStructure: true,
    });

    // 2. Modbus RTU frame encoded by UPF must decode identically in UBDE industrial_modbus and UPF serial_modbus_rtu
    const rtuBuf = rtuAdapter.encodeFromUniversal!(
      makeUniversalMsg({
        sourceDeviceId: 'plc.1',
        sourceProtocolId: 'serial_modbus_rtu',
        action: 'write_register',
        topicOrTarget: 'holding_register',
        attributes: { slaveAddress: 3, registerAddress: 100, registerValue: 456 },
      })
    );

    const upfRtuOutcome = await upf.receiveAndDecode({
      sourceDeviceId: 'plc.1',
      sourceTransportHint: 'serial',
      rawBytes: rtuBuf,
    });
    const ubdeRtuDecoded = ubde.decode(rtuBuf, { format: 'industrial_modbus' });
    assert.equal(upfRtuOutcome.identified, true);
    assert.equal(upfRtuOutcome.decoded.protocolId, 'serial_modbus_rtu');
    assert.equal(upfRtuOutcome.decoded.checksumValid, true);
    assert.equal(ubdeRtuDecoded.ok, true);
    const ubdeRtuPlain = ubdeRtuDecoded.ir?.plainValue as Record<string, unknown>;
    assert.equal(ubdeRtuPlain.variant, 'modbus_rtu');
    assert.equal(ubdeRtuPlain.crc16Valid, true);
    assert.equal(ubdeRtuPlain.slaveAddress, 3);

    // 3. Modbus TCP frame encoded by UBDE must decode cleanly in UPF modbus_tcp
    const tcpEncoded = ubde.encode(
      {
        variant: 'modbus_tcp',
        transactionId: 12,
        unitId: 2,
        functionCode: 3,
        dataHex: '00000004',
      },
      { format: 'industrial_modbus' }
    );
    assert.equal(tcpEncoded.ok, true);
    assert.ok(tcpEncoded.buffer);
    const upfTcpOutcome = await upf.receiveAndDecode({
      sourceDeviceId: 'plc.2',
      sourceTransportHint: 'tcp',
      rawBytes: tcpEncoded.buffer,
    });
    assert.equal(upfTcpOutcome.identified, true);
    assert.equal(upfTcpOutcome.decoded.protocolId, 'modbus_tcp');
    assert.equal(upfTcpOutcome.decoded.fields.transactionId, 12);
    assert.equal(upfTcpOutcome.decoded.fields.unitId, 2);

    // 4. ASN.1 DER frame encoded by UPF (backed by UBDE asn1DerCodec) decodes cleanly in both UPF and UBDE
    const asn1Buf = asn1Adapter.encodeFromUniversal!(
      makeUniversalMsg({
        sourceDeviceId: 'sim.1',
        sourceProtocolId: 'asn1_der_tlv',
        action: 'inspect',
        topicOrTarget: 'uicc.slot0',
        attributes: { slot: 0 },
      })
    );
    const upfAsn1 = await upf.receiveAndDecode({
      sourceDeviceId: 'sim.1',
      sourceTransportHint: 'iso7816',
      rawBytes: asn1Buf,
    });
    const ubdeAsn1 = ubde.decode(asn1Buf, { format: 'asn1_der' });
    assert.equal(upfAsn1.identified, true);
    assert.equal(upfAsn1.decoded.protocolId, 'asn1_der_tlv');
    assert.equal(upfAsn1.decoded.fields.elementCount, 3);
    assert.equal(ubdeAsn1.ok, true);
    assert.ok(Array.isArray(ubdeAsn1.ir?.plainValue));
    assert.equal((ubdeAsn1.ir?.plainValue as unknown[]).length, 3);

    // 5. Protobuf wire frame encoded by UPF (backed by UBDE protobufCodec) decodes cleanly in both UPF and UBDE
    const protoBuf = protoAdapter.encodeFromUniversal!(
      makeUniversalMsg({
        sourceDeviceId: 'sensor.9',
        sourceProtocolId: 'protobuf_wire',
        action: 'telemetry_push',
        topicOrTarget: 'env/line-a',
        attributes: { ok: true },
      })
    );
    const upfProto = await upf.receiveAndDecode({
      sourceDeviceId: 'sensor.9',
      sourceTransportHint: 'tcp',
      rawBytes: protoBuf,
    });
    const ubdeProto = ubde.decode(protoBuf, { format: 'protobuf' });
    assert.equal(upfProto.identified, true);
    assert.equal(upfProto.decoded.protocolId, 'protobuf_wire');
    assert.equal(upfProto.decoded.fields.f1, 'telemetry_push');
    assert.equal(upfProto.decoded.fields.f2, 'env/line-a');
    assert.equal(ubdeProto.ok, true);
    const ubdeProtoPlain = ubdeProto.ir?.plainValue as Record<string, unknown>;
    assert.equal(ubdeProtoPlain.field_1, 'telemetry_push');
    assert.equal(ubdeProtoPlain.field_2, 'env/line-a');
  } finally {
    await platform.close();
  }
});
