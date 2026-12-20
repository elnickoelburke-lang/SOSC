import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import { SoSCPlatform } from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

test('7-Layer Universal Protocol Fabric (UPF): audited OSI matrix, multi-receiver binary decoding, strict unknown profiling, dynamic custom spec & cross-protocol translation', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();

  try {
    // 1. Audited 7-Layer OSI Coverage Matrix covers all 7 layers honestly
    const matrix = platform.upf.buildSevenLayerCoverageMatrix();
    assert.equal(matrix.layers.length, 7);
    assert.deepEqual(
      matrix.layers.map((l) => l.layer),
      [7, 6, 5, 4, 3, 2, 1]
    );
    assert.ok(matrix.totalProtocolsTracked >= 20);
    assert.ok(matrix.summaryByStatus.implemented_active > 0);
    assert.ok(matrix.summaryByStatus.hardware_driver_required > 0);
    assert.ok(matrix.summaryByStatus.missing > 0);

    // 2. Simultaneous Multi-Receiver decoding across binary & text protocols
    const mqttPublish = Buffer.from('3017000c73656e736f72732f74656d7074656d703d32332e34', 'hex');
    const mqttRes = await platform.upf.receiveAndDecode({ rawBytes: mqttPublish, sourceDeviceId: 'dev.mqtt.01' });
    assert.equal(mqttRes.identified, true);
    assert.equal(mqttRes.decoded.protocolId, 'mqtt_v311');
    assert.equal(mqttRes.decoded.fields.topic, 'sensors/temp');

    const coapGet = Buffer.from('40011234bb2e77656c6c2d6b6e6f776e04636f7265', 'hex');
    const coapRes = await platform.upf.receiveAndDecode({ rawBytes: coapGet, sourceDeviceId: 'dev.coap.01' });
    assert.equal(coapRes.identified, true);
    assert.equal(coapRes.decoded.protocolId, 'coap_rfc7252');
    assert.equal(coapRes.decoded.fields.uriPath, '/.well-known/core');

    // Valid Modbus-RTU CRC-16 passes; corrupted CRC-16 is strictly rejected as unknown!
    const modbusValid = Buffer.from('010300000002c40b', 'hex');
    const modbusOk = await platform.upf.receiveAndDecode({ rawBytes: modbusValid, sourceDeviceId: 'plc.modbus.01' });
    assert.equal(modbusOk.identified, true);
    assert.equal(modbusOk.decoded.protocolId, 'serial_modbus_rtu');
    assert.equal(modbusOk.decoded.checksumValid, true);

    const modbusBadCrc = Buffer.from('010300000002ffff', 'hex');
    const modbusFail = await platform.upf.receiveAndDecode({ rawBytes: modbusBadCrc, sourceDeviceId: 'plc.modbus.bad' });
    assert.equal(modbusFail.identified, false);
    assert.equal(modbusFail.decoded.protocolId, 'unknown');

    // BLE GATT AD-Structure
    const bleAdv = Buffer.from('0201060709536f5343424c', 'hex');
    const bleRes = await platform.upf.receiveAndDecode({ rawBytes: bleAdv, sourceDeviceId: 'ble.tag.01' });
    assert.equal(bleRes.identified, true);
    assert.equal(bleRes.decoded.protocolId, 'ble_gatt_adv');

    // ISO 7816-4 APDU
    const apdu = Buffer.from('00a4040009a0000008534f534301', 'hex');
    const apduRes = await platform.upf.receiveAndDecode({ rawBytes: apdu, sourceDeviceId: 'uicc.slot1' });
    assert.equal(apduRes.identified, true);
    assert.equal(apduRes.decoded.protocolId, 'iso7816_apdu_nfc');

    // 3. Unrecognized binary frame -> strict unknown + structural profiler + refusal to translate
    const unknownRaw = Buffer.from('f9e8d7c6b5a4938271605f4e3d2c1b0a', 'hex');
    const unknownRes = await platform.upf.receiveAndDecode({ rawBytes: unknownRaw, sourceDeviceId: 'dev.mystery' });
    assert.equal(unknownRes.identified, false);
    assert.equal(unknownRes.decoded.protocolId, 'unknown');
    assert.ok(unknownRes.unknownProfile);
    assert.equal(unknownRes.unknownProfile!.byteLength, 16);

    const refuseTranslate = await platform.upf.translateAndBridge({
      rawInboundBytes: unknownRaw,
      targetProtocolId: 'mqtt_v311',
      actorId: 'operator.upf',
    });
    assert.equal(refuseTranslate.succeeded, false);
    assert.equal(refuseTranslate.securityCheck.allowed, false);

    // 4. Dynamic Custom Binary Protocol Registration -> immediate decode & cross-protocol translate without rebuild!
    const customRaw = Buffer.from('CAFE002A0190', 'hex'); // magic=CAFE, deviceCode=42, reading=400
    await platform.upf.registerCustomProtocolSpec(
      {
        protocolId: 'custom_factory_sensor_v1',
        name: 'Factory Telemetry Binary Frame',
        version: '1.0.0',
        osiLayer: 2,
        magicHex: 'CAFE',
        minLength: 6,
        checksum: 'none',
        messageClass: 'telemetry',
        declaredCapabilities: ['cap.upf.custom.factory_sensor'],
        requiredPermissions: ['data:decode'],
        description: 'Custom factory sensor binary telemetry protocol for UPF runtime registration test.',
        fields: [
          { name: 'deviceCode', offset: 2, length: 2, type: 'uint16be' },
          { name: 'reading', offset: 4, length: 2, type: 'uint16be' },
        ],
      },
      'operator.upf'
    );

    const customDecoded = await platform.upf.receiveAndDecode({
      rawBytes: customRaw,
      sourceDeviceId: 'factory.line.07',
    });
    assert.equal(customDecoded.identified, true);
    assert.equal(customDecoded.decoded.protocolId, 'custom_factory_sensor_v1');
    assert.equal(customDecoded.decoded.fields.deviceCode, 42);
    assert.equal(customDecoded.decoded.fields.reading, 400);

    // 5. Cross-protocol translation (Custom Binary -> MQTT v3.1.1 & JSON) with 7-Layer OSI Pathway Trace
    const xlat = await platform.upf.translateAndBridge({
      rawInboundBytes: customRaw,
      sourceDeviceId: 'factory.line.07',
      targetProtocolId: 'mqtt_v311',
      actorId: 'operator.upf',
    });
    assert.equal(xlat.succeeded, true);
    assert.equal(xlat.sourceProtocolId, 'custom_factory_sensor_v1');
    assert.equal(xlat.targetProtocolId, 'mqtt_v311');
    assert.equal(xlat.crossLayerPathway.length, 7);
    assert.ok(xlat.encodedTargetHex && xlat.encodedByteLength > 0);

    // Re-decoding the translated MQTT frame confirms valid wire output!
    const roundTrip = await platform.upf.receiveAndDecode({
      rawBytes: Buffer.from(xlat.encodedTargetHex!, 'hex'),
      sourceDeviceId: 'mqtt.bridge',
    });
    assert.equal(roundTrip.identified, true);
    assert.equal(roundTrip.decoded.protocolId, 'mqtt_v311');

    // 6. Authenticated REST endpoints
    const app = express();
    app.use(express.json());
    const { router } = createApiRouter(platform, { passcodeOverride: 'upf-pass' });
    app.use('/api/v1', router);
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    try {
      const unauth = await fetch(`${baseUrl}/api/v1/upf/receive`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ frameHex: '010300000002c40b' }),
      });
      assert.equal(unauth.status, 401);

      const login = (await (
        await fetch(`${baseUrl}/api/v1/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ operatorId: 'operator.upf', password: 'upf-pass' }),
        })
      ).json()) as { token: string };

      const rxApi = await fetch(`${baseUrl}/api/v1/upf/receive`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${login.token}` },
        body: JSON.stringify({ frameHex: '010300000002c40b' }),
      });
      assert.equal(rxApi.status, 200);
      const rxJson = (await rxApi.json()) as { identified: boolean; decoded: { protocolId: string } };
      assert.equal(rxJson.identified, true);
      assert.equal(rxJson.decoded.protocolId, 'serial_modbus_rtu');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  } finally {
    await platform.close();
  }
});
