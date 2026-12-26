import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import zlib from 'node:zlib';
import express from 'express';
import {
  BinaryIntegrityVerifier,
  BinaryStreamReader,
  BinaryStreamWriter,
  BitFieldProcessor,
  ChecksumValidator,
  EndiannessManager,
  FileSystemStorageAdapter,
  FrameAssembler,
  FrameDisassembler,
  MemoryStorageAdapter,
  ORCHESTRATOR_SYSTEM_ID,
  safeDecompress,
  SoSCPlatform,
  UbdeBoundsError,
  UniversalBinaryEngine,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

function createDeterministicRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(1664525, s) + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

describe('UBDE — Universal Binary Decoding & Encoding Engine', () => {
  it('1. Round-trips CBOR (RFC 8949 golden vectors), MessagePack, Protobuf (schema & schemaless), TLV/BER-TLV, ASN.1 DER, JSON, IPv4/UDP/TCP, Modbus RTU/TCP, and UDCA Manifests', async () => {
    const ubde = new UniversalBinaryEngine();

    // 1a. CBOR RFC 8949 golden vectors
    const cborSample = {
      device: 'sensor-01',
      temp: 23.5,
      negative: -1000,
      ok: true,
      empty: null,
      raw: { $ubdeBytesHex: 'cafebabe' },
      tags: [1, 2, 300],
    };
    const cborEnc = ubde.encode(cborSample, { format: 'cbor', canonical: true });
    assert.equal(cborEnc.ok, true);
    const cborDec = ubde.decode(cborEnc.buffer!, { format: 'cbor' });
    assert.equal(cborDec.ok, true);
    assert.deepEqual(cborDec.ir?.plainValue, cborSample);
    // RFC 8949 golden vector: -1000 => 0x3903e7
    const rfcNeg = ubde.decode(Buffer.from('3903e7', 'hex'), { format: 'cbor' });
    assert.equal(rfcNeg.ok, true);
    assert.equal(rfcNeg.ir?.plainValue, -1000);

    // 1b. MessagePack round-trip
    const mpEnc = ubde.encode(cborSample, { format: 'msgpack' });
    assert.equal(mpEnc.ok, true);
    const mpDec = ubde.decode(mpEnc.buffer!, { format: 'msgpack' });
    assert.equal(mpDec.ok, true);
    assert.deepEqual(mpDec.ir?.plainValue, cborSample);

    // 1c. Protobuf schema-aware (sosc.telemetry.sensor.v1 with zigzag negative sint, float64, bool, bytes)
    const sensorPayload = {
      deviceId: 'env-node-7',
      timestampMs: 1735100123456,
      temperatureC: 21.875,
      batteryPct: 91,
      healthy: true,
      deltaOffset: -42,
      rawReading: { $ubdeBytesHex: '0102fffe' },
    };
    const pbEnc = ubde.encode(sensorPayload, { format: 'protobuf', schemaId: 'sosc.telemetry.sensor.v1' });
    assert.equal(pbEnc.ok, true);
    const pbDec = ubde.decode(pbEnc.buffer!, { format: 'protobuf', schemaId: 'sosc.telemetry.sensor.v1' });
    assert.equal(pbDec.ok, true);
    assert.deepEqual(pbDec.ir?.plainValue, sensorPayload);

    // Protobuf schemaless fallback
    const pbSchemaless = ubde.decode(pbEnc.buffer!, { format: 'protobuf' });
    assert.equal(pbSchemaless.ok, true);
    assert.equal((pbSchemaless.ir?.plainValue as any).field_1, 'env-node-7');

    // 1d. Generic TLV (BE + LE) and BER-TLV
    const tlvData = { tag_1: 'HELLO', tag_2: { $ubdeBytesHex: 'deadbeef' } };
    const tlvEnc = ubde.encode(tlvData, { format: 'tlv', endianness: 'LE', tlvTagBytes: 2, tlvLengthBytes: 2 });
    assert.equal(tlvEnc.ok, true);
    const tlvDec = ubde.decode(tlvEnc.buffer!, { format: 'tlv', endianness: 'LE', tlvTagBytes: 2, tlvLengthBytes: 2 });
    assert.equal(tlvDec.ok, true);
    assert.deepEqual(tlvDec.ir?.plainValue, tlvData);

    const berTlvEnc = ubde.encode({ tag_0x81: 'EMV', tag_0x9F26: { $ubdeBytesHex: 'aabbccdd' } }, { format: 'tlv', tlvBerMode: true });
    assert.equal(berTlvEnc.ok, true);
    const berTlvDec = ubde.decode(berTlvEnc.buffer!, { format: 'tlv', tlvBerMode: true });
    assert.equal(berTlvDec.ok, true);
    assert.equal((berTlvDec.ir?.plainValue as any).tag_0x81, 'EMV');

    // 1e. ASN.1 DER golden vector (SEQUENCE [OID 1.2.840.113549.1.1.1, INT 256, BOOL true])
    const derGolden = Buffer.from('301206092a864886f70d010101020201000101ff', 'hex');
    const derDec = ubde.decode(derGolden, { format: 'asn1_der' });
    assert.equal(derDec.ok, true);
    assert.deepEqual(derDec.ir?.plainValue, [{ $ubdeOid: '1.2.840.113549.1.1.1' }, 256, true]);
    const derReenc = ubde.encode(derDec.ir!, { format: 'asn1_der' });
    assert.equal(derReenc.ok, true);
    assert.equal(derReenc.hex, derGolden.toString('hex'));

    // 1f. IPv4 + UDP & IPv4 + TCP network packet frame (RFC 1071 header checksum)
    const udpPkt = ubde.encode(
      {
        srcIp: '10.0.0.10',
        dstIp: '10.0.0.20',
        ttl: 64,
        protocol: 17,
        l4: { transport: 'udp', srcPort: 4000, dstPort: 4001, payloadUtf8: 'SOSC_PING' },
      },
      { format: 'network_packet' }
    );
    assert.equal(udpPkt.ok, true);
    const udpDec = ubde.decode(udpPkt.buffer!); // auto-detect via IPv4 checksum!
    assert.equal(udpDec.ok, true);
    assert.equal(udpDec.format, 'network_packet');
    assert.equal((udpDec.ir?.plainValue as any).headerChecksumValid, true);
    assert.equal((udpDec.ir?.plainValue as any).l4.payloadUtf8, 'SOSC_PING');

    // Tamper 1 bit in IPv4 header and verify checksum catches it
    const tamperedIp = Buffer.from(udpPkt.buffer!);
    tamperedIp[8] = tamperedIp[8]! ^ 0x01;
    const tamperedDec = ubde.decode(tamperedIp, { format: 'network_packet' });
    assert.equal(tamperedDec.ok, true);
    assert.equal((tamperedDec.ir?.plainValue as any).headerChecksumValid, false);
    assert.ok(tamperedDec.ir!.provenance.warnings.length > 0);

    // 1g. Industrial Modbus RTU (golden CRC-16) & Modbus TCP
    const modbusRtuGolden = Buffer.from('010300000002c40b', 'hex');
    const mbDec = ubde.decode(modbusRtuGolden);
    assert.equal(mbDec.ok, true);
    assert.equal(mbDec.format, 'industrial_modbus');
    assert.equal((mbDec.ir?.plainValue as any).crc16Valid, true);
    const mbTcpEnc = ubde.encode(
      { variant: 'modbus_tcp', transactionId: 42, unitId: 1, functionCode: 3, registers: [100, 200] },
      { format: 'industrial_modbus' }
    );
    assert.equal(mbTcpEnc.ok, true);
    const mbTcpDec = ubde.decode(mbTcpEnc.buffer!);
    assert.equal(mbTcpDec.ok, true);
    assert.deepEqual((mbTcpDec.ir?.plainValue as any).registers, [100, 200]);

    // 1h. UDCA Signed Capability Manifest (JSON + CBOR + Ed25519 verification + tamper check)
    const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
    await platform.initialize();
    try {
      const signedManifest = platform.nodeIdentity.buildSignedManifest({
        displayName: 'UBDE Test Node',
        domain: 'computing',
        supportedTransports: ['tcp', 'http'],
        supportedEncodings: ['json', 'gzip+json'],
        registeredSystemCount: 1,
        registeredCapabilityIds: [],
      });
      const jsonManifestBuf = Buffer.from(JSON.stringify(signedManifest), 'utf8');
      const decManifest = platform.ubde.decode(jsonManifestBuf);
      assert.equal(decManifest.ok, true);
      assert.equal(decManifest.format, 'udca_manifest');
      assert.equal((decManifest.ir?.plainValue as any).signatureVerified, true);

      // Re-encode manifest as canonical CBOR and decode back
      const cborManifest = platform.ubde.encode(signedManifest, { format: 'udca_manifest', canonical: true });
      assert.equal(cborManifest.ok, true);
      const decCborManifest = platform.ubde.decode(cborManifest.buffer!);
      assert.equal(decCborManifest.format, 'udca_manifest');
      assert.equal((decCborManifest.ir?.plainValue as any).signatureVerified, true);

      // Tamper manifest and confirm Ed25519 signature check fails honestly
      const tamperedManifest = structuredClone(signedManifest);
      tamperedManifest.payload.displayName = 'Forged Node';
      const decTampered = platform.ubde.decode(Buffer.from(JSON.stringify(tamperedManifest), 'utf8'), {
        format: 'udca_manifest',
      });
      assert.equal((decTampered.ir?.plainValue as any).signatureVerified, false);
    } finally {
      await platform.close();
    }
  });

  it('2. Translates across multiple formats via Normalized IR and supports runtime custom plugin codecs', async () => {
    const ubde = new UniversalBinaryEngine();
    const original = { sensor: 'lidar-01', rpm: 600, active: true };
    const cbor = ubde.encode(original, { format: 'cbor' }).buffer!;

    const toMsgpack = await ubde.translate({ rawBuffer: cbor, targetFormat: 'msgpack' });
    assert.equal(toMsgpack.status, 'translated');
    assert.equal(toMsgpack.sourceFormat, 'cbor');
    assert.equal(toMsgpack.lossless, true);

    const toProtobuf = await ubde.translate({
      rawBuffer: Buffer.from(toMsgpack.outputHex!, 'hex'),
      sourceFormat: 'msgpack',
      targetFormat: 'protobuf',
    });
    assert.equal(toProtobuf.status, 'translated');

    const toJson = await ubde.translate({
      rawBuffer: Buffer.from(toProtobuf.outputHex!, 'hex'),
      sourceFormat: 'protobuf',
      targetFormat: 'json',
    });
    assert.equal(toJson.status, 'translated');
    const jsonOut = JSON.parse(Buffer.from(toJson.outputHex!, 'hex').toString('utf8'));
    assert.equal(jsonOut.field_1, 'lidar-01');
    assert.equal(jsonOut.field_2, 600);

    // Register a custom plugin codec at runtime (prefixed magic 0x53 0x43 + UTF-8 JSON)
    ubde.registerCodec({
      formatId: 'custom_sc_v1',
      name: 'Custom SC Frame',
      spec: 'Magic 0x5343 + JSON body',
      supportsDecode: true,
      supportsEncode: true,
      detect(buf) {
        if (buf.byteLength >= 4 && buf[0] === 0x53 && buf[1] === 0x43) {
          return { format: 'custom_sc_v1', confidence: 0.98, reason: 'Matched SC magic bytes 0x5343' };
        }
        return null;
      },
      decode(buf) {
        const parsed = JSON.parse(buf.subarray(2).toString('utf8'));
        return { root: { kind: 'string', value: JSON.stringify(parsed) }, plainValue: parsed, lossless: true, warnings: [] };
      },
      encode(input) {
        const raw = (input as any)?.plainValue ?? input;
        return { buffer: Buffer.concat([Buffer.from([0x53, 0x43]), Buffer.from(JSON.stringify(raw), 'utf8')]), warnings: [] };
      },
    });

    const pluginEnc = ubde.encode({ hello: 'plugin' }, { format: 'custom_sc_v1' });
    assert.equal(pluginEnc.ok, true);
    const pluginTx = await ubde.translate({ rawBuffer: pluginEnc.buffer!, targetFormat: 'cbor' });
    assert.equal(pluginTx.status, 'translated');
    assert.equal(pluginTx.sourceFormat, 'custom_sc_v1');
  });

  it('3. Validates EndiannessManager, BitFieldProcessor, and ChecksumValidator / BinaryIntegrityVerifier golden vectors', () => {
    // Endianness
    assert.equal(EndiannessManager.convertUInt16(0x1234, 'BE', 'LE'), 0x3412);
    assert.equal(EndiannessManager.convertUInt32(0x12345678, 'BE', 'LE'), 0x78563412);
    assert.equal(
      EndiannessManager.swapBytes(Buffer.from('01020304', 'hex'), 2).toString('hex'),
      '02010403'
    );
    assert.throws(() => EndiannessManager.swapBytes(Buffer.from('010203', 'hex'), 4), UbdeBoundsError);

    // Bit-field packing & extraction (signed + unsigned)
    const specs = [
      { name: 'version', bitOffset: 0, bitLength: 4 },
      { name: 'flags', bitOffset: 4, bitLength: 3 },
      { name: 'signedDelta', bitOffset: 7, bitLength: 5, signed: true },
      { name: 'channel', bitOffset: 12, bitLength: 4 },
    ];
    const packed = BitFieldProcessor.packFields(2, specs, {
      version: 6,
      flags: 5,
      signedDelta: -7,
      channel: 14,
    });
    const unpacked = BitFieldProcessor.extractFields(packed, specs);
    assert.deepEqual(unpacked, { version: 6, flags: 5, signedDelta: -7, channel: 14 });

    // Golden IEEE CRC-32 ("123456789" === 0xcbf43926)
    const goldenBytes = Buffer.from('123456789', 'ascii');
    assert.equal(ChecksumValidator.crc32(goldenBytes), 0xcbf43926);
    assert.equal(ChecksumValidator.compute('crc32', goldenBytes).hex, 'cbf43926');
    // CRC-16/CCITT-FALSE ("123456789" === 0x29b1)
    assert.equal(ChecksumValidator.crc16Ccitt(goldenBytes), 0x29b1);
    // Adler-32 ("Wikipedia" === 0x11e60398)
    assert.equal(ChecksumValidator.adler32(Buffer.from('Wikipedia', 'ascii')), 0x11e60398);

    // HMAC-SHA256 + Ed25519 verification & tamper detection
    const hmac = BinaryIntegrityVerifier.computeHmacSha256Hex(goldenBytes, 'top-secret');
    assert.equal(BinaryIntegrityVerifier.verifyHmacSha256(goldenBytes, 'top-secret', hmac), true);
    assert.equal(BinaryIntegrityVerifier.verifyHmacSha256(Buffer.from('123456780'), 'top-secret', hmac), false);

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const sigB64 = crypto.sign(null, goldenBytes, privateKey).toString('base64');
    const repGood = BinaryIntegrityVerifier.verify(goldenBytes, { ed25519: { publicKeyPem: pubPem, signatureBase64: sigB64 } });
    assert.equal(repGood.verified, true);
    const repBad = BinaryIntegrityVerifier.verify(Buffer.from('tampered'), { ed25519: { publicKeyPem: pubPem, signatureBase64: sigB64 } });
    assert.equal(repBad.verified, false);
  });

  it('4. Assembles partial & byte-by-byte fragmented streams across all framing modes via StreamingCodecPipeline', () => {
    const ubde = new UniversalBinaryEngine();
    const modes: Array<{ mode: any; extra?: any }> = [
      { mode: 'length_prefix_u16be' },
      { mode: 'length_prefix_u32le' },
      { mode: 'length_prefix_varint' },
      { mode: 'delimiter', extra: { delimiterHex: '0d0a' } },
      { mode: 'hdlc_7e' },
      { mode: 'cobs' },
      { mode: 'fixed_size', extra: { fixedSizeBytes: 12 } },
    ];

    for (const cfg of modes) {
      const framing = { mode: cfg.mode, ...cfg.extra };
      const dis = new FrameDisassembler(framing);
      const asm = new FrameAssembler(framing);

      const p1 = cfg.mode === 'fixed_size' ? Buffer.from('0123456789ab', 'ascii') : Buffer.from([0x7e, 0x00, 0x7d, 0x41, 0x42]);
      const p2 = cfg.mode === 'fixed_size' ? Buffer.from('fedcba987654', 'ascii') : Buffer.from([0x01, 0x02, 0x00, 0x7e]);
      const wire = Buffer.concat([dis.frame(p1), dis.frame(p2)]);

      const collected: Buffer[] = [];
      // Feed strictly 1 byte at a time to verify partial stream reassembly
      for (let i = 0; i < wire.byteLength; i++) {
        const out = asm.push(wire.subarray(i, i + 1));
        collected.push(...out);
      }
      assert.equal(collected.length, 2, `Expected 2 assembled frames for mode ${cfg.mode}`);
      assert.equal(collected[0]!.toString('hex'), p1.toString('hex'), `Frame 1 mismatch for ${cfg.mode}`);
      assert.equal(collected[1]!.toString('hex'), p2.toString('hex'), `Frame 2 mismatch for ${cfg.mode}`);
    }

    // End-to-end StreamingCodecPipeline with CBOR frames
    const stream = ubde.createStreamSession({
      framing: { mode: 'length_prefix_u16be' },
      decodeOptions: { format: 'cbor' },
    });
    const frame1 = ubde.framePayload(ubde.encode({ seq: 1, msg: 'first' }, { format: 'cbor' }).buffer!, {
      mode: 'length_prefix_u16be',
    });
    const frame2 = ubde.framePayload(ubde.encode({ seq: 2, msg: 'second' }, { format: 'cbor' }).buffer!, {
      mode: 'length_prefix_u16be',
    });
    const combined = Buffer.concat([frame1, frame2]);
    // Split mid-frame intentionally
    const partA = ubde.ingestStreamChunk(stream.streamId, combined.subarray(0, 7));
    assert.equal(partA.frames.length, 0);
    assert.equal(partA.snapshot.bufferedBytes, 7);

    const partB = ubde.ingestStreamChunk(stream.streamId, combined.subarray(7));
    assert.equal(partB.frames.length, 2);
    assert.equal(partB.decoded.filter((d) => d.ok).length, 2);
    assert.equal((partB.decoded[0]!.ir?.plainValue as any).seq, 1);
    assert.equal((partB.decoded[1]!.ir?.plainValue as any).seq, 2);
  });

  it('5. Enforces security bounds: rejects truncated, deeply nested, oversized, decompression-bomb, unknown, and executable-command payloads fail-closed', async () => {
    const ubde = new UniversalBinaryEngine({
      limits: {
        maxInputBytes: 2048,
        maxOutputBytes: 2048,
        maxNestingDepth: 8,
        maxStreamBufferBytes: 256,
        maxDecompressionRatio: 10,
      },
    });

    // 5a. Deeply nested CBOR array (20 levels > maxNestingDepth 8)
    const deepCbor = Buffer.concat([Buffer.alloc(20, 0x81), Buffer.from([0x01])]);
    const deepRes = ubde.decode(deepCbor, { format: 'cbor' });
    assert.equal(deepRes.ok, false);
    assert.equal(deepRes.error?.code, 'UBDE_MAX_DEPTH_EXCEEDED');

    // 5b. Oversized input rejected before decode
    const big = Buffer.alloc(4096, 0x41);
    const bigRes = ubde.decode(big, { format: 'json' });
    assert.equal(bigRes.ok, false);
    assert.equal(bigRes.error?.code, 'UBDE_INPUT_TOO_LARGE');

    // 5c. Stream buffer overflow rejected
    const s = ubde.createStreamSession({ framing: { mode: 'delimiter', delimiterHex: '0a' } });
    assert.throws(() => ubde.ingestStreamChunk(s.streamId, Buffer.alloc(300, 0x42)), (err: any) => err?.code === 'UBDE_STREAM_BUFFER_OVERFLOW');

    // 5d. Decompression bomb (highly compressible zeros -> >10x ratio)
    const zeros = Buffer.alloc(128 * 1024, 0);
    const gzipped = zlib.gzipSync(zeros);
    assert.throws(
      () => safeDecompress(gzipped, 'gzip', { maxDecompressionRatio: 10, maxDecompressedBytes: 64 * 1024 }),
      (err: any) => err?.code === 'UBDE_DECOMPRESSION_BOMB'
    );

    // 5e. Integer overflow / varint overflow
    assert.throws(() => new BinaryStreamReader(Buffer.alloc(11, 0x81)).readVarintBigInt(), UbdeBoundsError);
    assert.throws(() => new BinaryStreamWriter().writeUInt16(70_000), UbdeBoundsError);

    // 5f. Unknown binary fails closed on translate & profiles safely via UPF
    const unknownBuf = Buffer.from('deadbeef99f1c37700112233aa55ff10', 'hex');
    const inspected = ubde.inspect(unknownBuf);
    assert.equal(inspected.recognition.isUnknown, true);
    assert.ok(inspected.recognition.unknownProfile);
    const unknownTx = await ubde.translate({ rawBuffer: unknownBuf, targetFormat: 'cbor' });
    assert.equal(unknownTx.status, 'rejected_unknown_source');

    // 5g. Executable ELF64 header inspected safely (no execution) and blocked from command protocol translation
    const elfHeader = Buffer.from('7f454c4602010100000000000000000002003e0001000000', 'hex');
    const elfInspect = ubde.inspect(elfHeader);
    assert.equal(elfInspect.recognition.detectedFormat, 'executable_header');
    assert.equal(elfInspect.recognition.executableHeader?.detectedFormat, 'elf64');
    const elfBlocked = await ubde.translate({ rawBuffer: elfHeader, targetFormat: 'industrial_modbus' });
    assert.equal(elfBlocked.status, 'rejected_validation');
    assert.equal(elfBlocked.error?.code, 'UBDE_EXECUTABLE_TRANSLATION_BLOCKED');
  });

  it('6. Deterministic fuzz test: 250 mutated/truncated payloads across all codecs produce zero uncaught exceptions', () => {
    const ubde = new UniversalBinaryEngine();
    const rng = createDeterministicRng(20261225);
    const formats = ['cbor', 'msgpack', 'protobuf', 'tlv', 'asn1_der', 'json', 'network_packet', 'industrial_modbus', 'udca_manifest'];

    for (let i = 0; i < 250; i++) {
      const len = Math.floor(rng() * 96);
      const buf = Buffer.alloc(len);
      for (let j = 0; j < len; j++) {
        buf[j] = Math.floor(rng() * 256);
      }
      // Must never throw uncaught exceptions
      const rec = ubde.inspect(buf);
      assert.ok(rec.integrity.sha256.length === 64);
      const fmt = formats[i % formats.length]!;
      const dec = ubde.decode(buf, { format: fmt });
      assert.equal(typeof dec.ok, 'boolean');
    }
  });

  it('7. End-to-end loopback TCP transmission + SecurityEngine & URAL enforcement + REST API + restart persistence', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-ubde-e2e-'));
    const receivedTcpPayloads: Buffer[] = [];

    // Spin up a real loopback TCP echo server
    const tcpServer = net.createServer((socket) => {
      socket.on('data', (chunk) => {
        receivedTcpPayloads.push(Buffer.from(chunk));
        socket.write(Buffer.from('ACK_UBDE', 'utf8'));
        socket.end();
      });
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    const tcpPort = (tcpServer.address() as net.AddressInfo).port;

    const platform = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(tempDir, 'store')),
      workspaceRoot: path.join(tempDir, 'ws'),
    });
    await platform.initialize();

    const app = express();
    app.use(express.json());
    const { router, sessionGuard } = createApiRouter(platform, { passcodeOverride: 'UbdeProof!2026' });
    await sessionGuard.hydrate();
    app.use('/api/v1', router);
    const httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    const httpPort = (httpServer.address() as net.AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${httpPort}/api/v1`;

    try {
      // Authenticate operator
      const loginRes = await fetch(`${baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 'UbdeProof!2026' }),
      });
      assert.equal(loginRes.status, 200);
      const { token } = (await loginRes.json()) as { token: string };

      // Connect loopback TCP device via live DeviceSessionConnector
      const connRes = await fetch(`${baseUrl}/devices/connect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          systemId: 'sys.tcp.ubde-target',
          name: 'Loopback TCP Binary Target',
          transportKind: 'tcp_socket',
          endpointUri: `tcp://127.0.0.1:${tcpPort}`,
        }),
      });
      assert.equal(connRes.status, 201);

      const cborInput = platform.ubde.encode({ tag_1: 'CMD_SYNC', tag_2: 'OK' }, { format: 'cbor' }).hex!;

      // 7a. Without SecurityEngine grant -> MUST fail closed (HTTP 403 / rejected_authorization) and send 0 TCP bytes
      const deniedTx = await fetch(`${baseUrl}/ubde/translate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          hex: cborInput,
          sourceFormat: 'cbor',
          targetFormat: 'tlv',
          transmit: true,
          targetSystemId: 'sys.tcp.ubde-target',
          targetOperationId: 'op.socket.exchange_frame',
        }),
      });
      assert.equal(deniedTx.status, 403);
      const deniedBody = (await deniedTx.json()) as any;
      assert.equal(deniedBody.status, 'rejected_authorization');
      assert.equal(receivedTcpPayloads.length, 0);

      // 7b. Grant SecurityEngine permission to ORCHESTRATOR_SYSTEM_ID for op.socket.exchange_frame
      const targetSys = platform.registry.getSystem('sys.tcp.ubde-target')!;
      const exchangeOp = targetSys.contract.operations.find((o) => o.operationId === 'op.socket.exchange_frame')!;
      const permReq = await platform.security.requestPermission({
        subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
        targetSystemId: 'sys.tcp.ubde-target',
        capabilityId: exchangeOp.capabilityId,
        requestedScopes: exchangeOp.requiredPermissions,
        justification: 'Authorized UBDE binary translation & TCP loopback delivery test',
        requestedBy: 'ubde-auditor',
      });
      await platform.security.approvePermissionRequest(
        permReq.requestId,
        'ubde-auditor',
        'Authorized UBDE loopback TCP transmission'
      );

      // 7c. Now translate CBOR -> TLV and transmit over real loopback TCP socket
      const allowedTx = await fetch(`${baseUrl}/ubde/translate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          hex: cborInput,
          sourceFormat: 'cbor',
          targetFormat: 'tlv',
          transmit: true,
          targetSystemId: 'sys.tcp.ubde-target',
          targetOperationId: 'op.socket.exchange_frame',
        }),
      });
      assert.equal(allowedTx.status, 200);
      const allowedBody = (await allowedTx.json()) as any;
      assert.equal(allowedBody.status, 'translated_and_transmitted');
      assert.equal(allowedBody.transmissionResult?.verified, true);
      assert.equal(receivedTcpPayloads.length, 1);
      assert.equal(receivedTcpPayloads[0]!.toString('hex'), allowedBody.outputHex);

      // Verify URAL lease was released after transmission
      const remainingLeases = platform.arbitrator
        .listLeases(false)
        .filter((l) => l.resourceKey === 'ubde:transport:sys.tcp.ubde-target');
      assert.equal(remainingLeases.length, 0);

      // 7d. Register custom schema via REST API and verify persistence across full platform restart
      const schemaRes = await fetch(`${baseUrl}/ubde/schemas`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          schemaId: 'test.persisted.frame.v1',
          name: 'Persisted Frame Schema',
          version: '1.0.0',
          format: 'protobuf',
          endianness: 'LE',
          description: 'Restart persistence proof schema',
          fields: [{ name: 'seq', fieldId: 1, type: 'varint', required: true }],
        }),
      });
      assert.equal(schemaRes.status, 201);
    } finally {
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
      await platform.close();
    }

    // Restart platform from same FileSystemStorageAdapter and verify UBDE state survived
    const restarted = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(tempDir, 'store')),
      workspaceRoot: path.join(tempDir, 'ws'),
    });
    await restarted.initialize();
    try {
      assert.ok(restarted.ubde.schemaRegistry.getSchema('test.persisted.frame.v1'));
      assert.ok(restarted.ubde.listTranslations(10).length >= 2);
      assert.equal(restarted.ubde.listTranslations(10)[0]!.status, 'translated_and_transmitted');
    } finally {
      await restarted.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
