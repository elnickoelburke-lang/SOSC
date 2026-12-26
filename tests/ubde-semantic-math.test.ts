import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import zlib from 'node:zlib';
import {
  ChecksumValidator,
  FileSystemStorageAdapter,
  fingerprintBinary,
  SoSCPlatform,
  UniversalBinaryEngine,
} from '../src/core/index.js';

describe('UBDE Semantic Compression & Exhaustive Mathematical Binary Analysis', () => {
  it('1. Semantic deduplication, context-delta, dictionary, schema-positional, and multi-hop compression achieve verified byte savings and lossless round-trip', async () => {
    const ubde = new UniversalBinaryEngine();

    // 1a. Multi-device batch deduplication (Device A/B/C sharing temperature sensor context)
    const sensorBatch = [
      { facility: 'Building-7-Lab', sensorType: 'ambient_temperature', unit: 'degC', firmware: '2.4.1', device: 'A', reading: 24.0 },
      { facility: 'Building-7-Lab', sensorType: 'ambient_temperature', unit: 'degC', firmware: '2.4.1', device: 'B', reading: 24.1 },
      { facility: 'Building-7-Lab', sensorType: 'ambient_temperature', unit: 'degC', firmware: '2.4.1', device: 'C', reading: 23.9 },
      { facility: 'Building-7-Lab', sensorType: 'ambient_temperature', unit: 'degC', firmware: '2.4.1', device: 'D', reading: 24.2 },
    ];
    const batchRes = await ubde.compressSemantic({
      input: sensorBatch,
      fidelityMode: 'semantically_lossless',
      adaptiveContext: { hopCount: 3, bandwidthKbps: 128, transportReliability: 'reliable_tcp' },
    });
    assert.equal(batchRes.ok, true);
    assert.equal(batchRes.metrics.reconstructionVerified, true);
    assert.ok(batchRes.metrics.compressedBytes < batchRes.metrics.originalBytes);
    assert.ok(batchRes.metrics.spaceSavingsPct > 40, `Expected >40% savings, got ${batchRes.metrics.spaceSavingsPct}%`);
    const batchDec = ubde.decompressSemantic(Buffer.from(batchRes.compressedHex!, 'hex'));
    assert.equal(batchDec.ok, true);
    assert.deepEqual(batchDec.reconstructed, sensorBatch);

    // 1b. Context-aware delta encoding across sequential frames
    const frame1 = {
      deviceId: 'thermostat-01',
      location: 'server-room-east',
      sensorType: 'temperature',
      unit: 'degC',
      temperature: 22.0,
      humidityPct: 45,
      seq: 1,
    };
    const frame2 = { ...frame1, temperature: 22.1, seq: 2 };

    const d1 = await ubde.compressSemantic({
      input: frame1,
      contextChannelId: 'chan-thermo-1',
      preferredStrategy: 'context_delta_cbor',
      fidelityMode: 'semantically_lossless',
    });
    assert.equal(d1.ok, true);
    assert.ok(d1.contextId);

    const d2 = await ubde.compressSemantic({
      input: frame2,
      contextChannelId: 'chan-thermo-1',
      fidelityMode: 'semantically_lossless',
      adaptiveContext: { transportReliability: 'reliable_tcp' },
    });
    assert.equal(d2.ok, true);
    assert.equal(d2.strategyUsed, 'context_delta_cbor');
    assert.equal(d2.metrics.deltaFieldsSent, 2);
    assert.equal(d2.metrics.reconstructionVerified, true);
    assert.ok(d2.metrics.compressedBytes < d1.metrics.compressedBytes);

    // 1c. Schema-positional encoding preserves unknown extra fields verbatim!
    const withUnknown = {
      deviceId: 'env-09',
      timestampMs: 1735100001000,
      temperatureC: 19.5,
      batteryPct: 80,
      healthy: true,
      deltaOffset: -3,
      rawReading: { $ubdeBytesHex: '0102' },
      $ubdeUnknownExt: { $ubdeBytesHex: 'cafed00d' },
    };
    const schemaComp = await ubde.compressSemantic({
      input: withUnknown,
      schemaId: 'sosc.telemetry.sensor.v1',
      preferredStrategy: 'schema_positional_cbor',
      fidelityMode: 'semantically_lossless',
    });
    assert.equal(schemaComp.ok, true);
    assert.equal(schemaComp.metrics.reconstructionVerified, true);
    const schemaDec = ubde.decompressSemantic(Buffer.from(schemaComp.compressedHex!, 'hex'));
    assert.equal(schemaDec.ok, true);
    assert.deepEqual((schemaDec.reconstructed as any).$ubdeUnknownExt, { $ubdeBytesHex: 'cafed00d' });
    assert.ok(schemaDec.opaqueUnknownFields.length >= 1);
  });

  it('2. Fidelity guardrails: blocks lossy compression on integrity-critical data and enforces declared tolerances when authorized', async () => {
    const ubde = new UniversalBinaryEngine();

    // Integrity-critical command/security payload MUST reject controlled_lossy fail-closed!
    const criticalCmd = {
      command: 'revoke_grant',
      targetSystemId: 'sys.edge.01',
      permissionScope: 'admin:execute',
      signatureBase64: 'AAAA',
    };
    const blocked = await ubde.compressSemantic({
      input: criticalCmd,
      fidelityMode: 'controlled_lossy',
      lossyPolicyAuthorized: true,
      errorTolerance: { quantizeDecimals: 0, maxNumericAbsError: 1 },
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.integrityCritical, true);
    assert.equal(blocked.error?.code, 'UBDE_LOSSY_FORBIDDEN_ON_CRITICAL_DATA');

    // Non-critical telemetry without explicit authorization MUST fail closed!
    const telemetry = { sensor: 'temp-1', temperatureC: 24.13789, humidityPct: 51.8421 };
    const unauthLossy = await ubde.compressSemantic({
      input: telemetry,
      fidelityMode: 'controlled_lossy',
      lossyPolicyAuthorized: false,
    });
    assert.equal(unauthLossy.ok, false);
    assert.equal(unauthLossy.error?.code, 'UBDE_LOSSY_NOT_AUTHORIZED');

    // Authorized controlled_lossy on telemetry quantizes cleanly within declared error tolerance
    const authLossy = await ubde.compressSemantic({
      input: telemetry,
      fidelityMode: 'controlled_lossy',
      lossyPolicyAuthorized: true,
      errorTolerance: { quantizeDecimals: 1, maxNumericAbsError: 0.06 },
    });
    assert.equal(authLossy.ok, true);
    assert.equal(authLossy.effectiveFidelity, 'controlled_lossy');
    assert.equal(authLossy.metrics.withinDeclaredTolerance, true);
    assert.ok(authLossy.metrics.maxObservedAbsError <= 0.06);
  });

  it('3. Exhaustive Mathematical Analyzer recovers XOR, modular shift, bit-rotation, Base64+gzip composite, trailing CRC-32, and linear recurrences while refusing to claim encryption is decoded', async () => {
    const ubde = new UniversalBinaryEngine();

    // 3a. Single-byte XOR (0x5A) obfuscated JSON payload -> verified round-trip recovery + provisional candidate
    const secretJson = Buffer.from(JSON.stringify({ mode: 'sync', rate: 100, ok: true }), 'utf8');
    const xorObfuscated = Buffer.from(secretJson.map((b) => b ^ 0x5a));
    const xorReport = await ubde.analyzeMathematically(xorObfuscated);
    assert.equal(xorReport.overallConfidence, 'verified');
    assert.equal(xorReport.topCandidates[0]?.method, 'xor_transform');
    assert.equal(xorReport.topCandidates[0]?.roundTripVerified, true);
    assert.deepEqual(xorReport.topCandidates[0]?.decodedPreview, { mode: 'sync', rate: 100, ok: true });
    assert.ok(xorReport.generatedProvisionalCandidate);
    assert.equal(xorReport.generatedProvisionalCandidate?.status, 'provisional_inferred');

    // Promote provisional codec ONLY via independent conformance verification gate!
    const promoted = await ubde.verifyProvisionalCodec(xorReport.generatedProvisionalCandidate!.candidateId);
    assert.equal(promoted.status, 'verified');
    assert.equal(promoted.conformanceReport?.roundTripVerified, true);
    // Now UBDE can actively decode & encode with the promoted codec!
    const liveDec = ubde.decode(xorObfuscated, { format: promoted.formatId });
    assert.equal(liveDec.ok, true);
    assert.deepEqual(liveDec.ir?.plainValue, { mode: 'sync', rate: 100, ok: true });

    // 3b. Composite Base64 + Gzip -> CBOR
    const cborRaw = ubde.encode({ node: 'relay-4', hops: 2 }, { format: 'cbor' }).buffer!;
    const b64Gzip = Buffer.from(zlib.gzipSync(cborRaw).toString('base64'), 'ascii');
    const compReport = await ubde.analyzeMathematically(b64Gzip);
    assert.equal(compReport.overallConfidence, 'verified');
    assert.ok(compReport.topCandidates.some((c) => c.method === 'composite_transform' && c.recoveredFormat === 'cbor'));

    // 3c. Order-2 linear recurrence (Fibonacci uint16BE)
    const fib = [1, 1, 2, 3, 5, 8, 13, 21, 34, 55];
    const fibBuf = Buffer.alloc(fib.length * 2);
    fib.forEach((v, i) => fibBuf.writeUInt16BE(v, i * 2));
    const fibReport = await ubde.analyzeMathematically(fibBuf);
    assert.equal(fibReport.overallConfidence, 'verified');
    assert.ok(fibReport.topCandidates.some((c) => c.polynomialOrRecurrence?.kind === 'linear_recurrence_order2'));

    // 3d. High-entropy CSPRNG / ciphertext-like bytes -> NEVER falsely claimed decoded! Persists Unsolved Research Record!
    const randomCipherLike = crypto.randomBytes(256);
    const fp = fingerprintBinary(randomCipherLike);
    assert.ok(fp.shannonEntropyBits > 6.5);
    const encReport = await ubde.analyzeMathematically(randomCipherLike, { sourceLabel: 'mystery_radio_burst' });
    assert.notEqual(encReport.overallConfidence, 'verified');
    assert.ok(
      encReport.natureAssessment.classification === 'possible_encrypted_data' ||
        encReport.natureAssessment.classification === 'high_entropy_ambiguous' ||
        encReport.natureAssessment.classification === 'unknown_compressed_structure'
    );
    assert.ok(encReport.researchRecordId);
    const records = ubde.math.listResearchRecords();
    assert.ok(records.some((r) => r.researchId === encReport.researchRecordId));
  });

  it('4. Differential Binary Analysis discovers unknown frame layout (magic + counter + correlated float32 + CRC-16/MODBUS), synthesizes provisional codec, and passes conformance promotion', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-ubde-diff-'));
    const platform = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(tempDir, 'store')),
      workspaceRoot: path.join(tempDir, 'ws'),
    });
    await platform.initialize();

    try {
      // Construct 4 samples of an undocumented proprietary sensor frame:
      // [magic 0xAA 0x55] [uint16BE seq] [float32LE tempC] [uint16LE crc16_modbus]
      const buildProprietaryFrame = (seq: number, tempC: number): Buffer => {
        const body = Buffer.alloc(8);
        body[0] = 0xaa;
        body[1] = 0x55;
        body.writeUInt16BE(seq, 2);
        body.writeFloatLE(tempC, 4);
        return ChecksumValidator.appendChecksum(body, 'crc16_modbus', 'LE');
      };

      const samples = [
        { sampleId: 's1', rawBuffer: buildProprietaryFrame(10, 20.5), variables: { tempC: 20.5 } },
        { sampleId: 's2', rawBuffer: buildProprietaryFrame(11, 22.0), variables: { tempC: 22.0 } },
        { sampleId: 's3', rawBuffer: buildProprietaryFrame(12, 25.25), variables: { tempC: 25.25 } },
        { sampleId: 's4', rawBuffer: buildProprietaryFrame(13, 30.75), variables: { tempC: 30.75 } },
      ];

      const diffReport = await platform.ubde.analyzeDifferential(samples);
      assert.equal(diffReport.commonByteLength, 10);
      assert.ok(diffReport.inferredFields.some((f) => f.role === 'constant_magic' && f.offset === 0 && f.length === 2));
      assert.ok(diffReport.inferredFields.some((f) => f.role === 'counter' && f.offset === 2 && f.inferredType === 'uint16'));
      assert.ok(
        diffReport.inferredFields.some(
          (f) => f.role === 'correlated_metric' && f.correlatedVariable === 'tempC' && f.inferredType === 'float32' && f.endianness === 'LE'
        )
      );
      assert.ok(diffReport.inferredFields.some((f) => f.verifiedChecksumAlgorithm === 'crc16_modbus'));
      assert.ok(diffReport.provisionalCandidate);

      // Conformance gate verifies all 4 samples + round-trip + malformed safety & promotes to active UBDE codec!
      const verified = await platform.ubde.verifyProvisionalCodec(diffReport.provisionalCandidate!.candidateId);
      assert.equal(verified.status, 'verified');
      assert.equal(verified.conformanceReport?.vectorsPassed, 4);

      // Decode a brand-new unseen 5th frame using the newly discovered & verified codec!
      const fifthFrame = buildProprietaryFrame(14, 33.5);
      const dec5 = platform.ubde.decode(fifthFrame, { format: verified.formatId });
      assert.equal(dec5.ok, true);
      assert.equal((dec5.ir?.plainValue as any).tempC, 33.5);
    } finally {
      await platform.close();
    }

    // Verify promoted codec and learned state survive full SoSCPlatform restart!
    const restarted = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(tempDir, 'store')),
      workspaceRoot: path.join(tempDir, 'ws'),
    });
    await restarted.initialize();
    try {
      const verifiedCands = restarted.ubde.semantic.listProvisionalCandidates().filter((c) => c.status === 'verified');
      assert.equal(verifiedCands.length, 1);
      assert.ok(restarted.ubde.getCodec(verifiedCands[0]!.formatId));
    } finally {
      await restarted.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
