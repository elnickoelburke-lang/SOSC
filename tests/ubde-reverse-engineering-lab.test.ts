import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import http from 'node:http';
import express from 'express';
import {
  FileSystemStorageAdapter,
  ORCHESTRATOR_SYSTEM_ID,
  SoSCPlatform,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';
import { OperatorSessionGuard } from '../src/server/auth-middleware.js';
import {
  ChecksumValidator,
  EndiannessManager,
  analyzeStatisticalEntropy,
  analyzeStructuralIntelligence,
  computeSampleSetAvalanche,
  decomposeIeee754,
  parseModbusRtuFrames,
} from '../src/core/ubde/index.js';

/** Deterministic seeded PRNG (Mulberry32) for reproducible property-based & randomized tests */
function createSeededRng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function seededBytes(rng: () => number, length: number): Buffer {
  const buf = Buffer.alloc(length);
  for (let i = 0; i < length; i++) {
    buf[i] = Math.floor(rng() * 256);
  }
  return buf;
}

function appendModbusCrc(body: Buffer): Buffer {
  const crc = ChecksumValidator.crc16Modbus(body);
  const out = Buffer.alloc(body.byteLength + 2);
  body.copy(out, 0);
  out.writeUInt16LE(crc, body.byteLength);
  return out;
}

async function createTempPlatform() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-relab-'));
  const platform = new SoSCPlatform({
    storage: new FileSystemStorageAdapter(path.join(dir, 'store')),
    workspaceRoot: path.join(dir, 'ws'),
  });
  await platform.initialize();
  return { dir, platform };
}

async function httpJson(
  baseUrl: string,
  method: string,
  urlPath: string,
  body?: unknown,
  headers: Record<string, string> = {}
): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = { rawText: text };
  }
  return { status: res.status, json };
}

// ============================================================================
// TEST 1: Structural Binary Intelligence, IEEE 754 (Half/Single/Double),
// Cross-Endian, LEB128/ZigZag Varints, Padding, Headers & Repeating Strides
// ============================================================================
test('Test 1: Structural intelligence decodes 00 00 80 3E as float32LE=0.25, IEEE 754 half/single/double, varints, padding, and repeating strides', () => {
  // 1a. Classic cross-endian ambiguous 4-byte test vector: 00 00 80 3E
  const quarterFloat = Buffer.from('0000803e', 'hex');
  const report = analyzeStructuralIntelligence(quarterFloat);

  const float32Le = report.topNumericInterpretations.find(
    (c) => c.type === 'float32' && c.endianness === 'LE' && c.offset === 0
  );
  assert.ok(float32Le, 'Expected float32 LE candidate at offset 0');
  assert.equal(float32Le.value, 0.25);
  assert.equal(float32Le.ieee754Detail?.precision, 'single');
  assert.equal(float32Le.ieee754Detail?.sign, 0);
  assert.equal(float32Le.ieee754Detail?.unbiasedExponent, -2);
  assert.equal(float32Le.ieee754Detail?.classification, 'normal');

  // Verify competing integer interpretations are also preserved honestly
  const uint32Be = report.topNumericInterpretations.find(
    (c) => c.type === 'uint32' && c.endianness === 'BE' && c.offset === 0
  );
  assert.ok(uint32Be, 'Expected competing uint32 BE candidate');
  assert.equal(uint32Be.value, 0x0000803e);

  // 1b. IEEE 754 Half (float16) exact edge-case round-trips: 0, -0, 0.25, 1.5, -65504, subnormal, Inf, NaN
  const halfVectors: Array<{ bits: number; expected: number | 'nan' | 'neg_zero' }> = [
    { bits: 0x0000, expected: 0 },
    { bits: 0x8000, expected: 'neg_zero' },
    { bits: 0x3400, expected: 0.25 },
    { bits: 0x3e00, expected: 1.5 },
    { bits: 0xfbff, expected: -65504 },
    { bits: 0x0001, expected: Math.pow(2, -24) }, // smallest positive subnormal
    { bits: 0x7c00, expected: Infinity },
    { bits: 0xfc00, expected: -Infinity },
    { bits: 0x7e00, expected: 'nan' },
  ];
  for (const vec of halfVectors) {
    const decoded = EndiannessManager.float16BitsToNumber(vec.bits);
    if (vec.expected === 'nan') {
      assert.ok(Number.isNaN(decoded));
      const reBits = EndiannessManager.numberToFloat16Bits(NaN);
      assert.ok((reBits & 0x7c00) === 0x7c00 && (reBits & 0x03ff) !== 0);
    } else if (vec.expected === 'neg_zero') {
      assert.ok(Object.is(decoded, -0));
      assert.equal(EndiannessManager.numberToFloat16Bits(-0), 0x8000);
    } else {
      assert.equal(decoded, vec.expected);
      assert.equal(EndiannessManager.numberToFloat16Bits(decoded), vec.bits);
    }
  }

  // Verify decomposeIeee754 across all 3 precisions
  const f16Buf = Buffer.alloc(2);
  EndiannessManager.writeFloat16(f16Buf, 1.5, 0, 'BE');
  const d16 = decomposeIeee754(f16Buf, 0, 'half', 'BE');
  assert.equal(d16.value, 1.5);
  assert.equal(d16.classification, 'normal');

  const f64Buf = Buffer.alloc(8);
  f64Buf.writeDoubleBE(Math.PI, 0);
  const d64 = decomposeIeee754(f64Buf, 0, 'double', 'BE');
  assert.equal(d64.value, Math.PI);
  assert.equal(d64.classification, 'normal');

  // 1c. LEB128 & ZigZag varint discovery (300 -> 0xAC 0x02)
  const varintBuf = Buffer.from([0xac, 0x02, 0x96, 0x01]);
  const varintReport = analyzeStructuralIntelligence(varintBuf);
  const uleb = varintReport.varintCandidates.find(
    (c) => c.type === 'varint_uleb128' && c.offset === 0 && String(c.value) === '300'
  );
  assert.ok(uleb, 'Expected ULEB128 value 300 at offset 0');

  // 1d. Padding, header magic, and repeating-record stride discovery (6 x 12-byte records)
  const records: Buffer[] = [];
  for (let i = 0; i < 6; i++) {
    const rec = Buffer.alloc(12);
    rec[0] = 0xaa;
    rec[1] = 0x55;
    rec.writeUInt16BE(i + 1, 2);
    rec.writeFloatLE(21.5 + i * 0.5, 4);
    rec[8] = 0x00;
    rec[9] = 0x00;
    rec[10] = 0x00;
    rec[11] = 0x00;
    records.push(rec);
  }
  const streamBuf = Buffer.concat(records);
  const streamReport = analyzeStructuralIntelligence(streamBuf);
  assert.ok(
    streamReport.repeatingRecords.some((r) => r.strideBytes === 12 && r.recordCount === 6),
    `Expected repeating stride 12 across 6 records, got ${JSON.stringify(streamReport.repeatingRecords)}`
  );
  assert.ok(
    streamReport.alignmentAndPadding.findings.length > 0,
    'Expected alignment/padding detection on zero-padded 4-byte tails'
  );
  assert.ok(
    streamReport.headersFootersDelimiters.some((h) => h.kind === 'header_magic' && h.patternHex === 'aa55'),
    'Expected 0xAA55 header magic detection'
  );
});

// ============================================================================
// TEST 2: Extended Byte-Preserving Codecs & Seeded Property-Based Round-Trips
// ============================================================================
test('Test 2: All extended codecs (hex, binary_bits, base64, base64url, UTF-8/UTF-16LE/BE, IEEE 754) pass property-based round-trip and boundary tests', async () => {
  const { dir, platform } = await createTempPlatform();
  try {
    const rng = createSeededRng(20261225);

    // 2a. Property-based byte-preserving round-trips for hex, binary_bits, base64, base64url
    const textRepresentationCodecs = ['hex', 'binary_bits', 'base64', 'base64url'] as const;
    for (const format of textRepresentationCodecs) {
      for (const size of [0, 1, 2, 3, 7, 16, 63, 128]) {
        const raw = seededBytes(rng, size);
        const encoded = platform.ubde.encode(
          { decodedHex: raw.toString('hex') },
          { format }
        );
        assert.equal(encoded.ok, true);
        assert.ok(encoded.buffer);
        const decoded = platform.ubde.decode(encoded.buffer, { format });
        assert.equal(decoded.ok, true);
        assert.equal(decoded.format, format);
        assert.equal((decoded.ir?.plainValue as Record<string, unknown>).decodedHex, raw.toString('hex'));
        // Re-encode decoded IR back to exact identical wire representation
        const reEncoded = platform.ubde.encode(decoded.ir, { format });
        assert.equal(reEncoded.ok, true);
        assert.ok(reEncoded.buffer);
        assert.equal(reEncoded.buffer.toString('hex'), encoded.buffer.toString('hex'));
      }
    }

    // 2b. Text encoding codec: ASCII, UTF-8, UTF-16LE BOM, UTF-16BE BOM + odd-length UTF-16 boundary rejection
    const textVectors: Array<{ text: string; charset: 'ascii' | 'utf8' | 'utf16le' | 'utf16be'; hasBom: boolean }> = [
      { text: 'SoSC-UBDE-ASCII-01', charset: 'ascii', hasBom: false },
      { text: 'SoSC Telemetry 24.5°C — Δ=+0.2', charset: 'utf8', hasBom: false },
      { text: 'SoSC UTF16LE Beacon 42°C', charset: 'utf16le', hasBom: true },
      { text: 'SoSC UTF16BE Beacon 42°C', charset: 'utf16be', hasBom: true },
    ];
    for (const tv of textVectors) {
      const enc = platform.ubde.encode(tv, { format: 'text_encoding' });
      assert.equal(enc.ok, true);
      assert.ok(enc.buffer);
      const dec = platform.ubde.decode(enc.buffer, { format: 'text_encoding' });
      assert.equal(dec.ok, true);
      const plain = dec.ir?.plainValue as Record<string, unknown>;
      assert.equal(plain.text, tv.text);
      if (tv.hasBom) {
        assert.equal(plain.charset, tv.charset);
        assert.equal(plain.hasBom, true);
      }
    }

    // Boundary check: odd-length UTF-16LE with BOM must fail closed (never silent truncation)
    const malformedUtf16 = Buffer.from([0xff, 0xfe, 0x41, 0x00, 0x42]);
    const badUtf16Res = platform.ubde.decode(malformedUtf16, { format: 'text_encoding' });
    assert.equal(badUtf16Res.ok, false);

    // 2c. IEEE 754 codec: half, single, double in both LE and BE
    const ieeeCases: Array<{ precision: 'half' | 'single' | 'double'; endianness: 'LE' | 'BE'; value: number }> = [
      { precision: 'half', endianness: 'LE', value: 0.25 },
      { precision: 'half', endianness: 'BE', value: -3.5 },
      { precision: 'single', endianness: 'LE', value: 0.25 },
      { precision: 'single', endianness: 'BE', value: 123.75 },
      { precision: 'double', endianness: 'LE', value: -987654.321098765 },
      { precision: 'double', endianness: 'BE', value: Math.SQRT2 },
    ];
    for (const ic of ieeeCases) {
      const enc = platform.ubde.encode(ic, { format: 'ieee754', endianness: ic.endianness });
      assert.equal(enc.ok, true);
      assert.ok(enc.buffer);
      if (ic.precision === 'single' && ic.endianness === 'LE' && ic.value === 0.25) {
        assert.equal(enc.buffer.toString('hex'), '0000803e');
      }
      const dec = platform.ubde.decode(enc.buffer, { format: 'ieee754', endianness: ic.endianness });
      assert.equal(dec.ok, true);
      const plain = dec.ir?.plainValue as Record<string, unknown>;
      assert.equal(plain.precision, ic.precision);
      assert.equal(plain.value, ic.value);
    }

    // Verify all 15 built-in codecs are registered
    assert.ok(platform.ubde.listCodecs().length >= 15);
  } finally {
    await platform.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// TEST 3: Full Modbus RTU Semantic, Multi-Frame, Concatenated, Incomplete Tail,
// Corrupted CRC, Invalid Slave/Quantity & Arbitrary 8-Byte Rejection
// ============================================================================
test('Test 3: Modbus RTU validator handles requests, responses, exceptions, concatenated frames, incomplete tails, invalid CRCs, and rejects arbitrary 8B garbage', () => {
  // 3a. Valid FC 0x03 Read Holding Registers Request (slave 1, addr 0x0000, qty 2 -> 01 03 00 00 00 02 C4 0B)
  const req1 = appendModbusCrc(Buffer.from([0x01, 0x03, 0x00, 0x00, 0x00, 0x02]));
  assert.equal(req1.toString('hex'), '010300000002c40b');

  // 3b. Valid FC 0x03 Response (slave 1, byteCount 4, regs [0x00F0=240, 0x0190=400])
  const resp1 = appendModbusCrc(Buffer.from([0x01, 0x03, 0x04, 0x00, 0xf0, 0x01, 0x90]));

  // 3c. Valid Exception Response (slave 1, FC 0x83, exception code 0x02 Illegal Data Address)
  const exc1 = appendModbusCrc(Buffer.from([0x01, 0x83, 0x02]));

  // Concatenated multi-frame buffer (3 distinct valid frames back-to-back!)
  const concatenated = Buffer.concat([req1, resp1, exc1]);
  const multiResult = parseModbusRtuFrames(concatenated);
  assert.equal(multiResult.frames.length, 3);
  assert.equal(multiResult.validFrameCount, 3);
  assert.equal(multiResult.invalidFrameCount, 0);
  assert.equal(multiResult.concatenatedFramesDetected, true);
  assert.equal(multiResult.incompleteTailDetected, false);
  assert.equal(multiResult.allValid, true);
  assert.equal(multiResult.frames[0].directionHint, 'request');
  assert.equal(multiResult.frames[0].startAddress, 0);
  assert.equal(multiResult.frames[0].quantity, 2);
  assert.equal(multiResult.frames[1].directionHint, 'response');
  assert.deepEqual(multiResult.frames[1].registers, [240, 400]);
  assert.equal(multiResult.frames[2].isException, true);
  assert.equal(multiResult.frames[2].exceptionCode, 2);
  assert.equal(multiResult.frames[2].exceptionName, 'Illegal Data Address');

  // 3d. Concatenated valid frame + incomplete/truncated trailing fragment
  const truncatedTail = Buffer.from([0x02, 0x03, 0x00, 0x10]); // 4 bytes of an 8-byte request
  const withTail = parseModbusRtuFrames(Buffer.concat([req1, truncatedTail]));
  assert.equal(withTail.validFrameCount, 1);
  assert.equal(withTail.incompleteTailDetected, true);
  assert.equal(withTail.incompleteTailHex, '02030010');
  assert.equal(withTail.allValid, false);

  // 3e. Corrupted CRC-16 mutation
  const badCrc = Buffer.from(req1);
  badCrc[badCrc.byteLength - 1] ^= 0xff;
  const badCrcResult = parseModbusRtuFrames(badCrc);
  assert.equal(badCrcResult.validFrameCount, 0);
  assert.equal(badCrcResult.allValid, false);
  assert.equal(badCrcResult.frames[0]?.crc16Valid, false);

  // 3f. Semantically invalid slave address (250 > 247) even with valid CRC
  const badSlave = appendModbusCrc(Buffer.from([250, 0x03, 0x00, 0x00, 0x00, 0x02]));
  const badSlaveResult = parseModbusRtuFrames(badSlave);
  assert.equal(badSlaveResult.validFrameCount, 0);
  assert.equal(badSlaveResult.frames[0]?.addressClass, 'reserved_invalid');
  assert.equal(badSlaveResult.frames[0]?.semanticValid, false);

  // 3g. Semantically invalid quantity (200 > 125 for FC 0x03) even with valid CRC
  const badQty = appendModbusCrc(Buffer.from([0x01, 0x03, 0x00, 0x00, 0x00, 200]));
  const badQtyResult = parseModbusRtuFrames(badQty);
  assert.equal(badQtyResult.validFrameCount, 0);
  assert.equal(badQtyResult.frames[0]?.semanticValid, false);

  // 3h. Arbitrary 8-byte non-Modbus data must NOT be accepted as valid Modbus RTU
  const garbage = Buffer.from('deadbeefcafebabe', 'hex');
  const garbageResult = parseModbusRtuFrames(garbage);
  assert.equal(garbageResult.validFrameCount, 0);
  assert.equal(garbageResult.allValid, false);
});

// ============================================================================
// TEST 4: Advanced Differential Intelligence (8B float64, Unix Timestamps,
// Bit-Level Diffs, Variable-Length Prefix Alignment & Randomized Schema Recovery)
// ============================================================================
test('Test 4: Advanced differential analyzer recovers 8B float64, Unix timestamps, bit-flags, variable-width length prefixes, and randomized binary schemas', async () => {
  const { dir, platform } = await createTempPlatform();
  try {
    // 4a. Fixed-length frame with:
    //   [0..1]  magic 0xFE 0xED
    //   [2]     bit-flags (toggles bits 0 and 2)
    //   [3..6]  uint32BE Unix timestamp (seconds, constant upper bytes!)
    //   [7..14] float64LE sensor value (constant upper exponent bytes!)
    const baseEpoch = 1735000000;
    const fixedSamples = [0, 1, 2, 3, 4].map((i) => {
      const buf = Buffer.alloc(15);
      buf[0] = 0xfe;
      buf[1] = 0xed;
      buf[2] = 0x80 | (i % 2 === 0 ? 0x01 : 0x04);
      buf.writeUInt32BE(baseEpoch + i * 60, 3);
      buf.writeDoubleLE(24.0 + i * 0.25, 7);
      return {
        sampleId: `f_${i}`,
        rawBuffer: buf,
        variables: { temp: 24.0 + i * 0.25 },
      };
    });

    const diffFixed = await platform.ubde.analyzeDifferential(fixedSamples);
    assert.ok(
      (diffFixed.constantBytesAbsorbedIntoMultiByteFields ?? 0) >= 3,
      `Expected constant upper bytes absorbed into 4B/8B fields, got ${diffFixed.constantBytesAbsorbedIntoMultiByteFields}`
    );
    assert.ok(
      diffFixed.inferredFields.some((r) => r.offset === 3 && r.length === 4 && r.role === 'timestamp'),
      `Expected Unix timestamp at offset 3..6, got ${JSON.stringify(diffFixed.inferredFields)}`
    );
    assert.ok(
      diffFixed.inferredFields.some((r) => r.offset === 7 && r.length === 8 && r.inferredType === 'float64'),
      `Expected float64 at offset 7..14, got ${JSON.stringify(diffFixed.inferredFields)}`
    );
    assert.ok(
      diffFixed.bitLevelDiffs?.some(
        (b) => b.offset === 2 && b.toggledBitIndices.includes(0) && b.toggledBitIndices.includes(2)
      ),
      'Expected bit-level diff map detecting bits 0 and 2 at offset 2'
    );
    assert.equal(diffFixed.avalancheAssessment?.assessment, 'localized_structured_changes');

    // 4b. Variable-width length-prefixed frames: [0xA5, 0x5A, payloadLen:uint8, ...payload, 0x0D, 0x0A]
    const payloads = ['TEMP=24', 'TEMP=24.15', 'TEMP=24.2500', 'TEMP=25'];
    const varSamples = payloads.map((p, idx) => {
      const pBuf = Buffer.from(p, 'utf8');
      return {
        sampleId: `v_${idx}`,
        rawBuffer: Buffer.concat([Buffer.from([0xa5, 0x5a, pBuf.byteLength]), pBuf, Buffer.from([0x0d, 0x0a])]),
      };
    });
    const diffVar = await platform.ubde.analyzeDifferential(varSamples);
    assert.equal(diffVar.variableLengthsDetected, true);
    assert.ok(diffVar.crossSampleAlignment, 'Expected cross-sample variable-width alignment metadata');
    assert.equal(diffVar.crossSampleAlignment.commonPrefixBytes, 2);
    assert.equal(diffVar.crossSampleAlignment.commonSuffixBytes, 2);
    assert.equal(diffVar.crossSampleAlignment.detectedLengthPrefixOffset, 2);
    assert.equal(diffVar.crossSampleAlignment.detectedLengthPrefixWidth, 1);

    // 4c. Seeded randomized structural schema generator test
    const rng = createSeededRng(777123);
    const magic0 = 0x40 + Math.floor(rng() * 0x30);
    const magic1 = 0x80 + Math.floor(rng() * 0x30);
    const startSeq = 100 + Math.floor(rng() * 500);
    const baseVal = 10.0 + Math.floor(rng() * 50);
    const randomSchemaSamples = [0, 1, 2, 3, 4].map((i) => {
      const b = Buffer.alloc(10);
      b[0] = magic0;
      b[1] = magic1;
      b.writeUInt16BE(startSeq + i, 2);
      b.writeFloatLE(baseVal + i * 1.25, 4);
      b[8] = 0xee;
      b[9] = 0xff;
      return {
        sampleId: `rand_${i}`,
        rawBuffer: b,
        variables: { reading: baseVal + i * 1.25 },
      };
    });
    const diffRand = await platform.ubde.analyzeDifferential(randomSchemaSamples);
    assert.ok(diffRand.inferredFields.some((r) => r.offset === 2 && r.length === 2));
    assert.ok(diffRand.inferredFields.some((r) => r.offset === 4 && r.length === 4 && r.inferredType === 'float32'));
  } finally {
    await platform.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// TEST 5: Sample-Size-Aware Multi-Metric Entropy & 5-Stage Reverse-Engineering
// Lab Epistemological Categories A through E
// ============================================================================
test('Test 5: Sample-size-aware entropy avoids false crypto claims and 5-Stage Reverse-Engineering Lab classifies categories A through E accurately', async () => {
  const { dir, platform } = await createTempPlatform();
  try {
    // 5a. Small random sample (128B) -> MUST report insufficient_for_crypto_claim and NEVER claim verified CSPRNG
    const smallRand = crypto.randomBytes(128);
    const smallEnt = analyzeStatisticalEntropy(smallRand);
    assert.equal(smallEnt.sampleSizeAssessment.adequacy, 'insufficient_for_crypto_claim');
    assert.ok(smallEnt.sampleSizeAssessment.expectedUniformEntropyBits < 7.0);
    assert.ok(smallEnt.sampleSizeAssessment.millerMadowCorrectedBits >= smallEnt.shannonEntropyBits);
    assert.ok(
      smallEnt.caveat.toLowerCase().includes('never') || smallEnt.caveat.toLowerCase().includes('cannot'),
      'Entropy caveat must explicitly forbid claiming verified cryptographic security'
    );

    // 5b. Repeated 16-byte ECB-like block detection (high entropy locally, but repeated 16B blocks!)
    const blkA = crypto.randomBytes(16);
    const blkB = crypto.randomBytes(16);
    const ecbLike = Buffer.concat([blkA, blkB, blkA, blkB, blkA, blkB, blkA, blkB, blkA, blkB, blkA, blkB, blkA, blkB, blkA, blkB]);
    const ecbEnt = analyzeStatisticalEntropy(ecbLike);
    assert.equal(ecbEnt.repeatedBlocks.hasRepeated16ByteBlocks, true);
    assert.ok(ecbEnt.repeatedBlocks.blockSize16Repeated > 0);

    // 5c. Large gzip payload -> likely_compressed (not falsely called cryptographic)
    const bigText = Buffer.from(
      Array.from({ length: 120 }, (_, i) => `SoSC sensor packet #${i} temp=${20 + (i % 9)}.25 humidity=55% status=OK\n`).join(''),
      'utf8'
    );
    const gz = zlib.gzipSync(bigText);
    const gzEnt = analyzeStatisticalEntropy(gz);
    assert.equal(gzEnt.classification, 'likely_compressed');

    // 5d. Avalanche metric distinguishes structured edits vs high-avalanche random streams
    const randSet = Array.from({ length: 4 }, () => crypto.randomBytes(64));
    const randAvalanche = computeSampleSetAvalanche(randSet);
    assert.equal(randAvalanche.assessment, 'avalanche_like_diffusion');

    // 5e. Lab Category A: Successfully decoded (Modbus RTU)
    const modbusReq = appendModbusCrc(Buffer.from([0x01, 0x03, 0x00, 0x00, 0x00, 0x02]));
    const labA = await platform.ubde.investigateInLab([{ sampleId: 'mb1', rawBuffer: modbusReq }], {
      sourceLabel: 'modbus_rtu_probe',
    });
    assert.equal(labA.stages.length, 5);
    assert.equal(labA.epistemologicalCategory, 'A_successfully_decoded');

    // 5f. Lab Category B: Structurally understood via multi-sample differential layout
    const unknownSensorSamples = [0, 1, 2, 3].map((i) => {
      const b = Buffer.alloc(12);
      b[0] = 0xde;
      b[1] = 0xad;
      b.writeUInt16BE(10 + i, 2);
      b.writeFloatLE(20.5 + i * 0.5, 4);
      b[8] = 0xbe;
      b[9] = 0xef;
      b[10] = 0x01;
      b[11] = 0x02;
      return { sampleId: `unk_${i}`, rawBuffer: b, variables: { temp: 20.5 + i * 0.5 } };
    });
    const labB = await platform.ubde.investigateInLab(unknownSensorSamples, {
      sourceLabel: 'unknown_sensor_frame',
    });
    assert.equal(labB.stages.length, 5);
    assert.equal(labB.epistemologicalCategory, 'B_structurally_understood');

    // 5g. Lab Category C: Partially interpreted (repeating unknown binary records, single capture)
    const recStream = Buffer.concat(
      Array.from({ length: 6 }, (_, i) => {
        const b = Buffer.alloc(12);
        b[0] = 0x77;
        b[1] = 0x88;
        b[2] = i;
        b[3] = 0x10;
        b[4] = 0x20 + i;
        b[5] = 0x30;
        b[6] = 0x40;
        b[7] = 0x50;
        b[8] = 0x00;
        b[9] = 0x00;
        b[10] = 0x99;
        b[11] = 0xaa;
        return b;
      })
    );
    const labC = await platform.ubde.investigateInLab([{ sampleId: 'stride_1', rawBuffer: recStream }], {
      sourceLabel: 'repeating_unknown_records',
    });
    assert.equal(labC.stages.length, 5);
    assert.ok(
      labC.epistemologicalCategory === 'C_partially_interpreted' ||
        labC.epistemologicalCategory === 'B_structurally_understood'
    );

    // 5h. Lab Category D: High-entropy / headerless random payload
    const labD = await platform.ubde.investigateInLab(
      [{ sampleId: 'rand_512', rawBuffer: crypto.randomBytes(512) }],
      { sourceLabel: 'opaque_high_entropy' }
    );
    assert.equal(labD.epistemologicalCategory, 'D_high_entropy_or_compressed_unidentified');
    assert.ok(labD.uncertaintyAndResolutionPlan.whatAdditionalSamplesWouldResolve.length > 0);

    // 5i. Lab Category E: Fundamentally ambiguous single 4-byte sample (00 00 80 3E)
    const labE = await platform.ubde.investigateInLab(
      [{ sampleId: 'ambig_4b', rawBuffer: Buffer.from('0000803e', 'hex') }],
      { sourceLabel: 'ambiguous_4b_vector' }
    );
    assert.equal(labE.epistemologicalCategory, 'E_fundamentally_ambiguous');
    assert.equal(labE.uncertaintyAndResolutionPlan.isAmbiguous, true);
    assert.ok(labE.competingHypotheses.length >= 2, 'Expected multiple competing hypotheses for 00 00 80 3E');
    assert.ok(
      labE.competingHypotheses.some(
        (h) =>
          h.label.includes('float32') &&
          (h.decodedValuePreview === 0.25 ||
            (typeof h.decodedValuePreview === 'object' &&
              h.decodedValuePreview !== null &&
              (h.decodedValuePreview as Record<string, unknown>).value === 0.25))
      ),
      'Expected float32 LE = 0.25 hypothesis among competing hypotheses'
    );
  } finally {
    await platform.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// TEST 6: Shared 5-Layer SRCE & Universal Language/Encoding Registry (ULER)
// Concept Deduplication, Multi-Resolution L1-L4 Lossless Verification,
// Transfer Learning & REST API Endpoints
// ============================================================================
test('Test 6: Shared 5-Layer SRCE deduplicates concepts across protocols & devices, verifies exact Level-4 SHA-256 reconstruction, and exposes REST endpoints', async () => {
  const { dir, platform } = await createTempPlatform();
  let server: http.Server | undefined;
  try {
    // 6a. Platform boot already indexed built-in protocols + USIC device capabilities into platform.srce
    const initialOverview = platform.srce.getOverview();
    assert.ok(initialOverview.entryCount >= 7, `Expected built-in ULER + USIC entries, got ${initialOverview.entryCount}`);
    assert.ok(initialOverview.sharedConceptCount >= 14);
    assert.ok((initialOverview.entriesByDomain.protocol_spec ?? 0) >= 3);

    // 6b. Register two custom protocol specs sharing concepts (BE, CRC-16/MODBUS, IEEE 754)
    const specA = await platform.srce.registerKnowledge({
      entryId: 'test:protocol:telemetry_alpha',
      title: 'Telemetry Alpha Industrial Frame',
      domain: 'protocol_spec',
      sourceRef: 'test_suite',
      tags: ['telemetry', 'industrial', 'crc16'],
      specification: {
        header: '0xAA55',
        endianness: 'BE',
        fields: [
          { name: 'deviceId', type: 'uint16' },
          { name: 'temperature', type: 'float32' },
          { name: 'crc', type: 'crc16_modbus' },
        ],
      },
      hints: {
        endianness: 'BE',
        checksumAlgorithms: ['crc16_modbus'],
        framingMechanisms: ['length_prefixed'],
        extractedFields: [
          { name: 'deviceId', type: 'uint16', endianness: 'BE', offset: 2, length: 2 },
          { name: 'temperature', type: 'float32', endianness: 'BE', offset: 4, length: 4 },
        ],
      },
    });

    const specB = await platform.srce.registerKnowledge({
      entryId: 'test:protocol:telemetry_beta',
      title: 'Telemetry Beta Sensor Variant',
      domain: 'protocol_spec',
      sourceRef: 'test_suite',
      tags: ['telemetry', 'sensor', 'crc16'],
      specification: {
        header: '0xAA56',
        endianness: 'BE',
        fields: [
          { name: 'deviceId', type: 'uint16' },
          { name: 'pressure', type: 'float32' },
          { name: 'crc', type: 'crc16_modbus' },
        ],
      },
      hints: {
        endianness: 'BE',
        checksumAlgorithms: ['crc16_modbus'],
        framingMechanisms: ['length_prefixed'],
        extractedFields: [
          { name: 'deviceId', type: 'uint16', endianness: 'BE', offset: 2, length: 2 },
          { name: 'pressure', type: 'float32', endianness: 'BE', offset: 4, length: 4 },
        ],
      },
    });

    // Verify shared concept deduplication (stored once, referenced by both + Modbus)
    const crcConcept = platform.srce.listConcepts().find((c) => c.conceptId === 'concept:integrity.crc16_modbus');
    assert.ok(crcConcept && crcConcept.referenceCount >= 3, 'Expected CRC-16 concept reused across >=3 protocols');

    // 6c. Multi-Resolution Levels 1..4 retrieval + verified SHA-256 lossless reconstruction
    for (const lvl of [1, 2, 3, 4] as const) {
      const rec = platform.srce.retrieveAtResolution(specA.entryId, lvl);
      assert.equal(rec.resolutionLevel, lvl);
      assert.ok(rec.resolvedConcepts.length > 0);
      if (lvl === 4) {
        assert.equal(rec.verifiedSha256, true);
        const restored = rec.data as Record<string, unknown>;
        assert.equal(restored.header, '0xAA55');
      }
    }

    // 6d. Cross-protocol transfer learning comparison
    const matches = platform.srce.compareAgainstRegistry({
      conceptIds: [
        'concept:endianness.big_endian',
        'concept:integrity.crc16_modbus',
        'concept:datatype.ieee754_floating_point',
      ],
    });
    assert.ok(matches.length >= 2);
    assert.ok(matches.some((m) => m.entryId === specA.entryId || m.entryId === specB.entryId));

    // 6e. Empirical SRCE benchmark: 100% SHA-256 lossless accuracy across all entries
    const bench = platform.srce.benchmarkSrce();
    assert.equal(bench.reconstructionAccuracy.accuracyRatio, 1);
    assert.equal(bench.reconstructionAccuracy.sha256VerifiedExactCount, bench.reconstructionAccuracy.entriesTested);
    assert.ok(bench.storageComparison.srceLevel1IndexBytes < bench.storageComparison.uncompressedRawBytes);

    // 6f. REST API verification for Lab, Modbus RTU, and SRCE routes
    const app = express();
    app.use(express.json());
    const { router, sessionGuard } = createApiRouter(platform, { passcodeOverride: 'srce-lab-test-pass' });
    await sessionGuard.hydrate();
    app.use('/api', router);
    server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const port = (server.address() as net.AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}/api`;

    const loginRes = await httpJson(baseUrl, 'POST', '/auth/login', { password: 'srce-lab-test-pass' });
    assert.equal(loginRes.status, 200);
    const token = loginRes.json.token as string;
    const authHdr = { Authorization: `Bearer ${token}` };

    const labApi = await httpJson(baseUrl, 'POST', '/ubde/lab/investigate', {
      sourceLabel: 'api_test_0000803e',
      samples: [{ sampleId: 's1', hex: '0000803e' }],
    });
    assert.equal(labApi.status, 200);
    assert.equal(labApi.json.epistemologicalCategory, 'E_fundamentally_ambiguous');

    const modbusApi = await httpJson(baseUrl, 'POST', '/ubde/modbus/parse', {
      hex: '010300000002c40b',
    });
    assert.equal(modbusApi.status, 200);
    assert.equal(modbusApi.json.allValid, true);

    const srceOverviewApi = await httpJson(baseUrl, 'GET', '/ubde/srce/overview');
    assert.equal(srceOverviewApi.status, 200);

    const srceBenchApi = await httpJson(baseUrl, 'GET', '/ubde/srce/benchmark');
    assert.equal(srceBenchApi.status, 200);

    const srceL4Api = await httpJson(
      baseUrl,
      'GET',
      `/ubde/srce/retrieve/${encodeURIComponent(specA.entryId)}?level=4`
    );
    assert.equal(srceL4Api.status, 200);
    assert.equal(srceL4Api.json.verifiedSha256, true);

    // Unauthenticated write to /ubde/srce/register must be denied (401)
    const unauthReg = await httpJson(baseUrl, 'POST', '/ubde/srce/register', {
      title: 'Unauthorized Spec',
      domain: 'protocol_spec',
      specification: { test: true },
    });
    assert.equal(unauthReg.status, 401);

    // Authenticated write to /ubde/srce/register succeeds (201)
    const authReg = await httpJson(
      baseUrl,
      'POST',
      '/ubde/srce/register',
      {
        title: 'Authorized Spec',
        domain: 'protocol_spec',
        specification: { test: true, endianness: 'LE' },
      },
      authHdr
    );
    assert.equal(authReg.status, 201);
  } finally {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    await platform.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// TEST 7: Authentication Integrity, Production Override Hardening,
// Revoked Grant Enforcement & Mutation Fuzzing
// ============================================================================
test('Test 7: Production passcodeOverride throws fail-closed, auth integrity holds under wrong/forged/revoked credentials, and mutation fuzzing catches corrupted payloads', async () => {
  const { dir, platform } = await createTempPlatform();
  const prevNodeEnv = process.env.NODE_ENV;
  let apiServer: http.Server | undefined;
  let tcpServer: net.Server | undefined;
  let tcpBytesReceived = 0;

  try {
    // 7a. Security-critical proof: passcodeOverride MUST throw fail-closed in NODE_ENV=production
    process.env.NODE_ENV = 'production';
    assert.throws(
      () => new OperatorSessionGuard({ storage: platform.storage, passcodeOverride: 'illegal-prod-override' }),
      /passcodeOverride cannot be enabled when NODE_ENV=production/
    );
    process.env.NODE_ENV = prevNodeEnv;

    // 7b. Real production-style claim flow (NO passcodeOverride, NO SOSC_OPERATOR_PASSCODE)
    const prevEnvPass = process.env.SOSC_OPERATOR_PASSCODE;
    delete process.env.SOSC_OPERATOR_PASSCODE;
    try {
      const app = express();
      app.use(express.json());
      const { router, sessionGuard } = createApiRouter(platform); // NO override!
      await sessionGuard.hydrate();
      assert.equal(sessionGuard.isUsingTestOverride(), false);
      app.use('/api', router);

      apiServer = await new Promise<http.Server>((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
      });
      const apiPort = (apiServer.address() as net.AddressInfo).port;
      const baseUrl = `http://127.0.0.1:${apiPort}/api`;

      // Unclaimed login returns 409
      const preClaimLogin = await httpJson(baseUrl, 'POST', '/auth/login', { password: 'MyStrongOperatorPass#2026' });
      assert.equal(preClaimLogin.status, 409);

      // One-time scrypt claim succeeds (201)
      const claim1 = await httpJson(baseUrl, 'POST', '/auth/claim', { password: 'MyStrongOperatorPass#2026' });
      assert.equal(claim1.status, 201);
      const token1 = claim1.json.token as string;
      assert.ok(token1);

      // Second claim MUST be rejected (409) — cannot hijack operator identity
      const claim2 = await httpJson(baseUrl, 'POST', '/auth/claim', { password: 'AttackerPassword#9999' });
      assert.equal(claim2.status, 409);

      // Wrong password fails (401)
      const wrongPass = await httpJson(baseUrl, 'POST', '/auth/login', { password: 'WrongPassword#0000' });
      assert.equal(wrongPass.status, 401);

      // Forged bearer token fails (401)
      const forgedRes = await httpJson(
        baseUrl,
        'POST',
        '/ubde/srce/register',
        { title: 'Forged', domain: 'protocol_spec', specification: {} },
        { Authorization: 'Bearer forged_token_deadbeef_0000000000000000' }
      );
      assert.equal(forgedRes.status, 401);

      // Logout revokes session -> previously valid token now fails (401)
      const logoutRes = await httpJson(baseUrl, 'POST', '/auth/logout', {}, { Authorization: `Bearer ${token1}` });
      assert.equal(logoutRes.status, 200);
      const postLogoutRes = await httpJson(
        baseUrl,
        'POST',
        '/ubde/srce/register',
        { title: 'PostLogout', domain: 'protocol_spec', specification: {} },
        { Authorization: `Bearer ${token1}` }
      );
      assert.equal(postLogoutRes.status, 401);

      // Re-login with real claimed password succeeds
      const realLogin = await httpJson(baseUrl, 'POST', '/auth/login', { password: 'MyStrongOperatorPass#2026' });
      assert.equal(realLogin.status, 200);
      const validToken = realLogin.json.token as string;

      // 7c. SecurityEngine grant revocation immediately stops UBDE TCP transmission (0 bytes sent)
      tcpServer = net.createServer((sock) => {
        sock.on('data', (chunk) => {
          tcpBytesReceived += chunk.byteLength;
          sock.write(chunk);
        });
      });
      await new Promise<void>((resolve) => tcpServer!.listen(0, '127.0.0.1', () => resolve()));
      const tcpPort = (tcpServer.address() as net.AddressInfo).port;

      const connRes = await httpJson(
        baseUrl,
        'POST',
        '/devices/connect',
        {
          systemId: 'sys.relab.tcp-sink',
          name: 'Reverse-Eng Lab TCP Sink',
          transportKind: 'tcp_socket',
          endpointUri: `tcp://127.0.0.1:${tcpPort}`,
        },
        { Authorization: `Bearer ${validToken}` }
      );
      assert.equal(connRes.status, 201);

      const targetSys = platform.registry.getSystem('sys.relab.tcp-sink')!;
      const exchangeOp = targetSys.contract.operations.find((o) => o.operationId === 'op.socket.exchange_frame')!;
      const permReq = await platform.security.requestPermission({
        subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
        targetSystemId: 'sys.relab.tcp-sink',
        capabilityId: exchangeOp.capabilityId,
        requestedScopes: exchangeOp.requiredPermissions,
        justification: 'Temporary UBDE transmit test grant',
        requestedBy: 'test_admin',
      });
      const approved = await platform.security.approvePermissionRequest(
        permReq.requestId,
        'test_admin',
        'Temporary UBDE transmit test grant'
      );

      // Immediately revoke the grant before attempting transmit
      await platform.security.revokeGrant(approved.grant.grantId, 'test_admin', 'Mid-session security revocation proof');

      const deniedTx = await httpJson(
        baseUrl,
        'POST',
        '/ubde/translate',
        {
          hex: Buffer.from(JSON.stringify({ cmd: 'ping', seq: 1 })).toString('hex'),
          sourceFormat: 'json',
          targetFormat: 'cbor',
          transmit: true,
          targetSystemId: 'sys.relab.tcp-sink',
          targetOperationId: 'op.socket.exchange_frame',
        },
        { Authorization: `Bearer ${validToken}` }
      );
      assert.equal(deniedTx.status, 403);
      assert.equal(tcpBytesReceived, 0, 'Revoked actor must cause zero bytes transmitted on TCP socket');
    } finally {
      if (prevEnvPass !== undefined) process.env.SOSC_OPERATOR_PASSCODE = prevEnvPass;
    }

    // 7d. Mutation fuzzing: flip single bits across valid Modbus RTU frame
    // Must cleanly report invalid integrity — NEVER crash with uncaught exceptions
    const validModbus = appendModbusCrc(Buffer.from([0x01, 0x03, 0x00, 0x00, 0x00, 0x02]));
    for (let byteIdx = 0; byteIdx < validModbus.byteLength; byteIdx++) {
      const mutated = Buffer.from(validModbus);
      mutated[byteIdx] ^= 0x01;
      const res = parseModbusRtuFrames(mutated);
      assert.equal(res.allValid, false, `Single-bit mutation at byte ${byteIdx} must invalidate Modbus RTU CRC`);
    }
  } finally {
    process.env.NODE_ENV = prevNodeEnv;
    if (apiServer) await new Promise<void>((resolve) => apiServer!.close(() => resolve()));
    if (tcpServer) await new Promise<void>((resolve) => tcpServer!.close(() => resolve()));
    await platform.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
});
