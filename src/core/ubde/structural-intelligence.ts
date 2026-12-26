import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { EndiannessManager } from './primitives.js';
import { Endianness } from './types.js';

// ============================================================================
// STRUCTURAL BINARY INTELLIGENCE & MULTI-METRIC ENTROPY CLASSIFICATION
// ============================================================================

export type StatisticalEntropyClassification =
  | 'structured_data'
  | 'likely_compressed'
  | 'obfuscated_transform'
  | 'high_entropy_unknown'
  | 'random_like_payload'
  | 'cryptographically_generated_unverified';

export interface ByteFrequencyDistribution {
  uniqueByteCount: number;
  minCount: number;
  maxCount: number;
  meanCount: number;
  stdDevCount: number;
  printableAsciiRatio: number;
  nullByteRatio: number;
  topBytes: Array<{ byteHex: string; count: number; ratio: number }>;
}

export interface RepeatedBlockAnalysis {
  blockSize8Total: number;
  blockSize8Repeated: number;
  blockSize16Total: number;
  blockSize16Repeated: number;
  ngram4RepetitionRatio: number;
  hasRepeated16ByteBlocks: boolean;
}

export interface SampleSizeEntropyAssessment {
  byteLength: number;
  adequacy: 'insufficient_for_crypto_claim' | 'marginal_sample_size' | 'adequate_statistical_power';
  expectedUniformEntropyBits: number;
  rawShannonEntropyBits: number;
  millerMadowCorrectedBits: number;
  confidenceInterval95: [number, number];
  normalizedUniformityRatio: number;
  caveat: string;
}

export interface MultiMetricEntropyReport {
  sha256: string;
  byteLength: number;
  shannonEntropyBits: number;
  conditionalEntropyBits: number;
  entropyDropBits: number;
  bitBalanceRatio: number;
  chiSquareStatistic: number;
  chiSquareDegreesOfFreedom: number;
  chiSquareZScore: number;
  chiSquareUniformityBucket: 'highly_non_uniform' | 'moderately_non_uniform' | 'consistent_with_uniform';
  serialCorrelationLag1: number;
  serialCorrelationThreshold95: number;
  serialCorrelationSignificant: boolean;
  deflateRawRatio: number;
  gzipRatio: number;
  byteFrequency: ByteFrequencyDistribution;
  repeatedBlocks: RepeatedBlockAnalysis;
  sampleSizeAssessment: SampleSizeEntropyAssessment;
  classification: StatisticalEntropyClassification;
  confidence: number;
  reasons: string[];
  caveat: string;
}

export interface NumericInterpretationCandidate {
  offset: number;
  length: number;
  type:
    | 'uint8'
    | 'int8'
    | 'uint16'
    | 'int16'
    | 'uint32'
    | 'int32'
    | 'uint64'
    | 'int64'
    | 'float16'
    | 'float32'
    | 'float64'
    | 'varint_uleb128'
    | 'varint_sleb128_zigzag';
  endianness: Endianness;
  value: number | string;
  rawHex: string;
  plausibilityScore: number;
  ieee754Detail?: {
    precision: 'half' | 'single' | 'double';
    sign: 0 | 1;
    exponentBits: number;
    unbiasedExponent: number;
    mantissaHex: string;
    classification: 'normal' | 'subnormal' | 'zero' | 'infinity' | 'nan';
  };
  note: string;
}

export interface EndiannessDetectionResult {
  recommendedEndianness: Endianness | 'ambiguous';
  littleEndianScore: number;
  bigEndianScore: number;
  confidence: number;
  evidence: string[];
}

export interface PaddingAlignmentFinding {
  offset: number;
  length: number;
  alignmentBoundary: 2 | 4 | 8;
  fillByteHex: string;
  note: string;
}

export interface DelimiterHeaderFooterFinding {
  kind: 'header_magic' | 'footer_marker' | 'delimiter';
  offset: number;
  length: number;
  patternHex: string;
  description: string;
}

export interface RepeatingRecordDiscovery {
  strideBytes: number;
  recordCount: number;
  similarityScore: number;
  constantOffsetsWithinRecord: number[];
  confidence: number;
  evidence: string;
}

export interface PackedBitfieldCandidate {
  offset: number;
  length: number;
  rawHex: string;
  activeBitCount: number;
  zeroRuns: number;
  reason: string;
}

export interface StructuralIntelligenceReport {
  byteLength: number;
  sha256: string;
  endianness: EndiannessDetectionResult;
  topNumericInterpretations: NumericInterpretationCandidate[];
  varintCandidates: NumericInterpretationCandidate[];
  bitfieldCandidates: PackedBitfieldCandidate[];
  alignmentAndPadding: {
    inferredWordAlignment: 1 | 2 | 4 | 8;
    findings: PaddingAlignmentFinding[];
  };
  headersFootersDelimiters: DelimiterHeaderFooterFinding[];
  repeatingRecords: RepeatingRecordDiscovery[];
  summary: string;
}

export interface AvalancheMetricReport {
  samplePairCount: number;
  meanBitFlipRatio: number;
  minBitFlipRatio: number;
  maxBitFlipRatio: number;
  localizedChangeRatio: number;
  assessment: 'localized_structured_changes' | 'moderate_diffusion' | 'avalanche_like_diffusion';
  note: string;
}

// ============================================================================
// IEEE 754 DECOMPOSITION HELPERS (Half / Single / Double)
// ============================================================================

export function decomposeIeee754(
  buf: Buffer,
  offset: number,
  precision: 'half' | 'single' | 'double',
  endianness: Endianness
): {
  value: number;
  sign: 0 | 1;
  exponentBits: number;
  unbiasedExponent: number;
  mantissaHex: string;
  classification: 'normal' | 'subnormal' | 'zero' | 'infinity' | 'nan';
  rawHex: string;
} {
  if (precision === 'half') {
    const bits = endianness === 'BE' ? buf.readUInt16BE(offset) : buf.readUInt16LE(offset);
    const sign = ((bits >>> 15) & 1) as 0 | 1;
    const exponentBits = (bits >>> 10) & 0x1f;
    const frac = bits & 0x03ff;
    const value = EndiannessManager.float16BitsToNumber(bits);
    const classification =
      exponentBits === 0
        ? frac === 0
          ? 'zero'
          : 'subnormal'
        : exponentBits === 0x1f
          ? frac === 0
            ? 'infinity'
            : 'nan'
          : 'normal';
    return {
      value,
      sign,
      exponentBits,
      unbiasedExponent: exponentBits === 0 ? -14 : exponentBits - 15,
      mantissaHex: `0x${frac.toString(16).padStart(3, '0')}`,
      classification,
      rawHex: buf.subarray(offset, offset + 2).toString('hex'),
    };
  }

  if (precision === 'single') {
    const bits = endianness === 'BE' ? buf.readUInt32BE(offset) : buf.readUInt32LE(offset);
    const value = endianness === 'BE' ? buf.readFloatBE(offset) : buf.readFloatLE(offset);
    const sign = ((bits >>> 31) & 1) as 0 | 1;
    const exponentBits = (bits >>> 23) & 0xff;
    const frac = bits & 0x7fffff;
    const classification =
      exponentBits === 0
        ? frac === 0
          ? 'zero'
          : 'subnormal'
        : exponentBits === 0xff
          ? frac === 0
            ? 'infinity'
            : 'nan'
          : 'normal';
    return {
      value,
      sign,
      exponentBits,
      unbiasedExponent: exponentBits === 0 ? -126 : exponentBits - 127,
      mantissaHex: `0x${frac.toString(16).padStart(6, '0')}`,
      classification,
      rawHex: buf.subarray(offset, offset + 4).toString('hex'),
    };
  }

  const bits = endianness === 'BE' ? buf.readBigUInt64BE(offset) : buf.readBigUInt64LE(offset);
  const value = endianness === 'BE' ? buf.readDoubleBE(offset) : buf.readDoubleLE(offset);
  const sign = Number((bits >> 63n) & 1n) as 0 | 1;
  const exponentBits = Number((bits >> 52n) & 0x7ffn);
  const frac = bits & 0xfffffffffffffn;
  const classification =
    exponentBits === 0
      ? frac === 0n
        ? 'zero'
        : 'subnormal'
      : exponentBits === 0x7ff
        ? frac === 0n
          ? 'infinity'
          : 'nan'
        : 'normal';
  return {
    value,
    sign,
    exponentBits,
    unbiasedExponent: exponentBits === 0 ? -1022 : exponentBits - 1023,
    mantissaHex: `0x${frac.toString(16).padStart(13, '0')}`,
    classification,
    rawHex: buf.subarray(offset, offset + 8).toString('hex'),
  };
}

function scoreFloatPlausibility(val: number, classification: string, precision: 'half' | 'single' | 'double'): number {
  if (classification === 'nan' || classification === 'infinity' || classification === 'subnormal') return 0.05;
  if (classification === 'zero') return 0.35;
  if (!Number.isFinite(val)) return 0.05;
  const abs = Math.abs(val);
  // Engineering / physical / normalized range [1e-4 .. 1e6]
  if (abs < 1e-6 || abs > 1e9) return 0.12;

  let score = 0.58;
  if (abs >= 0.001 && abs <= 100000) score += 0.14;
  // Check clean binary fraction / decimal cleanliness (e.g., 0.25, 0.5, 24.5, 3.14, 100.0)
  const scaled1000 = Math.round(val * 1000);
  if (Math.abs(val * 1000 - scaled1000) < 1e-4) score += 0.18;
  // Exact power-of-two or simple dyadic fraction (like 0.25 = 2^-2!)
  const log2Val = Math.log2(abs);
  if (Number.isInteger(log2Val) && log2Val >= -10 && log2Val <= 20) score += 0.08;
  if (precision === 'half') score -= 0.05; // half-precision is less common than single/double
  return Number(Math.min(0.98, Math.max(0.05, score)).toFixed(3));
}

function scoreIntegerPlausibility(val: number | bigint, width: number, signed: boolean): number {
  const abs = typeof val === 'bigint' ? (val < 0n ? -val : val) : Math.abs(val);
  if (abs === 0 || abs === 0n) return 0.35;
  if (width === 2) {
    const n = Number(abs);
    if (n <= 4096) return signed ? 0.66 : 0.72;
    if (n <= 65535) return 0.45;
  }
  if (width === 4) {
    const n = Number(abs);
    // Unix epoch timestamp check (2000-01-01 to 2100-01-01)
    if (!signed && n >= 946684800 && n <= 4102444800) return 0.82;
    if (n <= 100000) return signed ? 0.68 : 0.74;
    if (n <= 10000000) return 0.5;
    return 0.28;
  }
  if (width === 8) {
    const b = BigInt(abs);
    // Unix epoch milliseconds (2000..2100)
    if (!signed && b >= 946684800000n && b <= 4102444800000n) return 0.86;
    if (b <= 1000000n) return 0.68;
    return 0.24;
  }
  return 0.4;
}

// ============================================================================
// SAMPLE-SIZE-AWARE MULTI-METRIC ENTROPY & CRYPTOGRAPHIC CLASSIFICATION
// ============================================================================

const POPCOUNT_256 = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  let x = i;
  let c = 0;
  while (x > 0) {
    c += x & 1;
    x >>>= 1;
  }
  POPCOUNT_256[i] = c;
}

export function analyzeStatisticalEntropy(
  buf: Buffer,
  options: { knownStructuredMatch?: boolean; knownCompressedMagic?: boolean; obfuscatedMatch?: boolean } = {}
): MultiMetricEntropyReport {
  const n = buf.byteLength;
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  if (n === 0) {
    return {
      sha256,
      byteLength: 0,
      shannonEntropyBits: 0,
      conditionalEntropyBits: 0,
      entropyDropBits: 0,
      bitBalanceRatio: 0,
      chiSquareStatistic: 0,
      chiSquareDegreesOfFreedom: 255,
      chiSquareZScore: 0,
      chiSquareUniformityBucket: 'highly_non_uniform',
      serialCorrelationLag1: 0,
      serialCorrelationThreshold95: 1,
      serialCorrelationSignificant: false,
      deflateRawRatio: 1,
      gzipRatio: 1,
      byteFrequency: {
        uniqueByteCount: 0,
        minCount: 0,
        maxCount: 0,
        meanCount: 0,
        stdDevCount: 0,
        printableAsciiRatio: 0,
        nullByteRatio: 0,
        topBytes: [],
      },
      repeatedBlocks: {
        blockSize8Total: 0,
        blockSize8Repeated: 0,
        blockSize16Total: 0,
        blockSize16Repeated: 0,
        ngram4RepetitionRatio: 0,
        hasRepeated16ByteBlocks: false,
      },
      sampleSizeAssessment: {
        byteLength: 0,
        adequacy: 'insufficient_for_crypto_claim',
        expectedUniformEntropyBits: 0,
        rawShannonEntropyBits: 0,
        millerMadowCorrectedBits: 0,
        confidenceInterval95: [0, 0],
        normalizedUniformityRatio: 0,
        caveat: 'Empty input contains no statistical information.',
      },
      classification: 'structured_data',
      confidence: 0,
      reasons: ['Empty 0-byte payload.'],
      caveat: 'No bytes available to classify.',
    };
  }

  // 1. Byte-frequency distribution + bit balance
  const counts = new Uint32Array(256);
  let ones = 0;
  let printable = 0;
  let nulls = 0;
  let sumX = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i]!;
    counts[b]!++;
    ones += POPCOUNT_256[b]!;
    sumX += b;
    if (b === 0) nulls++;
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) printable++;
  }

  let shannon = 0;
  let shannonVarTerm = 0;
  let uniqueBytes = 0;
  let minCount = n;
  let maxCount = 0;
  const expectedPerBucket = n / 256;
  let chiSq = 0;
  let sumSqCountDiff = 0;
  const topList: Array<{ byte: number; count: number }> = [];

  for (let b = 0; b < 256; b++) {
    const c = counts[b]!;
    if (c > 0) {
      uniqueBytes++;
      const p = c / n;
      const log2p = Math.log2(p);
      shannon -= p * log2p;
      shannonVarTerm += p * log2p * log2p;
      topList.push({ byte: b, count: c });
    }
    if (c < minCount) minCount = c;
    if (c > maxCount) maxCount = c;
    const diff = c - expectedPerBucket;
    chiSq += (diff * diff) / expectedPerBucket;
    sumSqCountDiff += diff * diff;
  }

  topList.sort((a, b) => b.count - a.count);
  const topBytes = topList.slice(0, 5).map((item) => ({
    byteHex: `0x${item.byte.toString(16).padStart(2, '0')}`,
    count: item.count,
    ratio: Number((item.count / n).toFixed(4)),
  }));

  // Standard error of empirical Shannon entropy (Basharin / plug-in delta method)
  const hVar = Math.max(0, (shannonVarTerm - shannon * shannon) / n);
  const hStdErr = Math.sqrt(hVar);
  // Miller-Madow finite-sample bias correction: H_MM = H_hat + (K - 1) / (2 * N * ln 2)
  const millerMadow = Math.min(8, shannon + Math.max(0, uniqueBytes - 1) / (2 * n * Math.LN2));
  const ciLow = Number(Math.max(0, shannon - 1.96 * hStdErr).toFixed(4));
  const ciHigh = Number(Math.min(8, millerMadow + 1.96 * hStdErr).toFixed(4));

  // Finite-sample expected uniform entropy via occupancy bound
  const expectedOccupied = 256 * (1 - Math.pow(255 / 256, n));
  const expectedUniformEntropyBits = Number(Math.min(8, Math.log2(Math.max(1, expectedOccupied))).toFixed(4));
  const normalizedUniformityRatio = Number((shannon / Math.max(0.01, expectedUniformEntropyBits)).toFixed(4));

  // Wilson-Hilferty / normal z-score approximation for chi-square(df=255)
  const df = 255;
  const chiZ = (chiSq - df) / Math.sqrt(2 * df);
  const chiBucket: MultiMetricEntropyReport['chiSquareUniformityBucket'] =
    Math.abs(chiZ) <= 2.5
      ? 'consistent_with_uniform'
      : Math.abs(chiZ) <= 6.0
        ? 'moderately_non_uniform'
        : 'highly_non_uniform';

  // 2. 1st-order Markov conditional entropy H(X_t | X_{t-1})
  let condEntropy = shannon;
  if (n >= 4) {
    const bigramCounts = new Map<number, number>();
    const prevCounts = new Uint32Array(256);
    const totalBigrams = n - 1;
    for (let i = 0; i < totalBigrams; i++) {
      const a = buf[i]!;
      const b = buf[i + 1]!;
      prevCounts[a]!++;
      const key = (a << 8) | b;
      bigramCounts.set(key, (bigramCounts.get(key) ?? 0) + 1);
    }
    let hCond = 0;
    for (const [key, count] of bigramCounts.entries()) {
      const prev = key >>> 8;
      const pJoint = count / totalBigrams;
      const pCond = count / prevCounts[prev]!;
      hCond -= pJoint * Math.log2(pCond);
    }
    condEntropy = hCond;
  }
  const entropyDropBits = Number(Math.max(0, shannon - condEntropy).toFixed(4));

  // 3. Lag-1 Serial Correlation r_1
  let serialCorr = 0;
  if (n >= 4) {
    const mean = sumX / n;
    let num = 0;
    let denA = 0;
    let denB = 0;
    for (let i = 0; i < n - 1; i++) {
      const da = buf[i]! - mean;
      const db = buf[i + 1]! - mean;
      num += da * db;
      denA += da * da;
      denB += db * db;
    }
    const den = Math.sqrt(denA * denB);
    serialCorr = den > 1e-12 ? num / den : 0;
  }
  const serialThresh95 = Number((1.96 / Math.sqrt(Math.max(1, n))).toFixed(4));
  const serialSignificant = Math.abs(serialCorr) > serialThresh95;

  // 4. Compression ratios (deflateRaw avoids 18-byte gzip header distortion on short payloads)
  const sampleSlice = n > 16384 ? buf.subarray(0, 16384) : buf;
  const rawDeflated = zlib.deflateRawSync(sampleSlice);
  const gzipped = zlib.gzipSync(sampleSlice);
  const deflateRawRatio = Number((rawDeflated.byteLength / sampleSlice.byteLength).toFixed(4));
  const gzipRatio = Number((gzipped.byteLength / sampleSlice.byteLength).toFixed(4));

  // 5. Repeated-block analysis (8-byte blocks, 16-byte blocks, and 4-byte sliding n-grams)
  const seen8 = new Set<string>();
  let rep8 = 0;
  const total8 = Math.floor(n / 8);
  for (let i = 0; i + 8 <= n; i += 8) {
    const key = buf.subarray(i, i + 8).toString('hex');
    if (seen8.has(key)) rep8++;
    else seen8.add(key);
  }
  const seen16 = new Set<string>();
  let rep16 = 0;
  const total16 = Math.floor(n / 16);
  for (let i = 0; i + 16 <= n; i += 16) {
    const key = buf.subarray(i, i + 16).toString('hex');
    if (seen16.has(key)) rep16++;
    else seen16.add(key);
  }
  let ngram4RepRatio = 0;
  if (n >= 8) {
    const limit = Math.min(n - 3, 2048);
    const seen4 = new Set<number>();
    let rep4 = 0;
    for (let i = 0; i < limit; i++) {
      const k = buf.readUInt32BE(i);
      if (seen4.has(k)) rep4++;
      else seen4.add(k);
    }
    ngram4RepRatio = Number((rep4 / limit).toFixed(4));
  }

  // 6. Sample-size adequacy & honest caveat
  const adequacy: SampleSizeEntropyAssessment['adequacy'] =
    n < 256
      ? 'insufficient_for_crypto_claim'
      : n < 1024
        ? 'marginal_sample_size'
        : 'adequate_statistical_power';

  const sampleSizeCaveat =
    adequacy === 'insufficient_for_crypto_claim'
      ? `Sample size (${n} bytes) is below 256 bytes; empirical Shannon entropy is bounded below ~${expectedUniformEntropyBits} bits/byte by finite-sample occupancy and CANNOT prove cryptographic generation or distinguish compression from randomness.`
      : adequacy === 'marginal_sample_size'
        ? `Sample size (${n} bytes) provides moderate uniformity visibility but remains insufficient to verify cryptographic origin without protocol metadata or key context.`
        : `Sample size (${n} bytes) supports reliable byte-distribution tests, yet statistical uniformity alone still NEVER proves cryptographic encryption or CSPRNG output.`;

  const bitBalanceRatio = Number((ones / (n * 8)).toFixed(4));
  const reasons: string[] = [];

  // 7. Multi-metric classification (strictly NEVER claiming verified encryption from entropy alone!)
  let classification: StatisticalEntropyClassification = 'structured_data';
  let confidence = 0.6;
  let caveat = sampleSizeCaveat;

  // Auto-detect standard compression container magic headers (gzip, zlib, zstd, bzip2, xz, lz4)
  const detectedCompressionMagic =
    (n >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) || // gzip
    (n >= 2 && buf[0] === 0x78 && (buf[1] === 0x01 || buf[1] === 0x5e || buf[1] === 0x9c || buf[1] === 0xda)) || // zlib
    (n >= 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd) || // zstd
    (n >= 3 && buf[0] === 0x42 && buf[1] === 0x5a && buf[2] === 0x68) || // bzip2
    (n >= 6 && buf[0] === 0xfd && buf[1] === 0x37 && buf[2] === 0x7a && buf[3] === 0x58 && buf[4] === 0x5a && buf[5] === 0x00) || // xz
    (n >= 4 && buf[0] === 0x04 && buf[1] === 0x22 && buf[2] === 0x4d && buf[3] === 0x18); // lz4

  if (options.knownCompressedMagic || detectedCompressionMagic) {
    classification = 'likely_compressed';
    confidence = 0.94;
    reasons.push('Matched standard compression header magic/framing.');
    caveat = 'Verified compressed stream header; decompress safely within bounded output limits to inspect inner structure.';
  } else if (options.knownStructuredMatch) {
    classification = 'structured_data';
    confidence = 0.92;
    reasons.push('Matched verified structured binary/text format.');
    caveat = 'Structure confirmed by codec/grammar validation.';
  } else if (options.obfuscatedMatch) {
    classification = 'obfuscated_transform';
    confidence = 0.88;
    reasons.push('Reversible non-cryptographic byte/bit obfuscation recovered.');
    caveat = 'Simple reversible transforms are obfuscation, not cryptographic encryption.';
  } else if (
    (shannon >= 7.2 || normalizedUniformityRatio >= 0.92) &&
    deflateRawRatio >= 0.96
  ) {
    reasons.push(
      `High finite-sample entropy (${shannon.toFixed(3)} / ${expectedUniformEntropyBits.toFixed(3)} expected uniform bits/byte, Miller-Madow=${millerMadow.toFixed(3)}), incompressible (deflateRaw ratio=${deflateRawRatio}).`
    );
    const uniformStats =
      Math.abs(bitBalanceRatio - 0.5) < 0.06 &&
      !serialSignificant &&
      rep16 === 0 &&
      chiBucket !== 'highly_non_uniform';

    if (rep16 > 0) {
      classification = 'high_entropy_unknown';
      confidence = 0.64;
      reasons.push(
        `Detected ${rep16} repeated 16-byte block(s) despite high entropy — consistent with deterministic block structure, ECB-like framing, or repeated compressed chunks.`
      );
      caveat = 'Repeated 16-byte blocks rule out authenticated randomized ciphertext (IND-CPA). Collect more samples to inspect block boundaries.';
    } else if (adequacy === 'insufficient_for_crypto_claim') {
      classification = uniformStats ? 'random_like_payload' : 'high_entropy_unknown';
      confidence = 0.52;
      reasons.push(
        `Sample length (${n} bytes) is too small to separate compressed data, hash digests, and ciphertext; lag-1 serial correlation r1=${serialCorr.toFixed(4)}.`
      );
      caveat = sampleSizeCaveat;
    } else if (uniformStats && n >= 256 && n % 16 === 0 && entropyDropBits < 1.2) {
      classification = 'cryptographically_generated_unverified';
      confidence = 0.58;
      reasons.push(
        `Uniform byte distribution (chi2=${chiSq.toFixed(1)}, z=${chiZ.toFixed(2)}), negligible lag-1 serial correlation (r1=${serialCorr.toFixed(4)}), balanced bits (${bitBalanceRatio}), zero repeated blocks, and 16-byte block alignment.`
      );
      caveat =
        'UNVERIFIED hypothesis only: statistical randomness NEVER proves CSPRNG or cryptographic encryption. Could equally be compressed data without a known header or random padding.';
    } else if (uniformStats) {
      classification = 'random_like_payload';
      confidence = 0.56;
      reasons.push(
        `Uniform distribution (chi2=${chiSq.toFixed(1)}, r1=${serialCorr.toFixed(4)}) without recognized compression header.`
      );
      caveat = 'Random-like statistical profile; indistinguishable between unknown compression, ciphertext, and PRNG output without external context.';
    } else {
      classification = 'likely_compressed';
      confidence = 0.6;
      reasons.push(
        `High entropy (${shannon.toFixed(3)} bits/byte) combined with mild statistical non-uniformity (chi2 z=${chiZ.toFixed(2)}, r1=${serialCorr.toFixed(4)}) is characteristic of compressed or tightly bit-packed data.`
      );
      caveat = 'Suspected headerless/proprietary compression or bit-packed stream rather than random ciphertext.';
    }
  } else if (deflateRawRatio < 0.85 || printable / n >= 0.7 || serialSignificant || nulls / n >= 0.1) {
    classification = 'structured_data';
    confidence = 0.72;
    reasons.push(
      `Compressible redundancy (deflateRaw=${deflateRawRatio}), printable ratio ${(printable / n).toFixed(2)}, null ratio ${(nulls / n).toFixed(2)}, serial r1=${serialCorr.toFixed(4)}.`
    );
    caveat = 'Strong structural redundancy indicates a recoverable encoding or record format.';
  } else {
    classification = 'high_entropy_unknown';
    confidence = 0.5;
    reasons.push(
      `Intermediate entropy (${shannon.toFixed(3)} bits/byte) and deflate ratio (${deflateRawRatio}) with no matched codec.`
    );
    caveat = 'Additional samples or framing context are needed to isolate field boundaries.';
  }

  return {
    sha256,
    byteLength: n,
    shannonEntropyBits: Number(shannon.toFixed(4)),
    conditionalEntropyBits: Number(condEntropy.toFixed(4)),
    entropyDropBits,
    bitBalanceRatio,
    chiSquareStatistic: Number(chiSq.toFixed(2)),
    chiSquareDegreesOfFreedom: df,
    chiSquareZScore: Number(chiZ.toFixed(3)),
    chiSquareUniformityBucket: chiBucket,
    serialCorrelationLag1: Number(serialCorr.toFixed(4)),
    serialCorrelationThreshold95: serialThresh95,
    serialCorrelationSignificant: serialSignificant,
    deflateRawRatio,
    gzipRatio,
    byteFrequency: {
      uniqueByteCount: uniqueBytes,
      minCount,
      maxCount,
      meanCount: Number(expectedPerBucket.toFixed(3)),
      stdDevCount: Number(Math.sqrt(sumSqCountDiff / 256).toFixed(3)),
      printableAsciiRatio: Number((printable / n).toFixed(4)),
      nullByteRatio: Number((nulls / n).toFixed(4)),
      topBytes,
    },
    repeatedBlocks: {
      blockSize8Total: total8,
      blockSize8Repeated: rep8,
      blockSize16Total: total16,
      blockSize16Repeated: rep16,
      ngram4RepetitionRatio: ngram4RepRatio,
      hasRepeated16ByteBlocks: rep16 > 0,
    },
    sampleSizeAssessment: {
      byteLength: n,
      adequacy,
      expectedUniformEntropyBits,
      rawShannonEntropyBits: Number(shannon.toFixed(4)),
      millerMadowCorrectedBits: Number(millerMadow.toFixed(4)),
      confidenceInterval95: [ciLow, ciHigh],
      normalizedUniformityRatio,
      caveat: sampleSizeCaveat,
    },
    classification,
    confidence,
    reasons,
    caveat,
  };
}

/**
 * Computes bit-level avalanche / diffusion metrics across a corpus of samples.
 * Structured telemetry frames change only a small localized subset of bits;
 * encrypted/hashed payloads exhibit ~50% uniform bit-flip diffusion.
 */
export function computeSampleSetAvalanche(buffers: Buffer[]): AvalancheMetricReport {
  if (buffers.length < 2) {
    return {
      samplePairCount: 0,
      meanBitFlipRatio: 0,
      minBitFlipRatio: 0,
      maxBitFlipRatio: 0,
      localizedChangeRatio: 0,
      assessment: 'localized_structured_changes',
      note: 'At least 2 samples are required to measure bit diffusion / avalanche.',
    };
  }

  let pairs = 0;
  let sumRatio = 0;
  let minR = 1;
  let maxR = 0;
  const maxPairs = Math.min(buffers.length - 1, 20);
  let totalPositions = 0;
  let changedPositions = 0;

  for (let i = 0; i < maxPairs; i++) {
    const a = buffers[i]!;
    const b = buffers[i + 1]!;
    const len = Math.min(a.byteLength, b.byteLength);
    if (len === 0) continue;
    let flippedBits = 0;
    let diffBytes = 0;
    for (let k = 0; k < len; k++) {
      const x = a[k]! ^ b[k]!;
      if (x !== 0) {
        diffBytes++;
        flippedBits += POPCOUNT_256[x]!;
      }
    }
    const r = flippedBits / (len * 8);
    sumRatio += r;
    if (r < minR) minR = r;
    if (r > maxR) maxR = r;
    totalPositions += len;
    changedPositions += diffBytes;
    pairs++;
  }

  const meanR = pairs > 0 ? sumRatio / pairs : 0;
  const localizedRatio = totalPositions > 0 ? changedPositions / totalPositions : 0;
  const assessment: AvalancheMetricReport['assessment'] =
    meanR >= 0.42 && meanR <= 0.58 && localizedRatio >= 0.85
      ? 'avalanche_like_diffusion'
      : meanR >= 0.25
        ? 'moderate_diffusion'
        : 'localized_structured_changes';

  return {
    samplePairCount: pairs,
    meanBitFlipRatio: Number(meanR.toFixed(4)),
    minBitFlipRatio: Number((pairs > 0 ? minR : 0).toFixed(4)),
    maxBitFlipRatio: Number((pairs > 0 ? maxR : 0).toFixed(4)),
    localizedChangeRatio: Number(localizedRatio.toFixed(4)),
    assessment,
    note:
      assessment === 'avalanche_like_diffusion'
        ? `Adjacent samples flip ${(meanR * 100).toFixed(1)}% of bits across ${(localizedRatio * 100).toFixed(1)}% of bytes — consistent with cryptographic avalanche, hash digests, or compressed streams.`
        : assessment === 'localized_structured_changes'
          ? `Changes are localized to ${(localizedRatio * 100).toFixed(1)}% of byte positions (${(meanR * 100).toFixed(1)}% bits) — strong indicator of unencrypted structured protocol fields.`
          : `Moderate diffusion (${(meanR * 100).toFixed(1)}% bit flips across ${(localizedRatio * 100).toFixed(1)}% of bytes).`,
  };
}

// ============================================================================
// STRUCTURAL BINARY INTELLIGENCE ENGINE
// ============================================================================

const KNOWN_HEADERS_FOOTERS: Array<{ bytes: number[]; kind: 'header_magic' | 'footer_marker' | 'delimiter'; desc: string }> = [
  { bytes: [0xaa, 0x55], kind: 'header_magic', desc: 'Common embedded sync preamble 0xAA55' },
  { bytes: [0x55, 0xaa], kind: 'header_magic', desc: 'Common embedded sync preamble 0x55AA' },
  { bytes: [0xeb, 0x90], kind: 'header_magic', desc: 'CCSDS / telemetry sync word 0xEB90' },
  { bytes: [0xfe, 0xfe], kind: 'header_magic', desc: 'Framed preamble 0xFEFE' },
  { bytes: [0x7e], kind: 'delimiter', desc: 'HDLC / PPP / Slip-like flag byte 0x7E' },
  { bytes: [0x0d, 0x0a], kind: 'delimiter', desc: 'CRLF ASCII record delimiter (0x0D0A)' },
  { bytes: [0x02], kind: 'header_magic', desc: 'ASCII STX start-of-text frame marker (0x02)' },
  { bytes: [0x03], kind: 'footer_marker', desc: 'ASCII ETX end-of-text frame marker (0x03)' },
];

export function analyzeStructuralIntelligence(buf: Buffer): StructuralIntelligenceReport {
  const n = buf.byteLength;
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  const topNumericInterpretations: NumericInterpretationCandidate[] = [];
  const varintCandidates: NumericInterpretationCandidate[] = [];
  const bitfieldCandidates: PackedBitfieldCandidate[] = [];
  const paddingFindings: PaddingAlignmentFinding[] = [];
  const headersFootersDelimiters: DelimiterHeaderFooterFinding[] = [];
  const repeatingRecords: RepeatingRecordDiscovery[] = [];

  let leScore = 0;
  let beScore = 0;
  const endianEvidence: string[] = [];

  // 1. Multi-width numeric & IEEE 754 scanning (aligned offsets up to 256 bytes)
  const scanLimit = Math.min(n, 256);

  // Special exact whole-buffer / aligned 4-byte & 8-byte & 2-byte numeric interpretation
  for (let off = 0; off < scanLimit; off += 2) {
    // 2-byte float16 + int16/uint16
    if (off + 2 <= scanLimit) {
      for (const end of ['LE', 'BE'] as const) {
        const f16 = decomposeIeee754(buf, off, 'half', end);
        const f16Score = scoreFloatPlausibility(f16.value, f16.classification, 'half');
        const u16 = end === 'BE' ? buf.readUInt16BE(off) : buf.readUInt16LE(off);
        const i16 = end === 'BE' ? buf.readInt16BE(off) : buf.readInt16LE(off);
        const u16Score = scoreIntegerPlausibility(u16, 2, false);

        if (u16 > 0 && u16 <= 255) {
          if (end === 'LE') leScore += 0.4;
          else beScore += 0.4;
        }
        if (f16.classification === 'normal' && f16Score >= 0.7) {
          if (end === 'LE') leScore += 0.3;
          else beScore += 0.3;
        }

        if (off === 0 || n <= 16 || f16Score >= 0.78) {
          if (f16.classification === 'normal' && f16Score >= 0.65) {
            topNumericInterpretations.push({
              offset: off,
              length: 2,
              type: 'float16',
              endianness: end,
              value: Number(f16.value.toPrecision(5)),
              rawHex: f16.rawHex,
              plausibilityScore: f16Score,
              ieee754Detail: {
                precision: 'half',
                sign: f16.sign,
                exponentBits: f16.exponentBits,
                unbiasedExponent: f16.unbiasedExponent,
                mantissaHex: f16.mantissaHex,
                classification: f16.classification,
              },
              note: `IEEE 754 binary16 (${end}) = ${Number(f16.value.toPrecision(5))}`,
            });
          }
          if (off === 0 || n <= 8) {
            topNumericInterpretations.push({
              offset: off,
              length: 2,
              type: 'uint16',
              endianness: end,
              value: u16,
              rawHex: buf.subarray(off, off + 2).toString('hex'),
              plausibilityScore: u16Score,
              note: `Unsigned 16-bit integer (${end}) = ${u16}${i16 < 0 ? ` (signed int16=${i16})` : ''}`,
            });
          }
        }
      }
    }

    // 4-byte float32 + uint32 + int32 (on 4-byte aligned or when n === 4)
    if (off % 4 === 0 && off + 4 <= scanLimit) {
      for (const end of ['LE', 'BE'] as const) {
        const f32 = decomposeIeee754(buf, off, 'single', end);
        const f32Score = scoreFloatPlausibility(f32.value, f32.classification, 'single');
        const u32 = end === 'BE' ? buf.readUInt32BE(off) : buf.readUInt32LE(off);
        const i32 = end === 'BE' ? buf.readInt32BE(off) : buf.readInt32LE(off);
        const u32Score = scoreIntegerPlausibility(u32, 4, false);

        if (f32.classification === 'normal' && f32Score >= 0.72) {
          if (end === 'LE') leScore += f32Score * 1.4;
          else beScore += f32Score * 1.4;
        }
        if (u32 > 0 && u32 <= 65535) {
          if (end === 'LE') leScore += 0.85;
          else beScore += 0.85;
        }
        if (u32 >= 946684800 && u32 <= 4102444800) {
          if (end === 'LE') leScore += 1.1;
          else beScore += 1.1;
        }

        if (f32.classification === 'normal' && (f32Score >= 0.65 || n === 4)) {
          topNumericInterpretations.push({
            offset: off,
            length: 4,
            type: 'float32',
            endianness: end,
            value: Number(f32.value.toPrecision(7)),
            rawHex: f32.rawHex,
            plausibilityScore: f32Score,
            ieee754Detail: {
              precision: 'single',
              sign: f32.sign,
              exponentBits: f32.exponentBits,
              unbiasedExponent: f32.unbiasedExponent,
              mantissaHex: f32.mantissaHex,
              classification: f32.classification,
            },
            note: `IEEE 754 binary32 (${end}) = ${Number(f32.value.toPrecision(7))} (exp=${f32.unbiasedExponent}, mantissa=${f32.mantissaHex})`,
          });
        }

        if (off === 0 || n <= 16 || u32Score >= 0.72) {
          topNumericInterpretations.push({
            offset: off,
            length: 4,
            type: 'uint32',
            endianness: end,
            value: u32,
            rawHex: buf.subarray(off, off + 4).toString('hex'),
            plausibilityScore: u32Score,
            note:
              u32 >= 946684800 && u32 <= 4102444800
                ? `Unsigned 32-bit integer (${end}) = ${u32} (plausible Unix timestamp ${new Date(u32 * 1000).toISOString()})`
                : `Unsigned 32-bit integer (${end}) = ${u32}${i32 < 0 ? ` (signed int32=${i32})` : ''}`,
          });
        }
      }
    }

    // 8-byte float64 + uint64 + int64 (on 8-byte aligned)
    if (off % 8 === 0 && off + 8 <= scanLimit) {
      for (const end of ['LE', 'BE'] as const) {
        const f64 = decomposeIeee754(buf, off, 'double', end);
        const f64Score = scoreFloatPlausibility(f64.value, f64.classification, 'double');
        const u64 = end === 'BE' ? buf.readBigUInt64BE(off) : buf.readBigUInt64LE(off);
        const u64Score = scoreIntegerPlausibility(u64, 8, false);

        if (f64.classification === 'normal' && f64Score >= 0.72) {
          if (end === 'LE') leScore += f64Score * 1.6;
          else beScore += f64Score * 1.6;
        }
        if (u64 >= 946684800000n && u64 <= 4102444800000n) {
          if (end === 'LE') leScore += 1.3;
          else beScore += 1.3;
        }

        if (f64.classification === 'normal' && (f64Score >= 0.68 || n === 8)) {
          topNumericInterpretations.push({
            offset: off,
            length: 8,
            type: 'float64',
            endianness: end,
            value: Number(f64.value.toPrecision(12)),
            rawHex: f64.rawHex,
            plausibilityScore: f64Score,
            ieee754Detail: {
              precision: 'double',
              sign: f64.sign,
              exponentBits: f64.exponentBits,
              unbiasedExponent: f64.unbiasedExponent,
              mantissaHex: f64.mantissaHex,
              classification: f64.classification,
            },
            note: `IEEE 754 binary64 (${end}) = ${Number(f64.value.toPrecision(12))}`,
          });
        }

        if (off === 0 || n === 8 || u64Score >= 0.72) {
          topNumericInterpretations.push({
            offset: off,
            length: 8,
            type: 'uint64',
            endianness: end,
            value: u64.toString(),
            rawHex: buf.subarray(off, off + 8).toString('hex'),
            plausibilityScore: u64Score,
            note:
              u64 >= 946684800000n && u64 <= 4102444800000n
                ? `Unsigned 64-bit integer (${end}) = ${u64} (plausible Unix epoch ms ${new Date(Number(u64)).toISOString()})`
                : `Unsigned 64-bit integer (${end}) = ${u64}`,
          });
        }
      }
    }
  }

  // 2. Variable-length integer (LEB128 + ZigZag) scan
  let vPos = 0;
  while (vPos < Math.min(n, 64) && varintCandidates.length < 8) {
    const start = vPos;
    let val = 0n;
    let shift = 0n;
    let valid = false;
    while (vPos < n && vPos - start < 10) {
      const b = buf[vPos++]!;
      val |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) {
        valid = true;
        break;
      }
      shift += 7n;
    }
    const len = vPos - start;
    if (valid && len >= 2 && len <= 5) {
      const zigzag = (val >> 1n) ^ -(val & 1n);
      varintCandidates.push({
        offset: start,
        length: len,
        type: 'varint_uleb128',
        endianness: 'LE',
        value: val.toString(),
        rawHex: buf.subarray(start, vPos).toString('hex'),
        plausibilityScore: 0.65,
        note: `Valid ${len}-byte ULEB128 varint = ${val} (ZigZag signed = ${zigzag})`,
      });
    } else if (!valid) {
      vPos = start + 1;
    }
  }

  // 3. Bitfield / packed flag byte detection (low Hamming weight or isolated bit runs)
  for (let i = 0; i < Math.min(n, 64) && bitfieldCandidates.length < 8; i++) {
    const b = buf[i]!;
    const ones = POPCOUNT_256[b]!;
    if (b !== 0 && ones <= 2 && (b < 0x20 || b > 0x7e)) {
      bitfieldCandidates.push({
        offset: i,
        length: 1,
        rawHex: b.toString(16).padStart(2, '0'),
        activeBitCount: ones,
        zeroRuns: 8 - ones,
        reason: `Sparse non-ASCII byte (0b${b.toString(2).padStart(8, '0')}, ${ones} bit(s) set) — candidate status/control bitfield.`,
      });
    }
  }

  // 4. Alignment & null-byte padding analysis
  let i = 0;
  while (i < n && paddingFindings.length < 16) {
    if (buf[i] === 0x00 || buf[i] === 0xff) {
      const fill = buf[i]!;
      let end = i + 1;
      while (end < n && buf[end] === fill) end++;
      const runLen = end - i;
      if (runLen >= 2 && (end % 4 === 0 || end % 8 === 0 || i % 4 === 0)) {
        const boundary: 2 | 4 | 8 = end % 8 === 0 ? 8 : end % 4 === 0 ? 4 : 2;
        paddingFindings.push({
          offset: i,
          length: runLen,
          alignmentBoundary: boundary,
          fillByteHex: `0x${fill.toString(16).padStart(2, '0')}`,
          note: `${runLen}-byte ${fill === 0 ? 'zero' : '0xFF'} run ending at ${boundary}-byte boundary (offset ${end}).`,
        });
      }
      i = end;
    } else {
      i++;
    }
  }
  const inferredWordAlignment: 1 | 2 | 4 | 8 =
    n >= 8 && n % 8 === 0 ? 8 : n >= 4 && n % 4 === 0 ? 4 : n >= 2 && n % 2 === 0 ? 2 : 1;

  // 5. Header, footer & delimiter recognition
  for (const sig of KNOWN_HEADERS_FOOTERS) {
    const mLen = sig.bytes.length;
    if (n < mLen) continue;
    // Check start (header)
    if (sig.kind === 'header_magic' && sig.bytes.every((b, idx) => buf[idx] === b)) {
      headersFootersDelimiters.push({
        kind: 'header_magic',
        offset: 0,
        length: mLen,
        patternHex: Buffer.from(sig.bytes).toString('hex'),
        description: sig.desc,
      });
    }
    // Check end (footer)
    if (sig.kind === 'footer_marker' && sig.bytes.every((b, idx) => buf[n - mLen + idx] === b)) {
      headersFootersDelimiters.push({
        kind: 'footer_marker',
        offset: n - mLen,
        length: mLen,
        patternHex: Buffer.from(sig.bytes).toString('hex'),
        description: sig.desc,
      });
    }
    // Check repeated delimiters
    if (sig.kind === 'delimiter') {
      let hits = 0;
      let firstOff = -1;
      for (let off = 0; off + mLen <= n; off++) {
        if (sig.bytes.every((b, idx) => buf[off + idx] === b)) {
          if (firstOff < 0) firstOff = off;
          hits++;
        }
      }
      if (hits >= 2) {
        headersFootersDelimiters.push({
          kind: 'delimiter',
          offset: firstOff,
          length: mLen,
          patternHex: Buffer.from(sig.bytes).toString('hex'),
          description: `${sig.desc} (${hits} occurrences)`,
        });
      }
    }
  }

  // 6. Repeating structure & record-boundary discovery (fixed-stride autocorrelation)
  if (n >= 8) {
    const maxStride = Math.min(64, Math.floor(n / 2));
    for (let stride = 2; stride <= maxStride; stride++) {
      const recordCount = Math.floor(n / stride);
      if (recordCount < 2) continue;
      // Only consider strides that evenly divide buffer or leave <= 4 trailing checksum bytes
      const remainder = n - recordCount * stride;
      if (remainder !== 0 && remainder !== 2 && remainder !== 4) continue;

      const constantOffsets: number[] = [];
      let totalMatches = 0;
      let totalComparisons = 0;
      for (let col = 0; col < stride; col++) {
        const firstVal = buf[col]!;
        let colConst = true;
        for (let r = 1; r < recordCount; r++) {
          totalComparisons++;
          if (buf[r * stride + col] === firstVal) totalMatches++;
          else colConst = false;
        }
        if (colConst) constantOffsets.push(col);
      }

      const similarity = totalComparisons > 0 ? totalMatches / totalComparisons : 0;
      // Require genuine periodic structure (either >=25% constant header columns or >=40% byte match, and not all-same-byte trivial)
      if (
        constantOffsets.length >= 1 &&
        constantOffsets.length < stride &&
        (similarity >= 0.35 || (constantOffsets.includes(0) && recordCount >= 3))
      ) {
        repeatingRecords.push({
          strideBytes: stride,
          recordCount,
          similarityScore: Number(similarity.toFixed(3)),
          constantOffsetsWithinRecord: constantOffsets,
          confidence: Number(Math.min(0.95, 0.45 + similarity * 0.4 + Math.min(0.15, recordCount * 0.03)).toFixed(3)),
          evidence: `${recordCount} repeating ${stride}-byte records (${remainder ? `+ ${remainder}B trailer` : 'exact fit'}) with constant column(s) at offset(s) [${constantOffsets.join(', ')}].`,
        });
      }
    }
    repeatingRecords.sort((a, b) => b.confidence - a.confidence || b.similarityScore - a.similarityScore);
  }

  // 7. Endianness recommendation
  const scoreDiff = Math.abs(leScore - beScore);
  const totalEndScore = leScore + beScore;
  const recommendedEndianness: Endianness | 'ambiguous' =
    totalEndScore < 0.6 || scoreDiff / Math.max(0.01, totalEndScore) < 0.15
      ? 'ambiguous'
      : leScore > beScore
        ? 'LE'
        : 'BE';
  const endianConf =
    recommendedEndianness === 'ambiguous'
      ? 0.4
      : Number(Math.min(0.94, 0.55 + (scoreDiff / Math.max(1, totalEndScore)) * 0.4).toFixed(3));

  endianEvidence.push(
    `Little-Endian plausibility score=${leScore.toFixed(2)}, Big-Endian plausibility score=${beScore.toFixed(2)}.`
  );
  if (recommendedEndianness === 'ambiguous') {
    endianEvidence.push('Both LE and BE yield plausible interpretations on available bytes; additional samples or schema context required.');
  }

  topNumericInterpretations.sort((a, b) => b.plausibilityScore - a.plausibilityScore);

  const topOne = topNumericInterpretations[0];
  const summary = topOne
    ? `${n}B payload (align=${inferredWordAlignment}B, endian=${recommendedEndianness}). Top numeric candidate: ${topOne.type}${topOne.endianness} at offset ${topOne.offset} = ${topOne.value} (score=${topOne.plausibilityScore}).`
    : `${n}B payload (align=${inferredWordAlignment}B, endian=${recommendedEndianness}).`;

  return {
    byteLength: n,
    sha256,
    endianness: {
      recommendedEndianness,
      littleEndianScore: Number(leScore.toFixed(3)),
      bigEndianScore: Number(beScore.toFixed(3)),
      confidence: endianConf,
      evidence: endianEvidence,
    },
    topNumericInterpretations: topNumericInterpretations.slice(0, 16),
    varintCandidates,
    bitfieldCandidates,
    alignmentAndPadding: {
      inferredWordAlignment,
      findings: paddingFindings,
    },
    headersFootersDelimiters,
    repeatingRecords: repeatingRecords.slice(0, 6),
    summary,
  };
}
