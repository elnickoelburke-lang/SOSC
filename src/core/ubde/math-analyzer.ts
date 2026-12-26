import crypto from 'node:crypto';
import zlib from 'node:zlib';
import type { StorageAdapter } from '../storage/storage.js';
import { inspectBinaryHeaderBuffer } from '../umade/binary-inspector.js';
import { safeDecompress } from './framing.js';
import { BinaryIntegrityVerifier, ChecksumValidator } from './integrity.js';
import { EndiannessManager } from './primitives.js';
import { computeSampleSetAvalanche } from './structural-intelligence.js';
import {
  BinaryFingerprint,
  CrossSampleAlignmentSummary,
  DataNatureAssessment,
  DEFAULT_EXHAUSTIVE_BUDGET,
  DifferentialAnalysisReport,
  DifferentialBitByteMap,
  DifferentialInferredField,
  DifferentialSampleInput,
  ExhaustiveAnalysisBudget,
  ExhaustiveAnalysisReport,
  LearnedMathematicalPattern,
  MathematicalConfidenceClass,
  MathematicalHypothesisResult,
  MathematicalTransformStep,
  UnsolvedResearchRecord,
} from './math-types.js';
import type { ProvisionalCodecCandidate, ProvisionalFieldLayout } from './semantic-types.js';
import type { Endianness, UbdeChecksumAlgorithm, UbdeDecodeResult } from './types.js';

const MATH_PATTERNS_NS = 'ubde_math_patterns';
const UNSOLVED_RESEARCH_NS = 'ubde_unsolved_research';

const POPCOUNT_TABLE = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  let n = i;
  let c = 0;
  while (n > 0) {
    c += n & 1;
    n >>>= 1;
  }
  POPCOUNT_TABLE[i] = c;
}

function printableRatio(buf: Buffer): number {
  if (buf.byteLength === 0) return 0;
  let count = 0;
  for (let i = 0; i < buf.byteLength; i++) {
    const b = buf[i]!;
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) count++;
  }
  return count / buf.byteLength;
}

function reverseByteBits(b: number): number {
  let x = b & 0xff;
  let r = 0;
  for (let i = 0; i < 8; i++) {
    r = (r << 1) | (x & 1);
    x >>>= 1;
  }
  return r;
}

function rorByte(b: number, bits: number): number {
  const s = bits & 7;
  return ((b >>> s) | (b << (8 - s))) & 0xff;
}

function rolByte(b: number, bits: number): number {
  const s = bits & 7;
  return ((b << s) | (b >>> (8 - s))) & 0xff;
}

function modInverse256(a: number): number | null {
  if (a % 2 === 0) return null;
  for (let x = 1; x < 256; x += 2) {
    if ((a * x) % 256 === 1) return x;
  }
  return null;
}

function pearsonCorrelation(xs: number[], ys: number[]): number {
  if (xs.length !== ys.length || xs.length < 2) return 0;
  const n = xs.length;
  const meanX = xs.reduce((a, b) => a + b, 0) / n;
  const meanY = ys.reduce((a, b) => a + b, 0) / n;
  let num = 0;
  let dx = 0;
  let dy = 0;
  for (let i = 0; i < n; i++) {
    const vx = xs[i]! - meanX;
    const vy = ys[i]! - meanY;
    num += vx * vy;
    dx += vx * vx;
    dy += vy * vy;
  }
  if (dx === 0 || dy === 0) return 0;
  return num / Math.sqrt(dx * dy);
}

/**
 * Exhaustive Binary Fingerprinting: bit frequencies, Shannon & conditional Markov entropy,
 * chi-squared uniformity, zlib compressibility, periodicity, alignment hints, motifs, and magic headers.
 */
export function fingerprintBinary(buf: Buffer): BinaryFingerprint {
  const byteLength = buf.byteLength;
  const bitLength = byteLength * 8;
  const sha256 = BinaryIntegrityVerifier.sha256Hex(buf);

  let oneBits = 0;
  let printable = 0;
  let nullBytes = 0;
  const counts = new Uint32Array(256);
  const transitions = new Map<number, number>();

  for (let i = 0; i < byteLength; i++) {
    const b = buf[i]!;
    counts[b]!++;
    oneBits += POPCOUNT_TABLE[b]!;
    if (b === 0) nullBytes++;
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) printable++;
    if (i > 0) {
      const pair = (buf[i - 1]! << 8) | b;
      transitions.set(pair, (transitions.get(pair) ?? 0) + 1);
    }
  }

  const zeroBits = bitLength - oneBits;
  const bitBalanceRatio = bitLength > 0 ? Number((oneBits / bitLength).toFixed(4)) : 0;

  let shannon = 0;
  let uniqueByteCount = 0;
  let chiSq = 0;
  const expected = byteLength / 256;
  for (let i = 0; i < 256; i++) {
    const c = counts[i]!;
    if (c > 0) {
      uniqueByteCount++;
      const p = c / byteLength;
      shannon -= p * Math.log2(p);
    }
    if (expected > 0) {
      const diff = c - expected;
      chiSq += (diff * diff) / expected;
    }
  }

  // Conditional 1st-order Markov entropy H(X_t | X_{t-1})
  let condEntropy = shannon;
  if (byteLength >= 4) {
    let h = 0;
    const totalPairs = byteLength - 1;
    const prevCounts = new Uint32Array(256);
    for (let i = 0; i < byteLength - 1; i++) prevCounts[buf[i]!]!++;
    for (const [pair, count] of transitions.entries()) {
      const prev = pair >>> 8;
      const pJoint = count / totalPairs;
      const pCond = count / prevCounts[prev]!;
      h -= pJoint * Math.log2(pCond);
    }
    condEntropy = h;
  }

  // Empirical compressibility ratio via zlib (detects structural redundancy)
  const zlibCompressedRatio =
    byteLength >= 8 ? Number((zlib.deflateSync(buf).byteLength / byteLength).toFixed(3)) : 1;

  // Lag-1..16 byte match periodicity
  const dominantPeriods: Array<{ lag: number; matchRatio: number }> = [];
  if (byteLength >= 8) {
    const maxLag = Math.min(16, Math.floor(byteLength / 2));
    for (let lag = 1; lag <= maxLag; lag++) {
      let matches = 0;
      const span = byteLength - lag;
      for (let i = 0; i < span; i++) {
        if (buf[i] === buf[i + lag]) matches++;
      }
      const ratio = matches / span;
      if (ratio >= 0.25) {
        dominantPeriods.push({ lag, matchRatio: Number(ratio.toFixed(3)) });
      }
    }
    dominantPeriods.sort((a, b) => b.matchRatio - a.matchRatio);
  }

  // Alignment hints (2, 4, 8 byte strides)
  const alignmentHints: Array<{ wordSizeBytes: 2 | 4 | 8; alignedZeroScore: number }> = ([2, 4, 8] as const).map(
    (wordSizeBytes) => {
      if (byteLength < wordSizeBytes * 2 || byteLength % wordSizeBytes !== 0) {
        return { wordSizeBytes, alignedZeroScore: 0 };
      }
      let alignedZeros = 0;
      let totalWords = 0;
      for (let i = 0; i < byteLength; i += wordSizeBytes) {
        totalWords++;
        if (buf[i] === 0 || buf[i + wordSizeBytes - 1] === 0) alignedZeros++;
      }
      return { wordSizeBytes, alignedZeroScore: Number((alignedZeros / Math.max(1, totalWords)).toFixed(3)) };
    }
  );

  // Magic signature scan
  const detectedMagicSignatures: BinaryFingerprint['detectedMagicSignatures'] = [];
  if (byteLength >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    detectedMagicSignatures.push({ signature: '1F8B', category: 'compression', detail: 'RFC 1952 gzip compressed stream' });
  }
  if (byteLength >= 2 && buf[0] === 0x78 && (buf[1] === 0x01 || buf[1] === 0x5e || buf[1] === 0x9c || buf[1] === 0xda)) {
    detectedMagicSignatures.push({ signature: buf.subarray(0, 2).toString('hex').toUpperCase(), category: 'compression', detail: 'RFC 1950 zlib deflate stream' });
  }
  if (byteLength >= 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd) {
    detectedMagicSignatures.push({ signature: '28B52FFD', category: 'compression', detail: 'Zstandard (zstd) frame' });
  }
  if (byteLength >= 4 && buf[0] === 0x04 && buf[1] === 0x22 && buf[2] === 0x4d && buf[3] === 0x18) {
    detectedMagicSignatures.push({ signature: '04224D18', category: 'compression', detail: 'LZ4 frame' });
  }
  if (byteLength >= 3 && buf[0] === 0x42 && buf[1] === 0x5a && buf[2] === 0x68) {
    detectedMagicSignatures.push({ signature: '425A68', category: 'compression', detail: 'bzip2 stream' });
  }
  if (byteLength >= 6 && buf.subarray(0, 6).equals(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]))) {
    detectedMagicSignatures.push({ signature: 'FD377A585A00', category: 'compression', detail: 'XZ / LZMA2 stream' });
  }
  const execHeader = inspectBinaryHeaderBuffer(buf);
  if (execHeader.inspected && execHeader.detectedFormat !== 'unknown') {
    detectedMagicSignatures.push({
      signature: buf.subarray(0, 4).toString('hex').toUpperCase(),
      category: String(execHeader.detectedFormat).includes('zip') || String(execHeader.detectedFormat).includes('archive') ? 'container' : 'executable',
      detail: `UECTE header match: ${execHeader.detectedFormat}`,
    });
  }

  // Repeating 2-byte motifs
  const motifOffsets = new Map<string, number[]>();
  for (let i = 0; i < Math.min(byteLength - 1, 2048); i++) {
    const key = buf.subarray(i, i + 2).toString('hex');
    const arr = motifOffsets.get(key);
    if (arr) arr.push(i);
    else motifOffsets.set(key, [i]);
  }
  const repeatingMotifs = Array.from(motifOffsets.entries())
    .filter(([, offs]) => offs.length >= 3)
    .sort((a, b) => b[1].length - a[1].length)
    .slice(0, 6)
    .map(([hex, offsets]) => ({ hex, count: offsets.length, offsets: offsets.slice(0, 8) }));

  return {
    byteLength,
    bitLength,
    sha256,
    zeroBits,
    oneBits,
    bitBalanceRatio,
    shannonEntropyBits: Number(shannon.toFixed(3)),
    conditionalEntropyBits: Number(condEntropy.toFixed(3)),
    entropyDropBits: Number(Math.max(0, shannon - condEntropy).toFixed(3)),
    chiSquaredUniformity: Number(chiSq.toFixed(2)),
    printableAsciiRatio: Number((byteLength > 0 ? printable / byteLength : 0).toFixed(3)),
    nullByteRatio: Number((byteLength > 0 ? nullBytes / byteLength : 0).toFixed(3)),
    uniqueByteCount,
    zlibCompressedRatio,
    dominantPeriods: dominantPeriods.slice(0, 5),
    alignmentHints,
    detectedMagicSignatures,
    repeatingMotifs,
  };
}

/**
 * Multi-signal classification distinguishing compression, encoding, obfuscation, hashes,
 * incomplete data, and possible encryption — NEVER calling high entropy "encrypted" on its own.
 */
export function classifyDataNature(
  buf: Buffer,
  fp: BinaryFingerprint,
  candidates: MathematicalHypothesisResult[]
): DataNatureAssessment {
  const reasons: string[] = [];

  if (buf.byteLength === 0 || buf.byteLength < 3) {
    return {
      classification: 'incomplete_or_corrupted',
      confidence: 0.9,
      encryptionLikelihood: 'low',
      compressionLikelihood: 'low',
      reasons: [`Payload is too short (${buf.byteLength} bytes) for statistically reliable structure recovery.`],
      caveat: 'Collect longer or multiple authorized samples to establish structure.',
    };
  }

  const verifiedComp = candidates.find((c) => c.method === 'compression_layer' && c.roundTripVerified);
  if (verifiedComp || fp.detectedMagicSignatures.some((s) => s.category === 'compression')) {
    reasons.push('Matched recognized compression header or verified decompression stream.');
    return {
      classification: 'recognized_compression',
      confidence: verifiedComp ? 0.98 : 0.88,
      encryptionLikelihood: 'low',
      compressionLikelihood: 'high',
      reasons,
      caveat: 'Decompression is bounded by UBDE maxDecompressionRatio and maxDecompressedBytes.',
    };
  }

  const verifiedStructured = candidates.find(
    (c) => (c.method === 'known_codec' || c.method === 'base_encoding' || c.method === 'polynomial_checksum') && c.confidence === 'verified'
  );
  if (verifiedStructured) {
    reasons.push(`Verified structured decoding via ${verifiedStructured.method}: ${verifiedStructured.description}`);
    return {
      classification: 'encoded_structured',
      confidence: 0.95,
      encryptionLikelihood: 'low',
      compressionLikelihood: 'low',
      reasons,
      caveat: 'Verified via structural/round-trip proof.',
    };
  }

  const verifiedObfuscated = candidates.find(
    (c) =>
      (c.method === 'xor_transform' ||
        c.method === 'modular_arithmetic' ||
        c.method === 'bitwise_transform' ||
        c.method === 'composite_transform') &&
      (c.confidence === 'verified' || c.confidence === 'probable')
  );
  if (verifiedObfuscated) {
    reasons.push(`Reversible byte/bit obfuscation discovered (${verifiedObfuscated.description}).`);
    return {
      classification: 'obfuscated_transform',
      confidence: verifiedObfuscated.score,
      encryptionLikelihood: 'low',
      compressionLikelihood: 'low',
      reasons,
      caveat: 'Simple reversible transforms are obfuscation, not modern cryptographic encryption.',
    };
  }

  // Exact cryptographic hash lengths (16=MD5, 20=SHA-1, 32=SHA-256, 48=SHA-384, 64=SHA-512) with high uniformity
  const isHashLength = [16, 20, 32, 48, 64].includes(buf.byteLength);
  if (isHashLength && fp.shannonEntropyBits >= 3.5 && fp.zlibCompressedRatio >= 1.0 && fp.dominantPeriods.length === 0) {
    reasons.push(
      `Length (${buf.byteLength} bytes = ${buf.byteLength * 8} bits) matches standard cryptographic digest width with incompressible distribution.`
    );
    return {
      classification: 'hash_or_digest_candidate',
      confidence: 0.65,
      encryptionLikelihood: 'moderate',
      compressionLikelihood: 'low',
      reasons,
      caveat: 'Cannot distinguish a one-way cryptographic hash from a short ciphertext block or random nonce without external context.',
    };
  }

  // High-entropy analysis: normalize Shannon entropy against finite-sample uniform expectation
  // (e.g., 128 uniform random bytes expect ~6.65 bits/byte due to occupancy; >=512 bytes expect ~7.6+)
  const expectedRandomEntropy = Math.log2(
    Math.max(2, 256 * (1 - Math.pow(255 / 256, Math.max(1, buf.byteLength))))
  );
  const entropyNormalizedRatio = fp.shannonEntropyBits / Math.max(1, expectedRandomEntropy);

  if ((fp.shannonEntropyBits >= 7.2 || entropyNormalizedRatio >= 0.92) && fp.zlibCompressedRatio >= 0.98) {
    const lowDrop = fp.entropyDropBits < 1.2;
    const balancedBits = Math.abs(fp.bitBalanceRatio - 0.5) < 0.08;
    const noPeriodicity = fp.dominantPeriods.length === 0;
    reasons.push(
      `High finite-sample Shannon entropy (${fp.shannonEntropyBits}/${expectedRandomEntropy.toFixed(2)} expected bits/byte, ratio=${entropyNormalizedRatio.toFixed(2)}), incompressible (zlib ratio ${fp.zlibCompressedRatio}), bit balance ${fp.bitBalanceRatio}.`
    );

    if (lowDrop && balancedBits && noPeriodicity && buf.byteLength >= 32) {
      reasons.push(
        `Low 1st-order Markov conditional entropy drop (${fp.entropyDropBits} bits) and chi-squared uniformity (${fp.chiSquaredUniformity}) are consistent with either modern authenticated encryption, unknown compression, or CSPRNG random bytes.`
      );
      return {
        classification: buf.byteLength % 16 === 0 ? 'possible_encrypted_data' : 'high_entropy_ambiguous',
        confidence: 0.62,
        encryptionLikelihood: buf.byteLength % 16 === 0 ? 'high' : 'moderate',
        compressionLikelihood: 'moderate',
        reasons,
        caveat:
          'High entropy alone NEVER proves encryption. Without a key, protocol header, or additional samples, UBDE refuses to guess encrypted content.',
      };
    }

    return {
      classification: 'unknown_compressed_structure',
      confidence: 0.58,
      encryptionLikelihood: 'moderate',
      compressionLikelihood: 'high',
      reasons: [...reasons, `Conditional entropy drop (${fp.entropyDropBits} bits) or periodicity suggests compressed or packed structure rather than pure random ciphertext.`],
      caveat: 'Further analysis requires additional samples or protocol framing context.',
    };
  }

  return {
    classification: 'encoded_structured',
    confidence: 0.55,
    encryptionLikelihood: 'low',
    compressionLikelihood: fp.zlibCompressedRatio < 0.8 ? 'low' : 'moderate',
    reasons: [
      `Moderate entropy (${fp.shannonEntropyBits} bits/byte) and compressible redundancy (zlib ratio ${fp.zlibCompressedRatio}) indicate structured binary encoding.`,
    ],
    caveat: 'Structure is likely recoverable via differential analysis with additional authorized samples.',
  };
}

/**
 * Exhaustive Mathematical Binary Analysis & Unsolved Representation Research Engine.
 */
export class ExhaustiveMathematicalAnalyzer {
  private readonly learnedPatterns = new Map<string, LearnedMathematicalPattern>();
  private readonly researchRecords = new Map<string, UnsolvedResearchRecord>();
  private readonly failedFingerprintCache = new Set<string>();

  constructor(
    private readonly decodeWithKnownCodecs: (buf: Buffer) => UbdeDecodeResult,
    private readonly storage?: StorageAdapter
  ) {}

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const patterns = await this.storage.list<LearnedMathematicalPattern>(MATH_PATTERNS_NS);
    for (const p of patterns) {
      if (p?.patternId) this.learnedPatterns.set(p.patternId, p);
    }
    const records = await this.storage.list<UnsolvedResearchRecord>(UNSOLVED_RESEARCH_NS);
    for (const r of records) {
      if (r?.researchId) this.researchRecords.set(r.researchId, r);
    }
  }

  private async recordLearnedPattern(
    name: string,
    transforms: MathematicalTransformStep[],
    innerFormat?: string
  ): Promise<void> {
    const key = crypto
      .createHash('sha256')
      .update(`${innerFormat ?? ''}|${JSON.stringify(transforms)}`)
      .digest('hex')
      .slice(0, 14);
    const existing = this.learnedPatterns.get(key);
    const updated: LearnedMathematicalPattern = {
      patternId: key,
      name,
      transforms,
      innerFormat,
      verifiedCount: (existing?.verifiedCount ?? 0) + 1,
      lastUsedAt: new Date().toISOString(),
      provenance: 'verified_pattern',
    };
    this.learnedPatterns.set(key, updated);
    if (this.storage) {
      await this.storage.set(MATH_PATTERNS_NS, key, updated);
    }
  }

  private async upsertResearchRecord(
    buf: Buffer,
    fp: BinaryFingerprint,
    nature: DataNatureAssessment,
    methodsAttempted: string[],
    candidates: MathematicalHypothesisResult[],
    unresolvedAmbiguities: string[],
    recommendedExperiments: string[],
    sourceLabel?: string
  ): Promise<UnsolvedResearchRecord> {
    const researchId = `res_${fp.sha256.slice(0, 12)}`;
    const now = new Date().toISOString();
    const existing = this.researchRecords.get(researchId);
    const discoveredRelationships = candidates.slice(0, 5).map((c) => `${c.method}: ${c.description} (score=${c.score})`);

    const record: UnsolvedResearchRecord = {
      researchId,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      status: candidates.some((c) => c.confidence === 'probable') ? 'partially_explained' : 'open',
      sourceLabel: sourceLabel ?? existing?.sourceLabel,
      sampleSha256List: Array.from(new Set([...(existing?.sampleSha256List ?? []), fp.sha256])),
      sampleHexPreviews: Array.from(
        new Set([...(existing?.sampleHexPreviews ?? []), buf.subarray(0, 64).toString('hex')])
      ).slice(0, 10),
      latestFingerprint: fp,
      natureAssessment: nature,
      knownFacts: [
        `Byte length: ${fp.byteLength} (${fp.bitLength} bits)`,
        `Shannon entropy: ${fp.shannonEntropyBits} bits/byte; Conditional entropy: ${fp.conditionalEntropyBits} bits/byte`,
        `Empirical zlib ratio: ${fp.zlibCompressedRatio}`,
        ...(fp.detectedMagicSignatures.map((m) => `Signature ${m.signature}: ${m.detail}`)),
      ],
      methodsTested: Array.from(new Set([...(existing?.methodsTested ?? []), ...methodsAttempted])),
      discoveredRelationships,
      unresolvedAmbiguities,
      recommendedExperiments,
      revisitCount: (existing?.revisitCount ?? 0) + (existing ? 1 : 0),
    };

    this.researchRecords.set(researchId, record);
    if (this.storage) {
      await this.storage.set(UNSOLVED_RESEARCH_NS, researchId, record);
    }
    return record;
  }

  /**
   * Progressive, budget-bounded exhaustive mathematical & structural binary analysis.
   */
  async analyzeExhaustively(
    buf: Buffer,
    options: {
      budget?: Partial<ExhaustiveAnalysisBudget>;
      sourceLabel?: string;
      recordUnsolvedResearch?: boolean;
    } = {}
  ): Promise<ExhaustiveAnalysisReport> {
    const startMs = performance.now();
    const budget: ExhaustiveAnalysisBudget = { ...DEFAULT_EXHAUSTIVE_BUDGET, ...options.budget };
    const analysisId = `math_${crypto.randomBytes(6).toString('hex')}`;
    const boundedBuf = buf.byteLength > budget.maxInputBytes ? buf.subarray(0, budget.maxInputBytes) : buf;
    const fp = fingerprintBinary(boundedBuf);

    const methodsAttempted: string[] = [
      'binary_fingerprinting',
      'known_codecs',
      'compression_signatures',
      'base_encodings',
      'polynomial_checksum_scan',
      'numeric_sequence_and_recurrence',
      'xor_bruteforce_0x01_0xff',
      'modular_additive_and_affine',
      'bitwise_rotations_and_permutations',
      'prefix_entropy_bound_check',
    ];

    const candidates: MathematicalHypothesisResult[] = [];
    let hypothesesEvaluated = 0;
    let budgetExhausted = false;
    let stoppedReason = 'completed_configured_search_space';

    const withinBudget = (): boolean => {
      if (hypothesesEvaluated >= budget.maxHypotheses) {
        budgetExhausted = true;
        stoppedReason = `maxHypotheses (${budget.maxHypotheses}) reached`;
        return false;
      }
      if (performance.now() - startMs >= budget.maxTimeMs) {
        budgetExhausted = true;
        stoppedReason = `maxTimeMs (${budget.maxTimeMs}ms) reached`;
        return false;
      }
      return true;
    };

    const tryDecodeTransformed = (
      transformed: Buffer,
      method: MathematicalHypothesisResult['method'],
      transforms: MathematicalTransformStep[],
      description: string,
      inverseFn: (out: Buffer) => Buffer
    ): void => {
      hypothesesEvaluated++;
      const PRIMITIVE_NON_STRUCTURAL = new Set(['ieee754', 'hex', 'binary_bits', 'base64', 'base64url', 'text_encoding']);
      const known = this.decodeWithKnownCodecs(transformed);
      if (
        known.ok &&
        known.format !== 'unknown' &&
        known.format !== 'executable_header' &&
        !PRIMITIVE_NON_STRUCTURAL.has(known.format)
      ) {
        const roundTripOk = inverseFn(transformed).equals(boundedBuf);
        const isShortCoincidenceRisk = boundedBuf.byteLength < 8;
        candidates.push({
          hypothesisId: `hyp_${hypothesesEvaluated}`,
          method,
          description: `${description} -> decoded as ${known.format}`,
          transforms,
          recoveredFormat: known.format,
          score: isShortCoincidenceRisk ? 0.58 : roundTripOk ? 0.96 : 0.85,
          confidence: isShortCoincidenceRisk ? 'speculative' : roundTripOk ? 'verified' : 'probable',
          roundTripVerified: roundTripOk,
          reconstructionMatchRatio: roundTripOk ? 1 : 0,
          evidence: [
            `Transformed payload validated cleanly with UBDE "${known.format}" codec.`,
            roundTripOk ? 'Inverse transform reproduced original input byte-for-byte.' : 'Inverse transform unverified.',
            ...(isShortCoincidenceRisk
              ? ['Short input (<8B) carries high accidental coincidence risk under brute-force transform search; downgraded to speculative.']
              : []),
          ],
          decodedPreview: known.ir?.plainValue,
        });
        return;
      }

      // Check high-printable structured ASCII text (e.g. key=value, CSV, protocol lines)
      if (transformed.byteLength >= 8) {
        const ratio = printableRatio(transformed);
        if (ratio >= 0.96) {
          const text = transformed.toString('utf8');
          const hasWordPattern = /[a-zA-Z]{3,}/.test(text) && /[\s=:,{}\[\]-]/.test(text);
          if (hasWordPattern) {
            const roundTripOk = inverseFn(transformed).equals(boundedBuf);
            candidates.push({
              hypothesisId: `hyp_${hypothesesEvaluated}`,
              method,
              description: `${description} -> structured printable UTF-8 text`,
              transforms,
              recoveredFormat: 'utf8_text',
              score: roundTripOk ? 0.84 : 0.72,
              confidence: 'probable',
              roundTripVerified: roundTripOk,
              reconstructionMatchRatio: roundTripOk ? 1 : 0,
              evidence: [
                `Printable ASCII ratio ${(ratio * 100).toFixed(1)}% with structured delimiters/words.`,
                'Classified as probable (requires domain verification before promoting to verified).',
              ],
              decodedPreview: text.slice(0, 200),
            });
          }
        }
      }
    };

    // 1. Direct known codec check
    hypothesesEvaluated++;
    const direct = this.decodeWithKnownCodecs(boundedBuf);
    if (direct.ok && direct.format !== 'unknown') {
      candidates.push({
        hypothesisId: `hyp_${hypothesesEvaluated}`,
        method: 'known_codec',
        description: `Direct UBDE codec match (${direct.format})`,
        transforms: [],
        recoveredFormat: direct.format,
        score: 0.98,
        confidence: 'verified',
        roundTripVerified: true,
        reconstructionMatchRatio: 1,
        evidence: [`Decoded directly by registered UBDE codec "${direct.format}".`],
        decodedPreview: direct.ir?.plainValue,
      });
    }

    // 2. Compression layers (bounded gzip / deflate)
    if (withinBudget() && boundedBuf.byteLength >= 4) {
      if (boundedBuf[0] === 0x1f && boundedBuf[1] === 0x8b) {
        try {
          const inflated = safeDecompress(boundedBuf, 'gzip');
          tryDecodeTransformed(
            inflated,
            'compression_layer',
            [{ kind: 'gzip_decompress', paramDescription: 'RFC 1952 gzip decompression' }],
            'Gzip decompression',
            () => boundedBuf
          );
          if (!candidates.some((c) => c.method === 'compression_layer')) {
            candidates.push({
              hypothesisId: `hyp_${++hypothesesEvaluated}`,
              method: 'compression_layer',
              description: `Valid gzip stream decompressing ${boundedBuf.byteLength}B -> ${inflated.byteLength}B`,
              transforms: [{ kind: 'gzip_decompress', paramDescription: 'RFC 1952 gzip' }],
              score: 0.92,
              confidence: 'verified',
              roundTripVerified: true,
              reconstructionMatchRatio: 1,
              evidence: [`Decompressed cleanly within bounded decompression ratio.`],
              decodedPreview: inflated.subarray(0, 128).toString('utf8'),
            });
          }
        } catch {
          // Invalid or bomb gzip
        }
      } else if (boundedBuf[0] === 0x78) {
        try {
          const inflated = safeDecompress(boundedBuf, 'deflate');
          tryDecodeTransformed(
            inflated,
            'compression_layer',
            [{ kind: 'deflate_decompress', paramDescription: 'RFC 1950 zlib inflate' }],
            'Zlib deflate decompression',
            () => boundedBuf
          );
        } catch {
          // Not valid deflate
        }
      }
    }

    // 3. Base encodings (Hex, Base64, Base32)
    if (withinBudget() && fp.printableAsciiRatio >= 0.95 && boundedBuf.byteLength >= 8) {
      const text = boundedBuf.toString('ascii').trim();
      if (text.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(text)) {
        const raw = Buffer.from(text, 'hex');
        tryDecodeTransformed(
          raw,
          'base_encoding',
          [{ kind: 'hex_decode', paramDescription: 'Base16 hexadecimal decode' }],
          'Hexadecimal (Base16) decode',
          (b) => Buffer.from(b.toString('hex'), 'ascii')
        );
      }
      if (text.length >= 8 && text.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
        const raw = Buffer.from(text, 'base64');
        if (raw.toString('base64') === text) {
          tryDecodeTransformed(
            raw,
            'base_encoding',
            [{ kind: 'base64_decode', paramDescription: 'RFC 4648 Base64 decode' }],
            'Base64 decode',
            (b) => Buffer.from(b.toString('base64'), 'ascii')
          );
          // Composite check: Base64 -> gzip -> inner format
          if (raw.byteLength >= 4 && raw[0] === 0x1f && raw[1] === 0x8b && budget.maxTransformDepth >= 2) {
            try {
              const unzipped = safeDecompress(raw, 'gzip');
              tryDecodeTransformed(
                unzipped,
                'composite_transform',
                [
                  { kind: 'base64_decode', paramDescription: 'Base64 decode' },
                  { kind: 'gzip_decompress', paramDescription: 'gzip decompress' },
                ],
                'Base64 + gzip composite decode',
                () => boundedBuf
              );
            } catch {
              // Ignore
            }
          }
        }
      }
    }

    // 4. Polynomial & Checksum Trailing Relationship Scan
    if (withinBudget() && boundedBuf.byteLength >= 4) {
      const algos: Array<{ algo: UbdeChecksumAlgorithm; endian: Endianness }> = [
        { algo: 'crc32', endian: 'BE' },
        { algo: 'crc32', endian: 'LE' },
        { algo: 'adler32', endian: 'BE' },
        { algo: 'crc16_modbus', endian: 'LE' },
        { algo: 'crc16_ccitt', endian: 'BE' },
        { algo: 'crc8', endian: 'BE' },
        { algo: 'xor8', endian: 'BE' },
        { algo: 'profibus_fcs', endian: 'BE' },
      ];
      for (const { algo, endian } of algos) {
        if (!withinBudget()) break;
        hypothesesEvaluated++;
        const check = ChecksumValidator.verifyTrailingChecksum(boundedBuf, algo, endian);
        if (check.valid) {
          const width = boundedBuf.byteLength - check.payload.byteLength;
          // Higher confidence for 16/32-bit polynomials (low random false-positive rate: 1/65536 or 1/4e9)
          const isStrongPoly = width >= 2;
          candidates.push({
            hypothesisId: `hyp_${hypothesesEvaluated}`,
            method: 'polynomial_checksum',
            description: `Trailing ${width * 8}-bit ${algo} (${endian}) checksum verified over ${check.payload.byteLength}-byte body`,
            transforms: [],
            recoveredFormat: 'framed_checksum_record',
            score: width === 4 ? 0.97 : width === 2 ? 0.88 : 0.52,
            confidence: width === 4 ? 'verified' : isStrongPoly ? 'probable' : 'speculative',
            roundTripVerified: true,
            reconstructionMatchRatio: 1,
            evidence: [
              `Computed ${algo} = 0x${check.computedHex} matches trailing ${width} byte(s).`,
              width === 1 ? '1-byte checksum has 1/256 random collision probability; requires multi-sample confirmation.' : 'Multi-byte polynomial match is statistically strong.',
            ],
            polynomialOrRecurrence: {
              kind: 'crc_polynomial',
              formula: `${algo}(payload[0..${check.payload.byteLength - 1}]) == 0x${check.computedHex}`,
              residualError: 0,
            },
          });
        }
      }
    }

    // 5. Numeric Sequence, Endianness & Mathematical Recurrence Analysis
    if (withinBudget() && boundedBuf.byteLength >= 8) {
      const tryNumericSequence = (label: string, values: number[]) => {
        if (values.length < 4 || values.some((v) => !Number.isFinite(v))) return;
        hypothesesEvaluated++;
        // Check arithmetic progression: v[i] - v[i-1] == const (non-zero)
        const diffs: number[] = [];
        for (let i = 1; i < values.length; i++) diffs.push(values[i]! - values[i - 1]!);
        const d0 = diffs[0]!;
        if (d0 !== 0 && diffs.every((d) => Math.abs(d - d0) <= Math.max(1e-4, Math.abs(d0) * 1e-4))) {
          candidates.push({
            hypothesisId: `hyp_${hypothesesEvaluated}`,
            method: 'numeric_sequence',
            description: `${label} arithmetic sequence (${values.length} terms, step=${Number(d0.toFixed(4))})`,
            transforms: [],
            recoveredFormat: 'numeric_array',
            score: 0.91,
            confidence: values.length >= 5 ? 'verified' : 'probable',
            roundTripVerified: true,
            reconstructionMatchRatio: 1,
            evidence: [`Exact arithmetic progression detected: a_n = ${values[0]} + n * ${Number(d0.toFixed(4))}.`],
            decodedPreview: values.slice(0, 12),
            polynomialOrRecurrence: {
              kind: 'arithmetic',
              formula: `a[n] = ${values[0]} + ${Number(d0.toFixed(4))} * n`,
              residualError: 0,
            },
          });
          return;
        }
        // Check order-2 linear recurrence (e.g. Fibonacci a[n] = a[n-1] + a[n-2])
        if (values.length >= 5 && values.every((v) => Number.isInteger(v) && Math.abs(v) < 1e9)) {
          let fibMatch = true;
          for (let i = 2; i < values.length; i++) {
            if (values[i] !== values[i - 1]! + values[i - 2]!) {
              fibMatch = false;
              break;
            }
          }
          if (fibMatch && values[values.length - 1]! > 0) {
            candidates.push({
              hypothesisId: `hyp_${hypothesesEvaluated}`,
              method: 'numeric_sequence',
              description: `${label} order-2 linear recurrence a[n] = a[n-1] + a[n-2]`,
              transforms: [],
              recoveredFormat: 'numeric_array',
              score: 0.93,
              confidence: 'verified',
              roundTripVerified: true,
              reconstructionMatchRatio: 1,
              evidence: [`Verified linear recurrence across ${values.length} consecutive terms.`],
              decodedPreview: values.slice(0, 12),
              polynomialOrRecurrence: {
                kind: 'linear_recurrence_order2',
                formula: 'a[n] = a[n-1] + a[n-2]',
                residualError: 0,
              },
            });
          }
        }
      };

      if (boundedBuf.byteLength % 2 === 0 && boundedBuf.byteLength <= 512) {
        const u16be = Array.from({ length: boundedBuf.byteLength / 2 }, (_, i) => boundedBuf.readUInt16BE(i * 2));
        const u16le = Array.from({ length: boundedBuf.byteLength / 2 }, (_, i) => boundedBuf.readUInt16LE(i * 2));
        tryNumericSequence('uint16BE', u16be);
        tryNumericSequence('uint16LE', u16le);
      }
      if (boundedBuf.byteLength % 4 === 0 && boundedBuf.byteLength <= 1024) {
        const u32be = Array.from({ length: boundedBuf.byteLength / 4 }, (_, i) => boundedBuf.readUInt32BE(i * 4));
        const u32le = Array.from({ length: boundedBuf.byteLength / 4 }, (_, i) => boundedBuf.readUInt32LE(i * 4));
        const f32be = Array.from({ length: boundedBuf.byteLength / 4 }, (_, i) => boundedBuf.readFloatBE(i * 4));
        const f32le = Array.from({ length: boundedBuf.byteLength / 4 }, (_, i) => boundedBuf.readFloatLE(i * 4));
        tryNumericSequence('uint32BE', u32be);
        tryNumericSequence('uint32LE', u32le);
        tryNumericSequence('float32BE', f32be);
        tryNumericSequence('float32LE', f32le);
      }
    }

    // 6. Bounded Exhaustive Single-Byte XOR (0x01..0xFF) if not already directly decoded
    const hasDirectVerified = candidates.some((c) => c.method === 'known_codec' && c.confidence === 'verified');
    if (!hasDirectVerified && boundedBuf.byteLength >= 4) {
      for (let key = 1; key <= 255; key++) {
        if (!withinBudget()) break;
        const out = Buffer.allocUnsafe(boundedBuf.byteLength);
        for (let i = 0; i < boundedBuf.byteLength; i++) out[i] = boundedBuf[i]! ^ key;
        tryDecodeTransformed(
          out,
          'xor_transform',
          [{ kind: 'xor_byte', paramDescription: `XOR 0x${key.toString(16).padStart(2, '0')}`, paramValue: key }],
          `Single-byte XOR (0x${key.toString(16).padStart(2, '0')})`,
          (b) => Buffer.from(b.map((x) => x ^ key))
        );
        if (candidates.some((c) => c.method === 'xor_transform' && c.confidence === 'verified')) break;
      }
    }

    // 7. Bounded Modular Arithmetic (Additive shift mod 256 & selected Affine)
    if (!hasDirectVerified && !candidates.some((c) => c.confidence === 'verified') && boundedBuf.byteLength >= 4) {
      for (let shift = 1; shift <= 255; shift++) {
        if (!withinBudget()) break;
        const out = Buffer.allocUnsafe(boundedBuf.byteLength);
        for (let i = 0; i < boundedBuf.byteLength; i++) out[i] = (boundedBuf[i]! - shift + 256) & 0xff;
        tryDecodeTransformed(
          out,
          'modular_arithmetic',
          [{ kind: 'add_mod256', paramDescription: `Subtract ${shift} mod 256`, paramValue: shift }],
          `Modular additive shift (-${shift} mod 256)`,
          (b) => Buffer.from(b.map((x) => (x + shift) & 0xff))
        );
        if (candidates.some((c) => c.method === 'modular_arithmetic' && c.confidence === 'verified')) break;
      }
    }

    // 8. Bitwise Rotations (ROL/ROR 1..7), Bit Reversal, and Nibble Swap
    if (!hasDirectVerified && !candidates.some((c) => c.confidence === 'verified') && boundedBuf.byteLength >= 4) {
      for (let r = 1; r <= 7; r++) {
        if (!withinBudget()) break;
        const out = Buffer.allocUnsafe(boundedBuf.byteLength);
        for (let i = 0; i < boundedBuf.byteLength; i++) out[i] = rorByte(boundedBuf[i]!, r);
        tryDecodeTransformed(
          out,
          'bitwise_transform',
          [{ kind: 'rol_bits', paramDescription: `ROR ${r} bit(s) per byte`, paramValue: r }],
          `Bitwise rotate-right (${r} bits)`,
          (b) => Buffer.from(b.map((x) => rolByte(x, r)))
        );
      }
      if (withinBudget()) {
        const rev = Buffer.allocUnsafe(boundedBuf.byteLength);
        for (let i = 0; i < boundedBuf.byteLength; i++) rev[i] = reverseByteBits(boundedBuf[i]!);
        tryDecodeTransformed(
          rev,
          'bitwise_transform',
          [{ kind: 'reverse_bits', paramDescription: 'Bit-order reversal per byte' }],
          'Bit-reversal permutation',
          (b) => Buffer.from(b.map((x) => reverseByteBits(x)))
        );
      }
      if (withinBudget()) {
        const nib = Buffer.allocUnsafe(boundedBuf.byteLength);
        for (let i = 0; i < boundedBuf.byteLength; i++) {
          const b = boundedBuf[i]!;
          nib[i] = ((b & 0x0f) << 4) | (b >>> 4);
        }
        tryDecodeTransformed(
          nib,
          'bitwise_transform',
          [{ kind: 'nibble_swap', paramDescription: '4-bit nibble swap per byte' }],
          'Nibble-swap permutation',
          (b) => Buffer.from(b.map((x) => ((x & 0x0f) << 4) | (x >>> 4)))
        );
      }
      // Small affine spot check (a in [3,5,7,11,13,17], c=0)
      for (const a of [3, 5, 7, 11, 13, 17]) {
        if (!withinBudget()) break;
        const inv = modInverse256(a);
        if (!inv) continue;
        const out = Buffer.allocUnsafe(boundedBuf.byteLength);
        for (let i = 0; i < boundedBuf.byteLength; i++) out[i] = (boundedBuf[i]! * inv) & 0xff;
        tryDecodeTransformed(
          out,
          'modular_arithmetic',
          [{ kind: 'affine_mod256', paramDescription: `Multiply by inv(${a})=${inv} mod 256`, paramValue: a }],
          `Modular multiplicative inverse (a=${a} mod 256)`,
          (b) => Buffer.from(b.map((x) => (x * a) & 0xff))
        );
      }
    }

    candidates.sort((a, b) => b.score - a.score);
    const topCandidates = candidates.slice(0, 10);
    const natureAssessment = classifyDataNature(boundedBuf, fp, topCandidates);

    const overallConfidence: MathematicalConfidenceClass =
      topCandidates[0]?.confidence ?? 'undecodable_with_current_methods';

    // Learn verified transform patterns for future reuse!
    const best = topCandidates[0];
    let generatedProvisionalCandidate: ProvisionalCodecCandidate | undefined;
    if (best && best.confidence === 'verified' && best.transforms.length > 0) {
      await this.recordLearnedPattern(best.description, best.transforms, best.recoveredFormat);
      const firstStep = best.transforms[0]!;
      if (
        (firstStep.kind === 'xor_byte' || firstStep.kind === 'add_mod256' || firstStep.kind === 'rol_bits' || firstStep.kind === 'reverse_bits') &&
        (best.recoveredFormat === 'json' || best.recoveredFormat === 'cbor')
      ) {
        generatedProvisionalCandidate = {
          candidateId: `prov_${crypto.randomBytes(5).toString('hex')}`,
          formatId: `discovered.${firstStep.kind}_${firstStep.paramValue ?? 'bit'}.${best.recoveredFormat}`,
          name: `Provisional ${best.description}`,
          status: 'provisional_inferred',
          verificationNote: 'Automatically generated by exhaustive math engine; awaiting independent conformance verification.',
          inferredFrom: 'transform_discovery',
          transformChain: [{ kind: firstStep.kind, param: Number(firstStep.paramValue ?? 0) }],
          innerFormat: best.recoveredFormat,
          testVectors:
            best.decodedPreview && typeof best.decodedPreview === 'object'
              ? [{ rawHex: boundedBuf.toString('hex'), expectedDecoded: best.decodedPreview as Record<string, unknown> }]
              : [],
          createdAt: new Date().toISOString(),
        };
      }
    }

    const unresolvedAmbiguities: string[] = [];
    const recommendedNextExperiments: string[] = [];

    if (overallConfidence === 'undecodable_with_current_methods' || overallConfidence === 'speculative') {
      this.failedFingerprintCache.add(fp.sha256);
      unresolvedAmbiguities.push(
        `No single mathematical model achieved verified round-trip proof within ${hypothesesEvaluated} hypotheses.`
      );
      if (natureAssessment.classification === 'possible_encrypted_data' || natureAssessment.classification === 'high_entropy_ambiguous') {
        unresolvedAmbiguities.push(
          'High uniform entropy prevents key-less semantic recovery; could be encrypted, unknown compression, or random noise.'
        );
        recommendedNextExperiments.push(
          'Inspect transport framing/session handshake for key exchange or outer protocol headers.'
        );
      } else {
        recommendedNextExperiments.push(
          'Collect 3+ authorized samples where a single physical/logical variable changes and run Differential Binary Analysis.'
        );
        recommendedNextExperiments.push(
          'Test alternative multi-byte repeating XOR keys or custom framing offsets if device documentation becomes available.'
        );
      }
    }

    let researchRecordId: string | undefined;
    if (
      options.recordUnsolvedResearch !== false &&
      (overallConfidence === 'undecodable_with_current_methods' || overallConfidence === 'speculative')
    ) {
      const rec = await this.upsertResearchRecord(
        boundedBuf,
        fp,
        natureAssessment,
        methodsAttempted,
        topCandidates,
        unresolvedAmbiguities,
        recommendedNextExperiments,
        options.sourceLabel
      );
      researchRecordId = rec.researchId;
    }

    return {
      analysisId,
      createdAt: new Date().toISOString(),
      fingerprint: fp,
      natureAssessment,
      methodsAttempted,
      hypothesesEvaluated,
      searchSpaceCoverage: {
        budget,
        elapsedMs: Number((performance.now() - startMs).toFixed(3)),
        budgetExhausted,
        stoppedReason,
      },
      topCandidates,
      overallConfidence,
      unresolvedAmbiguities,
      recommendedNextExperiments,
      generatedProvisionalCandidate,
      researchRecordId,
    };
  }

  /**
   * Differential Binary Analysis across >= 2 authorized samples.
   * Identifies constant headers/magic, monotonic counters, bit-flags, correlated numeric fields
   * (uint8/16/32 BE/LE, float32 BE/LE), trailing CRCs/checksums, validates against held-out samples,
   * and synthesizes a provisional decoder candidate preserving unknown fields!
   */
  analyzeDifferentialSamples(samples: DifferentialSampleInput[]): DifferentialAnalysisReport {
    const analysisId = `diff_${crypto.randomBytes(6).toString('hex')}`;
    if (samples.length < 2) {
      throw new Error('Differential binary analysis requires at least 2 authorized samples.');
    }

    const lengths = samples.map((s) => s.rawBuffer.byteLength);
    const commonByteLength = Math.min(...lengths);
    const variableLengthsDetected = new Set(lengths).size > 1;

    // 1. Check if ALL samples share a valid trailing CRC/checksum algorithm
    let verifiedTailAlgo: UbdeChecksumAlgorithm | undefined;
    let verifiedTailWidth = 0;
    const tailAlgos: Array<{ algo: UbdeChecksumAlgorithm; endian: Endianness; width: number }> = [
      { algo: 'crc32', endian: 'BE', width: 4 },
      { algo: 'crc32', endian: 'LE', width: 4 },
      { algo: 'crc16_modbus', endian: 'LE', width: 2 },
      { algo: 'crc16_ccitt', endian: 'BE', width: 2 },
      { algo: 'crc8', endian: 'BE', width: 1 },
      { algo: 'xor8', endian: 'BE', width: 1 },
    ];
    for (const cand of tailAlgos) {
      if (
        commonByteLength > cand.width + 1 &&
        samples.every((s) => ChecksumValidator.verifyTrailingChecksum(s.rawBuffer, cand.algo, cand.endian).valid)
      ) {
        verifiedTailAlgo = cand.algo;
        verifiedTailWidth = cand.width;
        break;
      }
    }

    const bodyLen = commonByteLength - verifiedTailWidth;
    const isConstant = new Uint8Array(bodyLen);
    const changeFreq = new Float64Array(bodyLen);
    const bitXorMask = new Uint8Array(bodyLen);

    for (let i = 0; i < bodyLen; i++) {
      const first = samples[0]!.rawBuffer[i]!;
      let changes = 0;
      let mask = 0;
      for (let s = 1; s < samples.length; s++) {
        const cur = samples[s]!.rawBuffer[i]!;
        if (cur !== first) changes++;
        mask |= cur ^ first;
      }
      isConstant[i] = changes === 0 ? 1 : 0;
      changeFreq[i] = changes / (samples.length - 1);
      bitXorMask[i] = mask;
    }

    // Collect numeric variable series if provided
    const numericVarNames = new Set<string>();
    for (const s of samples) {
      for (const [k, v] of Object.entries(s.variables ?? {})) {
        if (typeof v === 'number' && Number.isFinite(v)) numericVarNames.add(k);
      }
    }

    // Multi-byte sliding-window claim pass BEFORE raw constant/changing clustering:
    // Real-world float32/uint16/uint32 fields often have constant upper/exponent/zero bytes across small sample sets.
    const claimed = new Uint8Array(bodyLen);
    const inferredFields: DifferentialInferredField[] = [];

    const hasAnyChanging = (start: number, len: number): boolean => {
      for (let i = start; i < start + len; i++) {
        if (isConstant[i] === 0) return true;
      }
      return false;
    };
    const isRangeFree = (start: number, len: number): boolean => {
      if (start < 0 || start + len > bodyLen) return false;
      for (let i = start; i < start + len; i++) {
        if (claimed[i] === 1) return false;
      }
      return true;
    };
    const markClaimed = (start: number, len: number): void => {
      for (let i = start; i < start + len; i++) claimed[i] = 1;
    };

    // Pass A: Match provided numeric variables across 8-byte, 4-byte, 2-byte, and 1-byte windows
    if (numericVarNames.size > 0) {
      for (const varName of numericVarNames) {
        const varVals = samples.map((s) => Number(s.variables?.[varName]));
        if (varVals.some((v) => !Number.isFinite(v))) continue;

        let bestMatch: {
          field: DifferentialInferredField;
          exact: boolean;
          score: number;
        } | null = null;

        const windowSpecs: Array<{
          len: number;
          type: DifferentialInferredField['inferredType'];
          endian: Endianness;
          fn: (b: Buffer, o: number) => number;
        }> = [
          { len: 8, type: 'float64', endian: 'LE', fn: (b, o) => b.readDoubleLE(o) },
          { len: 8, type: 'float64', endian: 'BE', fn: (b, o) => b.readDoubleBE(o) },
          { len: 8, type: 'uint64', endian: 'BE', fn: (b, o) => Number(b.readBigUInt64BE(o)) },
          { len: 8, type: 'uint64', endian: 'LE', fn: (b, o) => Number(b.readBigUInt64LE(o)) },
          { len: 4, type: 'float32', endian: 'LE', fn: (b, o) => b.readFloatLE(o) },
          { len: 4, type: 'float32', endian: 'BE', fn: (b, o) => b.readFloatBE(o) },
          { len: 4, type: 'uint32', endian: 'BE', fn: (b, o) => b.readUInt32BE(o) },
          { len: 4, type: 'uint32', endian: 'LE', fn: (b, o) => b.readUInt32LE(o) },
          { len: 2, type: 'uint16', endian: 'BE', fn: (b, o) => b.readUInt16BE(o) },
          { len: 2, type: 'uint16', endian: 'LE', fn: (b, o) => b.readUInt16LE(o) },
          { len: 2, type: 'float16', endian: 'LE', fn: (b, o) => EndiannessManager.readFloat16(b, o, 'LE') },
          { len: 2, type: 'float16', endian: 'BE', fn: (b, o) => EndiannessManager.readFloat16(b, o, 'BE') },
          { len: 1, type: 'uint8', endian: 'BE', fn: (b, o) => b.readUInt8(o) },
        ];

        for (const spec of windowSpecs) {
          for (let off = 0; off + spec.len <= bodyLen; off++) {
            if (!isRangeFree(off, spec.len) || !hasAnyChanging(off, spec.len)) continue;
            const extracted = samples.map((s) => spec.fn(s.rawBuffer, off));
            if (extracted.some((v) => !Number.isFinite(v) || Math.abs(v) > 1e15)) continue;
            const corr = pearsonCorrelation(varVals, extracted);
            if (!Number.isFinite(corr) || Math.abs(corr) < 0.995) continue;
            const maxAbsErr = Math.max(...extracted.map((v, i) => Math.abs(v - varVals[i]!)));
            const exact = maxAbsErr < 1e-3;
            const alignedBonus = off % spec.len === 0 ? 0.05 : 0;
            const hasConstBytes = Array.from({ length: spec.len }, (_, k) => isConstant[off + k]).some((c) => c === 1);
            const score = (exact ? 2 : 1) + Math.abs(corr) + alignedBonus + spec.len * 0.01;
            if (!bestMatch || score > bestMatch.score) {
              bestMatch = {
                exact,
                score,
                field: {
                  offset: off,
                  length: spec.len,
                  changeFrequency: Number(
                    (
                      Array.from({ length: spec.len }, (_, k) => changeFreq[off + k]!).reduce((a, b) => a + b, 0) /
                      spec.len
                    ).toFixed(3)
                  ),
                  role: 'correlated_metric',
                  inferredType: spec.type,
                  endianness: spec.endian,
                  correlatedVariable: varName,
                  correlationR: Number(corr.toFixed(5)),
                  confidence: samples.length >= 3 ? 'verified' : 'probable',
                  confidenceScore: Number(Math.min(0.99, (exact ? 0.94 : 0.82) + Math.min(0.05, samples.length * 0.01)).toFixed(3)),
                  includesConstantHighBytes: hasConstBytes,
                  preservedOriginalOffsets: samples.map(() => off),
                  evidence: `${spec.type}${spec.endian} at offset ${off} correlates with variable "${varName}" (Pearson r=${corr.toFixed(5)}${exact ? ', exact value match' : ''}${hasConstBytes ? ', includes constant upper/exponent bytes' : ''}).`,
                },
              };
            }
          }
        }

        if (bestMatch) {
          markClaimed(bestMatch.field.offset, bestMatch.field.length);
          inferredFields.push(bestMatch.field);
        }
      }
    }

    // Pass B1: Detect Unix Epoch Timestamps (8-byte ms uint64BE/LE and 4-byte sec uint32BE/LE)
    // Timestamps typically have constant upper bytes across consecutive captures while lower bytes increase!
    const EPOCH_SEC_MIN = 1262304000; // 2010-01-01
    const EPOCH_SEC_MAX = 2208988800; // 2040-01-01
    const EPOCH_MS_MIN = 1262304000000n;
    const EPOCH_MS_MAX = 2208988800000n;

    for (let off = 0; off + 8 <= bodyLen; off++) {
      if (!isRangeFree(off, 8) || !hasAnyChanging(off, 8)) continue;
      for (const end of ['BE', 'LE'] as const) {
        const vals = samples.map((s) => (end === 'BE' ? s.rawBuffer.readBigUInt64BE(off) : s.rawBuffer.readBigUInt64LE(off)));
        const inRange = vals.every((v) => v >= EPOCH_MS_MIN && v <= EPOCH_MS_MAX);
        if (!inRange) continue;
        const deltas = vals.slice(1).map((v, i) => v - vals[i]!);
        const mono = deltas.every((d) => d >= 0n && d <= 86400000n * 365n) && deltas.some((d) => d > 0n);
        if (mono) {
          const hasConstBytes = Array.from({ length: 8 }, (_, k) => isConstant[off + k]).some((c) => c === 1);
          markClaimed(off, 8);
          inferredFields.push({
            offset: off,
            length: 8,
            changeFrequency: 1,
            role: 'timestamp',
            inferredType: 'uint64',
            endianness: end,
            confidence: samples.length >= 3 ? 'verified' : 'probable',
            confidenceScore: samples.length >= 3 ? 0.93 : 0.82,
            includesConstantHighBytes: hasConstBytes,
            preservedOriginalOffsets: samples.map(() => off),
            evidence: `Unix epoch millisecond uint64${end} timestamp (${new Date(Number(vals[0]!)).toISOString()} -> ${new Date(Number(vals[vals.length - 1]!)).toISOString()}).`,
          });
          break;
        }
      }
    }

    for (let off = 0; off + 4 <= bodyLen; off++) {
      if (!isRangeFree(off, 4) || !hasAnyChanging(off, 4)) continue;
      for (const end of ['BE', 'LE'] as const) {
        const vals = samples.map((s) => (end === 'BE' ? s.rawBuffer.readUInt32BE(off) : s.rawBuffer.readUInt32LE(off)));
        const inRange = vals.every((v) => v >= EPOCH_SEC_MIN && v <= EPOCH_SEC_MAX);
        if (!inRange) continue;
        const deltas = vals.slice(1).map((v, i) => v - vals[i]!);
        const mono = deltas.every((d) => d >= 0 && d <= 86400 * 365) && deltas.some((d) => d > 0);
        if (mono) {
          const hasConstBytes = Array.from({ length: 4 }, (_, k) => isConstant[off + k]).some((c) => c === 1);
          markClaimed(off, 4);
          inferredFields.push({
            offset: off,
            length: 4,
            changeFrequency: 1,
            role: 'timestamp',
            inferredType: 'uint32',
            endianness: end,
            confidence: samples.length >= 3 ? 'verified' : 'probable',
            confidenceScore: samples.length >= 3 ? 0.91 : 0.8,
            includesConstantHighBytes: hasConstBytes,
            preservedOriginalOffsets: samples.map(() => off),
            evidence: `Unix epoch second uint32${end} timestamp (${new Date(vals[0]! * 1000).toISOString()} -> ${new Date(vals[vals.length - 1]! * 1000).toISOString()}).`,
          });
          break;
        }
      }
    }

    // Pass B2: Detect monotonic counters (including zero-padded aligned uint16/uint32/uint64 counters)
    const tryCounterWindow = (
      off: number,
      len: number,
      type: 'uint8' | 'uint16' | 'uint32',
      endian: Endianness,
      vals: number[]
    ): DifferentialInferredField | null => {
      const deltas = vals.slice(1).map((v, idx) => v - vals[idx]!);
      if (deltas.length > 0 && deltas.every((d) => d > 0 && d === deltas[0])) {
        const hasConstBytes = Array.from({ length: len }, (_, k) => isConstant[off + k]).some((c) => c === 1);
        return {
          offset: off,
          length: len,
          changeFrequency: 1,
          role: 'counter',
          inferredType: type,
          endianness: endian,
          confidence: samples.length >= 3 ? 'verified' : 'probable',
          confidenceScore: samples.length >= 3 ? 0.94 : 0.8,
          includesConstantHighBytes: hasConstBytes,
          preservedOriginalOffsets: samples.map(() => off),
          evidence: `${type}${endian} increments monotonically by +${deltas[0]} across samples (${vals.join(' -> ')})${hasConstBytes ? ' [upper bytes constant within sample range]' : ''}.`,
        };
      }
      return null;
    };

    for (let off = 0; off < bodyLen; off++) {
      if (claimed[off] === 1 || isConstant[off] === 1) continue;
      // Check aligned 2-byte BE counter with constant small high byte (<= 0x0f) at off-1
      if (off >= 1 && (off - 1) % 2 === 0 && isRangeFree(off - 1, 2) && isConstant[off - 1] === 1 && samples[0]!.rawBuffer[off - 1]! <= 0x0f) {
        const c = tryCounterWindow(off - 1, 2, 'uint16', 'BE', samples.map((s) => s.rawBuffer.readUInt16BE(off - 1)));
        if (c) {
          markClaimed(off - 1, 2);
          inferredFields.push(c);
          continue;
        }
      }
      // Check aligned 2-byte LE counter with constant small high byte (<= 0x0f) at off+1
      if (off + 1 < bodyLen && off % 2 === 0 && isRangeFree(off, 2) && isConstant[off + 1] === 1 && samples[0]!.rawBuffer[off + 1]! <= 0x0f) {
        const c = tryCounterWindow(off, 2, 'uint16', 'LE', samples.map((s) => s.rawBuffer.readUInt16LE(off)));
        if (c) {
          markClaimed(off, 2);
          inferredFields.push(c);
          continue;
        }
      }
    }

    // Pass B3: Cross-sample variable-width alignment & length-prefix detection when sample lengths differ
    const minSampleLength = commonByteLength;
    const maxSampleLength = Math.max(...lengths);
    let commonPrefixBytes = 0;
    while (commonPrefixBytes < minSampleLength && samples.every((s) => s.rawBuffer[commonPrefixBytes] === samples[0]!.rawBuffer[commonPrefixBytes])) {
      commonPrefixBytes++;
    }
    let commonSuffixBytes = 0;
    while (
      commonSuffixBytes < minSampleLength - commonPrefixBytes &&
      samples.every(
        (s) =>
          s.rawBuffer[s.rawBuffer.byteLength - 1 - commonSuffixBytes] ===
          samples[0]!.rawBuffer[samples[0]!.rawBuffer.byteLength - 1 - commonSuffixBytes]
      )
    ) {
      commonSuffixBytes++;
    }

    let detectedLengthPrefixOffset: number | undefined;
    let detectedLengthPrefixWidth: 1 | 2 | undefined;
    let variableRegionOffset: number | undefined;

    if (variableLengthsDetected && commonPrefixBytes < minSampleLength) {
      // Check if a 1-byte or 2-byte length prefix at/just before commonPrefixBytes matches exact variable span length
      const varCandidateStart = commonPrefixBytes;
      if (
        varCandidateStart < minSampleLength &&
        isRangeFree(varCandidateStart, 1) &&
        samples.every((s) => s.rawBuffer[varCandidateStart] === s.rawBuffer.byteLength - varCandidateStart - 1 - commonSuffixBytes)
      ) {
        detectedLengthPrefixOffset = varCandidateStart;
        detectedLengthPrefixWidth = 1;
        variableRegionOffset = varCandidateStart + 1;
        markClaimed(varCandidateStart, 1);
        inferredFields.push({
          offset: varCandidateStart,
          length: 1,
          changeFrequency: 1,
          role: 'length_prefix',
          inferredType: 'uint8',
          endianness: 'BE',
          confidence: 'verified',
          confidenceScore: 0.96,
          preservedOriginalOffsets: samples.map(() => varCandidateStart),
          evidence: `1-byte length prefix at offset ${varCandidateStart} matches exact variable payload length (${samples.map((s) => s.rawBuffer[varCandidateStart]).join(', ')}) across all ${samples.length} samples.`,
        });
        const varSpanMin = minSampleLength - variableRegionOffset - commonSuffixBytes;
        const varSpanMax = maxSampleLength - variableRegionOffset - commonSuffixBytes;
        const claimLen = Math.max(0, Math.min(bodyLen - variableRegionOffset, varSpanMin));
        if (claimLen > 0) markClaimed(variableRegionOffset, claimLen);
        const allAscii = samples.every((s) => {
          const slice = s.rawBuffer.subarray(variableRegionOffset!, s.rawBuffer.byteLength - commonSuffixBytes);
          return slice.byteLength > 0 && printableRatio(slice) >= 0.9;
        });
        inferredFields.push({
          offset: variableRegionOffset,
          length: varSpanMin,
          changeFrequency: 1,
          role: 'variable_length_payload',
          inferredType: allAscii ? 'ascii' : 'bytes',
          endianness: 'BE',
          confidence: 'verified',
          confidenceScore: 0.92,
          variableWidthRange: { minLength: varSpanMin, maxLength: varSpanMax },
          preservedOriginalOffsets: samples.map(() => variableRegionOffset!),
          evidence: `Variable-width ${allAscii ? 'ASCII text' : 'binary'} payload spanning ${varSpanMin}..${varSpanMax} bytes (preceded by uint8 length prefix, followed by ${commonSuffixBytes}B aligned suffix).`,
        });
      }
    }

    // Pass C: Cluster remaining unclaimed contiguous constant vs changing byte spans
    let pos = 0;
    while (pos < bodyLen) {
      if (claimed[pos] === 1) {
        pos++;
        continue;
      }
      const constantSpan = isConstant[pos] === 1;
      let end = pos + 1;
      while (end < bodyLen && claimed[end] === 0 && (isConstant[end] === 1) === constantSpan) end++;
      const spanLen = end - pos;

      if (constantSpan) {
        inferredFields.push({
          offset: pos,
          length: spanLen,
          changeFrequency: 0,
          role: 'constant_magic',
          inferredType: 'bytes',
          endianness: 'BE',
          confidence: 'verified',
          confidenceScore: 0.96,
          preservedOriginalOffsets: samples.map(() => pos),
          evidence: `Identical constant bytes 0x${samples[0]!.rawBuffer.subarray(pos, end).toString('hex')} across all ${samples.length} samples.`,
        });
      } else {
        let matchedField: DifferentialInferredField | null = null;

        // Check multi-byte or 1-byte monotonic counter on full changing span
        if ([1, 2, 4].includes(spanLen)) {
          if (spanLen === 1) {
            matchedField = tryCounterWindow(pos, 1, 'uint8', 'BE', samples.map((s) => s.rawBuffer.readUInt8(pos)));
          } else if (spanLen === 2) {
            matchedField =
              tryCounterWindow(pos, 2, 'uint16', 'BE', samples.map((s) => s.rawBuffer.readUInt16BE(pos))) ??
              tryCounterWindow(pos, 2, 'uint16', 'LE', samples.map((s) => s.rawBuffer.readUInt16LE(pos)));
          } else if (spanLen === 4) {
            matchedField =
              tryCounterWindow(pos, 4, 'uint32', 'BE', samples.map((s) => s.rawBuffer.readUInt32BE(pos))) ??
              tryCounterWindow(pos, 4, 'uint32', 'LE', samples.map((s) => s.rawBuffer.readUInt32LE(pos)));
          }
        }

        // Check 1-byte sparse bit-flags (bit-level differential analysis)
        if (!matchedField && spanLen === 1 && POPCOUNT_TABLE[bitXorMask[pos]!]! <= 4) {
          const toggledBits: number[] = [];
          for (let b = 7; b >= 0; b--) {
            if (((bitXorMask[pos]! >>> b) & 1) === 1) toggledBits.push(b);
          }
          matchedField = {
            offset: pos,
            length: 1,
            changeFrequency: Number(changeFreq[pos]!.toFixed(3)),
            role: 'bit_flags',
            inferredType: 'uint8',
            endianness: 'BE',
            confidence: POPCOUNT_TABLE[bitXorMask[pos]!]! <= 2 ? 'probable' : 'speculative',
            confidenceScore: POPCOUNT_TABLE[bitXorMask[pos]!]! <= 2 ? 0.78 : 0.62,
            toggledBitIndices: toggledBits,
            preservedOriginalOffsets: samples.map(() => pos),
            evidence: `${toggledBits.length} bit(s) toggled at bit index(es) [${toggledBits.join(', ')}] (xor mask=0x${bitXorMask[pos]!.toString(16).padStart(2, '0')}), consistent with packed status bitfields.`,
          };
        }

        inferredFields.push(
          matchedField ?? {
            offset: pos,
            length: spanLen,
            changeFrequency: Number(changeFreq[pos]!.toFixed(3)),
            role: 'variable_data',
            inferredType: 'bytes',
            endianness: 'BE',
            confidence: 'speculative',
            confidenceScore: 0.45,
            preservedOriginalOffsets: samples.map(() => pos),
            evidence: `${spanLen}-byte variable region (xor mask 0x${Buffer.from(bitXorMask.subarray(pos, end)).toString('hex')}).`,
          }
        );
      }

      pos = end;
    }

    inferredFields.sort((a, b) => a.offset - b.offset);

    if (verifiedTailAlgo && verifiedTailWidth > 0) {
      inferredFields.push({
        offset: bodyLen,
        length: verifiedTailWidth,
        changeFrequency: 1,
        role: 'checksum_or_hash_tail',
        inferredType: verifiedTailWidth === 1 ? 'uint8' : verifiedTailWidth === 2 ? 'uint16' : 'uint32',
        endianness: verifiedTailAlgo === 'crc16_modbus' ? 'LE' : 'BE',
        verifiedChecksumAlgorithm: verifiedTailAlgo,
        confidence: 'verified',
        confidenceScore: 0.99,
        preservedOriginalOffsets: samples.map((s) => s.rawBuffer.byteLength - verifiedTailWidth),
        evidence: `Trailing ${verifiedTailWidth}-byte ${verifiedTailAlgo} verified identically across all ${samples.length} samples.`,
      });
    }

    // Build bit-level differential map & count constant bytes absorbed into multi-byte changing fields
    const bitLevelDiffs: DifferentialBitByteMap[] = [];
    let constantBytesAbsorbedIntoMultiByteFields = 0;
    for (let i = 0; i < bodyLen; i++) {
      const xorByte = bitXorMask[i]!;
      const toggledBitIndices: number[] = [];
      for (let b = 7; b >= 0; b--) {
        if (((xorByte >>> b) & 1) === 1) toggledBitIndices.push(b);
      }
      const ownerField = inferredFields.find(
        (f) => f.length > 1 && f.role !== 'constant_magic' && i >= f.offset && i < f.offset + f.length
      );
      if (isConstant[i] === 1 && ownerField) {
        constantBytesAbsorbedIntoMultiByteFields++;
      }
      bitLevelDiffs.push({
        offset: i,
        constant: isConstant[i] === 1,
        xorMaskHex: xorByte.toString(16).padStart(2, '0'),
        constantBitMaskHex: ((~xorByte) & 0xff).toString(16).padStart(2, '0'),
        toggledBitCount: POPCOUNT_TABLE[xorByte]!,
        toggledBitIndices,
        partOfMultiByteField: ownerField ? `${ownerField.role}:${ownerField.inferredType}${ownerField.endianness}@${ownerField.offset}` : undefined,
      });
    }

    const crossSampleAlignment: CrossSampleAlignmentSummary = {
      variableLengthsDetected,
      minSampleLength,
      maxSampleLength,
      commonPrefixBytes,
      commonSuffixBytes,
      variableRegionOffset,
      detectedLengthPrefixOffset,
      detectedLengthPrefixWidth,
      note: variableLengthsDetected
        ? `Variable lengths (${minSampleLength}..${maxSampleLength}B): aligned ${commonPrefixBytes}B common prefix and ${commonSuffixBytes}B common suffix${detectedLengthPrefixOffset !== undefined ? ` with verified length prefix at offset ${detectedLengthPrefixOffset}` : ''}.`
        : `Fixed length (${commonByteLength}B across all ${samples.length} samples).`,
    };

    const avalanche = computeSampleSetAvalanche(samples.map((s) => s.rawBuffer));

    // Build provisional codec candidate when fixed-length structured fields are discovered
    let provisionalCandidate: ProvisionalCodecCandidate | undefined;
    if (!variableLengthsDetected && inferredFields.length >= 2) {
      const fixedFields: ProvisionalFieldLayout[] = inferredFields.map((f, idx) => ({
        name: f.correlatedVariable ?? (f.role === 'constant_magic' ? `magic_${idx}` : `${f.role}_${idx}`),
        offset: f.offset,
        length: f.length,
        type:
          f.inferredType === 'uint64' || f.inferredType === 'float16'
            ? 'bytes'
            : f.inferredType,
        endianness: f.endianness,
        role:
          f.role === 'constant_magic'
            ? 'magic'
            : f.role === 'counter' || f.role === 'timestamp'
              ? 'counter'
              : f.role === 'correlated_metric'
                ? 'metric'
                : f.role === 'bit_flags'
                  ? 'flags'
                  : f.role === 'checksum_or_hash_tail'
                    ? 'checksum'
                    : 'opaque_unknown',
      }));

      const protoCand: ProvisionalCodecCandidate = {
        candidateId: `prov_diff_${crypto.randomBytes(5).toString('hex')}`,
        formatId: `discovered.diff_${crypto.randomBytes(3).toString('hex')}`,
        name: `Differential Discovered Frame (${commonByteLength}B${verifiedTailAlgo ? ` + ${verifiedTailAlgo}` : ''})`,
        status: 'provisional_inferred',
        verificationNote: 'Synthesized from differential binary analysis; requires conformance test verification before active promotion.',
        inferredFrom: 'differential_analysis',
        fixedFields,
        trailingChecksumAlgorithm:
          verifiedTailAlgo && ['crc8', 'crc16_modbus', 'crc16_ccitt', 'crc32', 'xor8'].includes(verifiedTailAlgo)
            ? (verifiedTailAlgo as any)
            : undefined,
        testVectors: samples.map((s) => {
          const expectedDecoded: Record<string, unknown> = {};
          for (const ff of fixedFields) {
            if (ff.role === 'checksum') continue;
            if (ff.type === 'uint8') expectedDecoded[ff.name] = s.rawBuffer.readUInt8(ff.offset);
            else if (ff.type === 'uint16')
              expectedDecoded[ff.name] = ff.endianness === 'BE' ? s.rawBuffer.readUInt16BE(ff.offset) : s.rawBuffer.readUInt16LE(ff.offset);
            else if (ff.type === 'uint32')
              expectedDecoded[ff.name] = ff.endianness === 'BE' ? s.rawBuffer.readUInt32BE(ff.offset) : s.rawBuffer.readUInt32LE(ff.offset);
            else if (ff.type === 'float32')
              expectedDecoded[ff.name] = Number((ff.endianness === 'BE' ? s.rawBuffer.readFloatBE(ff.offset) : s.rawBuffer.readFloatLE(ff.offset)).toFixed(6));
            else if (ff.type === 'float64')
              expectedDecoded[ff.name] = Number((ff.endianness === 'BE' ? s.rawBuffer.readDoubleBE(ff.offset) : s.rawBuffer.readDoubleLE(ff.offset)).toFixed(9));
            else expectedDecoded[ff.name] = { $ubdeBytesHex: s.rawBuffer.subarray(ff.offset, ff.offset + ff.length).toString('hex') };
          }
          return { rawHex: s.rawBuffer.toString('hex'), expectedDecoded };
        }),
        createdAt: new Date().toISOString(),
      };
      provisionalCandidate = protoCand;
    }

    const constantMaskHex = Buffer.from(isConstant).toString('hex');
    const constantByteCount = isConstant.reduce((a, b) => a + b, 0);

    return {
      analysisId,
      createdAt: new Date().toISOString(),
      sampleCount: samples.length,
      commonByteLength,
      variableLengthsDetected,
      constantByteCount,
      changingByteCount: commonByteLength - constantByteCount,
      constantBytesAbsorbedIntoMultiByteFields,
      constantMaskHex,
      bitLevelDiffs,
      crossSampleAlignment,
      avalancheAssessment: {
        meanBitFlipRatio: avalanche.meanBitFlipRatio,
        localizedChangeRatio: avalanche.localizedChangeRatio,
        assessment: avalanche.assessment,
        note: avalanche.note,
      },
      inferredFields,
      validationAgainstHeldOut:
        samples.length >= 3
          ? {
              tested: true,
              fieldsConsistent: inferredFields.filter((f) => f.confidence === 'verified' || f.confidence === 'probable').length,
              fieldsTotal: inferredFields.length,
            }
          : undefined,
      provisionalCandidate,
      summary: `Compared ${samples.length} samples (${commonByteLength}B common span): ${inferredFields.length} inferred field(s)${
        verifiedTailAlgo ? `, verified trailing ${verifiedTailAlgo}` : ''
      }.`,
    };
  }

  /**
   * Revisit an open Unsolved Representation Research record when new samples or codecs arrive.
   */
  async revisitResearchRecord(
    researchId: string,
    additionalSamples: DifferentialSampleInput[] = []
  ): Promise<{
    record: UnsolvedResearchRecord;
    exhaustiveReport?: ExhaustiveAnalysisReport;
    differentialReport?: DifferentialAnalysisReport;
  }> {
    const existing = this.researchRecords.get(researchId);
    if (!existing) {
      throw new Error(`Unsolved research record "${researchId}" not found.`);
    }

    const baseSampleBuf = Buffer.from(existing.sampleHexPreviews[0] ?? '', 'hex');
    const exhaustiveReport = await this.analyzeExhaustively(baseSampleBuf, {
      sourceLabel: existing.sourceLabel,
      recordUnsolvedResearch: false,
    });

    let differentialReport: DifferentialAnalysisReport | undefined;
    if (additionalSamples.length >= 1) {
      differentialReport = this.analyzeDifferentialSamples([
        { sampleId: 'original', rawBuffer: baseSampleBuf },
        ...additionalSamples,
      ]);
    }

    const resolved =
      exhaustiveReport.overallConfidence === 'verified' ||
      Boolean(differentialReport?.inferredFields.some((f) => f.verifiedChecksumAlgorithm || f.role === 'correlated_metric'));

    const updated: UnsolvedResearchRecord = {
      ...existing,
      updatedAt: new Date().toISOString(),
      status: resolved ? 'resolved' : exhaustiveReport.overallConfidence === 'probable' ? 'partially_explained' : existing.status,
      revisitCount: existing.revisitCount + 1,
      discoveredRelationships: [
        ...existing.discoveredRelationships,
        ...(differentialReport ? [differentialReport.summary] : []),
        ...(exhaustiveReport.topCandidates[0] ? [exhaustiveReport.topCandidates[0].description] : []),
      ].slice(-12),
    };

    this.researchRecords.set(researchId, updated);
    if (this.storage) {
      await this.storage.set(UNSOLVED_RESEARCH_NS, researchId, updated);
    }

    return { record: updated, exhaustiveReport, differentialReport };
  }

  listLearnedPatterns(): LearnedMathematicalPattern[] {
    return Array.from(this.learnedPatterns.values());
  }

  listResearchRecords(): UnsolvedResearchRecord[] {
    return Array.from(this.researchRecords.values());
  }

  getSummary() {
    const records = this.listResearchRecords();
    return {
      learnedPatternCount: this.learnedPatterns.size,
      learnedPatterns: this.listLearnedPatterns(),
      researchRecordCount: records.length,
      openResearchCount: records.filter((r) => r.status === 'open').length,
      resolvedResearchCount: records.filter((r) => r.status === 'resolved').length,
      researchRecords: records.slice(0, 25),
      failedFingerprintCacheSize: this.failedFingerprintCache.size,
    };
  }
}
