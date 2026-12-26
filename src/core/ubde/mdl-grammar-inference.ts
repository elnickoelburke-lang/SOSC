import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import { ChecksumValidator } from './integrity.js';

const MDL_RUNS_NS = 'sosc_ubde_mdl_grammar_runs';
const MAX_STORED_MDL_RUNS = 30;
const MAX_ALIGNMENT_LENGTH = 512;
const MAX_MDL_FRAMES = 128;
const MAX_MDL_FRAME_BYTES = 4096;

// ============================================================================
// MINIMUM DESCRIPTION LENGTH (MDL) & FIELD-CLUSTERING BINARY GRAMMAR INFERENCE
// (capdisc.mdl_netzob_binary_grammar)
// ============================================================================
// Clean-room TypeScript implementation of Rissanen's MDL principle:
//   MDL(M, D) = L(M) + L(D | M)
// paired with bounded Needleman-Wunsch sequence alignment and unsupervised
// byte-role clustering for unknown binary protocol corpora.
//
// Core Guarantees:
// 1. Objective model selection penalizing over-segmentation via L(M).
// 2. Separately reports modelBits L(M) and residualBits L(D|M).
// 3. Preserves 100% lossless residual reconstruction verified by SHA-256.
// 4. Strictly advisory/sandboxed: never transmits live device writes.
// ============================================================================

export type InferredFieldRole =
  | 'constant_magic'
  | 'delimiter'
  | 'length_field'
  | 'sequence_counter'
  | 'checksum_candidate'
  | 'enum_tag'
  | 'padding'
  | 'variable_payload';

export interface MdlFieldRule {
  fieldIndex: number;
  name: string;
  role: InferredFieldRole;
  /** Offset in aligned coordinate space (and exact offset when fixed-length) */
  startOffset: number;
  /** Length in bytes (null / variable when variable-length aligned gap region) */
  length: number;
  variableLength: boolean;
  minLength: number;
  maxLength: number;
  constantHex?: string;
  distinctValuesCount: number;
  entropyBitsPerByte: number;
  lengthRelation?: {
    target: 'total_length' | 'remaining_bytes' | 'payload_bytes';
    offsetDelta: number;
    endianness: 'BE' | 'LE';
  };
  counterStep?: number;
  checksumAlgorithm?: 'crc16_modbus' | 'crc16_ccitt' | 'sum8' | 'xor8';
  modelBits: number;
  residualBits: number;
  rationale: string;
}

export interface CompetingGrammarCandidate {
  candidateId: string;
  strategy:
    | 'raw_unsegmented_baseline'
    | 'per_byte_overfit'
    | 'entropy_boundary_clustered'
    | 'mdl_role_merged'
    | 'length_and_checksum_aware';
  fieldCount: number;
  modelBits: number;
  residualBits: number;
  totalMdlBits: number;
  compressionGainPct: number;
  fields: MdlFieldRule[];
}

export interface FrameResidualRecord {
  frameIndex: number;
  originalByteLength: number;
  originalSha256: string;
  /** Encoded residual chunks (empty for constant fields matching grammar) */
  fieldResidualsHex: Array<{ fieldIndex: number; residualHex: string }>;
}

export interface LosslessReconstructionProof {
  verified: boolean;
  totalFrames: number;
  matchedFrames: number;
  frameChecks: Array<{
    frameIndex: number;
    originalSha256: string;
    reconstructedSha256: string;
    byteExactMatch: boolean;
  }>;
}

export interface MdlGrammarInferenceReport {
  runId: string;
  executedAt: string;
  durationMs: number;
  advisoryOrSandboxOnly: true;
  canBypassSecurityEngine: false;
  canBypassUral: false;
  corpusFrameCount: number;
  rawCorpusBits: number;
  alignmentMode: 'fixed_length_direct' | 'needleman_wunsch_aligned';
  alignedWidth: number;
  selectedStrategy: CompetingGrammarCandidate['strategy'];
  selectedGrammar: MdlFieldRule[];
  modelBits: number;
  residualBits: number;
  totalMdlBits: number;
  compressionGainPct: number;
  competingCandidates: Array<Omit<CompetingGrammarCandidate, 'fields'> & { fieldSummary: string[] }>;
  residuals: FrameResidualRecord[];
  losslessProof: LosslessReconstructionProof;
  caveats: string[];
}

export interface MdlInferenceOptions {
  /** Optional label for the corpus (e.g., 'modbus_rtu', 'custom_tlv') */
  corpusLabel?: string;
  /** Maximum bytes per frame for Needleman-Wunsch alignment (default 512) */
  maxAlignmentLength?: number;
  /** Persist summary to storage (default true) */
  persist?: boolean;
}

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function log2Safe(n: number): number {
  return n > 1 ? Math.log2(n) : 0;
}

function shannonEntropy(bytes: number[]): number {
  if (bytes.length === 0) return 0;
  const counts = new Map<number, number>();
  for (const b of bytes) {
    counts.set(b, (counts.get(b) ?? 0) + 1);
  }
  let h = 0;
  for (const count of counts.values()) {
    const p = count / bytes.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Clean-room Needleman-Wunsch pairwise global byte alignment against a reference frame.
 * Gap symbol is represented by `-1`.
 */
function needlemanWunschAlign(ref: number[], target: number[]): { alignedRef: number[]; alignedTarget: number[] } {
  const n = ref.length;
  const m = target.length;
  const matchScore = 3;
  const mismatchPenalty = -1;
  const gapPenalty = -2;

  const dp = new Int32Array((n + 1) * (m + 1));
  const cols = m + 1;

  for (let i = 0; i <= n; i++) dp[i * cols] = i * gapPenalty;
  for (let j = 0; j <= m; j++) dp[j] = j * gapPenalty;

  for (let i = 1; i <= n; i++) {
    const ri = ref[i - 1];
    const rowOff = i * cols;
    const prevOff = (i - 1) * cols;
    for (let j = 1; j <= m; j++) {
      const diag = dp[prevOff + (j - 1)] + (ri === target[j - 1] ? matchScore : mismatchPenalty);
      const up = dp[prevOff + j] + gapPenalty;
      const left = dp[rowOff + (j - 1)] + gapPenalty;
      dp[rowOff + j] = Math.max(diag, up, left);
    }
  }

  const alignedRef: number[] = [];
  const alignedTarget: number[] = [];
  let i = n;
  let j = m;
  while (i > 0 || j > 0) {
    if (
      i > 0 &&
      j > 0 &&
      dp[i * cols + j] === dp[(i - 1) * cols + (j - 1)] + (ref[i - 1] === target[j - 1] ? matchScore : mismatchPenalty)
    ) {
      alignedRef.push(ref[i - 1]);
      alignedTarget.push(target[j - 1]);
      i--;
      j--;
    } else if (i > 0 && dp[i * cols + j] === dp[(i - 1) * cols + j] + gapPenalty) {
      alignedRef.push(ref[i - 1]);
      alignedTarget.push(-1);
      i--;
    } else {
      alignedRef.push(-1);
      alignedTarget.push(target[j - 1]);
      j--;
    }
  }

  alignedRef.reverse();
  alignedTarget.reverse();
  return { alignedRef, alignedTarget };
}

/**
 * Progressive star alignment across N frames using the median-length frame as anchor.
 * Returns a matrix of `N × W` where `-1` denotes a gap.
 */
function alignCorpus(
  frames: Buffer[],
  maxLen: number,
  suffixAnchorLen = 0
): {
  mode: 'fixed_length_direct' | 'needleman_wunsch_aligned';
  matrix: number[][];
} {
  const sameLength = frames.every((f) => f.length === frames[0].length);
  if (sameLength) {
    return {
      mode: 'fixed_length_direct',
      matrix: frames.map((f) => Array.from(f.values())),
    };
  }

  const allWithinMaxLen = frames.every((f) => f.length <= maxLen);
  const truncated = frames.map((f) => Array.from(f.subarray(0, Math.min(f.length, maxLen)).values()));

  // Preserve fixed-offset framing headers (constant magic/type bytes + deterministic 1-byte length field)
  // so Needleman-Wunsch does not pull header bytes into accidental value matches inside variable payloads.
  const minLen = truncated.reduce((m, a) => Math.min(m, a.length), Number.POSITIVE_INFINITY);
  let headerAnchorLen = 0;
  for (let col = 0; col < Math.min(minLen, 16); col++) {
    const vals = truncated.map((a) => a[col]);
    const allEqual = vals.every((v) => v === vals[0]);
    const deltas = frames.map((f, idx) => f.length - vals[idx]);
    const isExactLenByte =
      new Set(deltas).size === 1 && deltas[0] >= 0 && deltas[0] <= 16;
    if (allEqual || isExactLenByte) {
      headerAnchorLen = col + 1;
      if (isExactLenByte) break; // Length byte marks end of fixed prefix header
    } else {
      break;
    }
  }

  // Anchor verified trailing checksum bytes outside the variable-length middle payload
  // whenever all frames fit inside maxLen and leave at least 1 interior byte.
  const effectiveSuffixAnchor =
    allWithinMaxLen && suffixAnchorLen > 0 && minLen > headerAnchorLen + suffixAnchorLen
      ? suffixAnchorLen
      : 0;

  const tails = truncated.map((a) =>
    effectiveSuffixAnchor > 0
      ? a.slice(headerAnchorLen, a.length - effectiveSuffixAnchor)
      : a.slice(headerAnchorLen)
  );

  // Pick the median-length tail as star alignment anchor
  const sortedIdx = tails
    .map((arr, idx) => ({ idx, len: arr.length }))
    .sort((a, b) => a.len - b.len);
  const anchorIdx = sortedIdx[Math.floor(sortedIdx.length / 2)].idx;

  const consensus = [...tails[anchorIdx]];
  const pairwise: Array<{ alignedRef: number[]; alignedTarget: number[] }> = [];

  for (let k = 0; k < tails.length; k++) {
    if (k === anchorIdx) {
      pairwise.push({ alignedRef: [...consensus], alignedTarget: [...consensus] });
    } else {
      pairwise.push(needlemanWunschAlign(consensus, tails[k]));
    }
  }

  // Merge pairwise alignments into a unified star matrix by tracking max gaps before each anchor position
  const anchorLen = consensus.length;
  const maxGapsBefore = new Array<number>(anchorLen + 1).fill(0);
  const perFrameGaps: number[][][] = pairwise.map(() =>
    Array.from({ length: anchorLen + 1 }, () => [])
  );
  const perFrameAnchorCol: number[][] = pairwise.map(() => new Array<number>(anchorLen).fill(-1));

  for (let k = 0; k < pairwise.length; k++) {
    const { alignedRef, alignedTarget } = pairwise[k];
    let anchorPos = 0;
    for (let pos = 0; pos < alignedRef.length; pos++) {
      if (alignedRef[pos] === -1) {
        perFrameGaps[k][anchorPos].push(alignedTarget[pos]);
      } else {
        perFrameAnchorCol[k][anchorPos] = alignedTarget[pos];
        anchorPos++;
      }
    }
    for (let slot = 0; slot <= anchorLen; slot++) {
      if (perFrameGaps[k][slot].length > maxGapsBefore[slot]) {
        maxGapsBefore[slot] = perFrameGaps[k][slot].length;
      }
    }
  }

  const matrix: number[][] = [];
  for (let k = 0; k < pairwise.length; k++) {
    const row: number[] = truncated[k].slice(0, headerAnchorLen);
    for (let slot = 0; slot <= anchorLen; slot++) {
      const inserts = perFrameGaps[k][slot];
      for (const b of inserts) row.push(b);
      for (let pad = inserts.length; pad < maxGapsBefore[slot]; pad++) row.push(-1);
      if (slot < anchorLen) {
        row.push(perFrameAnchorCol[k][slot]);
      }
    }
    if (effectiveSuffixAnchor > 0) {
      const suffixBytes = truncated[k].slice(truncated[k].length - effectiveSuffixAnchor);
      for (const b of suffixBytes) row.push(b);
    }
    matrix.push(row);
  }

  return { mode: 'needleman_wunsch_aligned', matrix };
}

interface ColumnProfile {
  col: number;
  presentValues: number[];
  gapCount: number;
  distinctValues: Set<number>;
  entropy: number;
  isConstant: boolean;
  constantByte?: number;
  isMonotonicCounter: boolean;
  counterStep?: number;
  isZeroPadding: boolean;
  isLikelyLength: { target: 'total_length' | 'remaining_bytes' | 'payload_bytes'; offsetDelta: number } | null;
}

function profileColumns(matrix: number[][], frames: Buffer[]): ColumnProfile[] {
  const width = matrix[0]?.length ?? 0;
  const n = frames.length;
  const profiles: ColumnProfile[] = [];

  for (let col = 0; col < width; col++) {
    const presentValues: number[] = [];
    let gapCount = 0;
    const distinctValues = new Set<number>();
    for (let row = 0; row < n; row++) {
      const v = matrix[row][col];
      if (v === -1) {
        gapCount++;
      } else {
        presentValues.push(v);
        distinctValues.add(v);
      }
    }

    const entropy = shannonEntropy(presentValues);
    const isConstant = gapCount === 0 && distinctValues.size === 1 && presentValues.length === n;
    const constantByte = isConstant ? presentValues[0] : undefined;
    const isZeroPadding = isConstant && (constantByte === 0x00 || constantByte === 0xff);

    // Check monotonic counter (strictly constant non-zero delta mod 256)
    let isMonotonicCounter = false;
    let counterStep: number | undefined;
    if (gapCount === 0 && presentValues.length >= 3 && distinctValues.size >= 3) {
      const step0 = (presentValues[1] - presentValues[0] + 256) % 256;
      if (step0 > 0 && step0 <= 16) {
        let allMatch = true;
        for (let i = 2; i < presentValues.length; i++) {
          if ((presentValues[i] - presentValues[i - 1] + 256) % 256 !== step0) {
            allMatch = false;
            break;
          }
        }
        if (allMatch) {
          isMonotonicCounter = true;
          counterStep = step0;
        }
      }
    }

    // Check if column encodes a 1-byte length relationship (especially when frame lengths vary!)
    let isLikelyLength: ColumnProfile['isLikelyLength'] = null;
    if (gapCount === 0 && presentValues.length >= 3) {
      const uniqueFrameLengths = new Set(frames.map((f) => f.length));
      // Check against total frame length or remaining bytes after this offset
      const deltas = frames.map((f, idx) => f.length - presentValues[idx]);
      const uniqueDeltas = new Set(deltas);
      if (uniqueDeltas.size === 1) {
        const delta = deltas[0];
        if (uniqueFrameLengths.size >= 2 && delta >= 0 && delta <= 16) {
          if (delta === 0) {
            isLikelyLength = { target: 'total_length', offsetDelta: 0 };
          } else if (delta === col + 1) {
            isLikelyLength = { target: 'remaining_bytes', offsetDelta: delta };
          } else {
            isLikelyLength = { target: 'payload_bytes', offsetDelta: delta };
          }
        }
      }
    }

    profiles.push({
      col,
      presentValues,
      gapCount,
      distinctValues,
      entropy,
      isConstant,
      constantByte,
      isMonotonicCounter,
      counterStep,
      isZeroPadding,
      isLikelyLength,
    });
  }

  return profiles;
}

/**
 * Scores a candidate field span [startCol, endCol) using Rissanen MDL:
 *   L(M_field) = header descriptor overhead + role parameters
 *   L(D_field | M_field) = exact residual coding bits across all N frames
 */
function scoreFieldSpan(
  fieldIndex: number,
  startCol: number,
  endCol: number,
  matrix: number[][],
  frames: Buffer[],
  profiles: ColumnProfile[],
  forceRole?: InferredFieldRole,
  checksumHint?: 'crc16_modbus' | 'crc16_ccitt' | 'sum8' | 'xor8'
): MdlFieldRule {
  const n = frames.length;
  const spanLen = endCol - startCol;

  // Extract each frame's slice for this aligned span (omitting gaps)
  const slices: Buffer[] = [];
  let minLen = Number.POSITIVE_INFINITY;
  let maxLen = 0;
  const allBytes: number[] = [];

  for (let row = 0; row < n; row++) {
    const bytes: number[] = [];
    for (let c = startCol; c < endCol; c++) {
      const v = matrix[row][c];
      if (v !== -1) {
        bytes.push(v);
        allBytes.push(v);
      }
    }
    const buf = Buffer.from(bytes);
    slices.push(buf);
    if (buf.length < minLen) minLen = buf.length;
    if (buf.length > maxLen) maxLen = buf.length;
  }

  if (!Number.isFinite(minLen)) minLen = 0;
  const variableLength = minLen !== maxLen;
  const hexSet = new Set(slices.map((s) => s.toString('hex')));
  const entropy = shannonEntropy(allBytes);
  const firstProf = profiles[startCol];

  // Determine field role if not forced
  let role: InferredFieldRole = forceRole ?? 'variable_payload';
  let lengthRelation: MdlFieldRule['lengthRelation'];
  let counterStep: number | undefined;
  let checksumAlgorithm: MdlFieldRule['checksumAlgorithm'] = checksumHint;

  if (!forceRole) {
    if (checksumHint) {
      role = 'checksum_candidate';
    } else if (!variableLength && hexSet.size === 1) {
      const allZeroOrFF = slices[0].every((b) => b === 0x00 || b === 0xff);
      if (allZeroOrFF && startCol > 0) {
        role = 'padding';
      } else if (startCol === 0) {
        role = 'constant_magic';
      } else if (spanLen <= 2) {
        role = 'delimiter';
      } else {
        role = 'constant_magic';
      }
    } else if (spanLen === 1 && firstProf?.isLikelyLength) {
      role = 'length_field';
      lengthRelation = {
        target: firstProf.isLikelyLength.target,
        offsetDelta: firstProf.isLikelyLength.offsetDelta,
        endianness: 'BE',
      };
    } else if (spanLen === 1 && firstProf?.isMonotonicCounter) {
      role = 'sequence_counter';
      counterStep = firstProf.counterStep;
    } else if (
      !variableLength &&
      spanLen <= 2 &&
      hexSet.size > 1 &&
      hexSet.size <= Math.min(8, Math.max(2, Math.floor(n * 0.55)))
    ) {
      role = 'enum_tag';
    } else {
      role = 'variable_payload';
    }
  }

  // Per-field schema descriptor overhead in L(M):
  //   role tag (3 bits) + boundary/length parameter (13 bits) = 16 bits base penalty per field!
  // This explicitly penalizes over-fragmentation (e.g. splitting 1 byte per field).
  const FIELD_HEADER_BITS = 16;
  let modelBits = FIELD_HEADER_BITS;
  let residualBits = 0;
  let rationale = '';

  switch (role) {
    case 'constant_magic':
    case 'delimiter':
    case 'padding': {
      // Model stores the constant literal once (8 bits/byte); residual is 0 bits per frame!
      modelBits += spanLen * 8;
      residualBits = 0;
      rationale = `Constant ${spanLen}-byte ${role} (${slices[0].toString('hex')}) across all ${n} frames; 0 residual bits.`;
      break;
    }
    case 'length_field': {
      // Model stores relation kind + offsetDelta (10 bits); residual is 0 bits because length is deterministic from frame payload!
      modelBits += 10;
      residualBits = 0;
      rationale = `Deterministic 1-byte length field (${lengthRelation?.target ?? 'payload_bytes'}, delta=${lengthRelation?.offsetDelta ?? 0}).`;
      break;
    }
    case 'sequence_counter': {
      // Model stores initial value (8 bits) + step (4 bits); residual is 0 bits for exact monotonic progression
      modelBits += 12;
      residualBits = 0;
      rationale = `Monotonic 1-byte counter (step=+${counterStep ?? 1}) across ${n} frames.`;
      break;
    }
    case 'checksum_candidate': {
      // Model stores checksum algorithm ID (4 bits); deterministic from preceding bytes -> 0 residual bits!
      modelBits += 4;
      residualBits = 0;
      rationale = `Verified trailing ${checksumAlgorithm ?? 'checksum'} across all ${n} frames; deterministic 0 residual bits.`;
      break;
    }
    case 'enum_tag': {
      // Model stores K distinct values codebook (K * spanLen * 8 bits); each frame codes index in log2(K) bits
      const k = Math.max(1, hexSet.size);
      modelBits += k * spanLen * 8 + 4;
      residualBits = n * log2Safe(k);
      rationale = `Discrete ${spanLen}-byte enum with ${k} distinct symbols across ${n} frames (${log2Safe(k).toFixed(2)} bits/frame).`;
      break;
    }
    case 'variable_payload':
    default: {
      // Model stores variable-length flag + empirical byte-distribution overhead
      const lengthOverhead = variableLength ? n * Math.ceil(log2Safe(maxLen - minLen + 2)) : 0;
      // Empirical entropy coding plus NML/parametric codebook cost when entropy < 7.2 bits/byte
      const rawBits = allBytes.length * 8;
      const entropyCodedBits = allBytes.length * entropy;
      const codebookBits = Math.min(256, new Set(allBytes).size) * 4;
      if (entropyCodedBits + codebookBits < rawBits) {
        modelBits += codebookBits + (variableLength ? 8 : 0);
        residualBits = entropyCodedBits + lengthOverhead;
      } else {
        modelBits += variableLength ? 8 : 0;
        residualBits = rawBits + lengthOverhead;
      }
      rationale = variableLength
        ? `Variable-length payload (${minLen}..${maxLen} bytes, H=${entropy.toFixed(2)} bits/byte).`
        : `Fixed ${spanLen}-byte variable field (H=${entropy.toFixed(2)} bits/byte, ${hexSet.size} unique values).`;
      break;
    }
  }

  return {
    fieldIndex,
    name: `${role}_${startCol}`,
    role,
    startOffset: startCol,
    length: spanLen,
    variableLength,
    minLength: minLen,
    maxLength: maxLen,
    constantHex: !variableLength && hexSet.size === 1 ? slices[0].toString('hex') : undefined,
    distinctValuesCount: hexSet.size,
    entropyBitsPerByte: Number(entropy.toFixed(4)),
    lengthRelation,
    counterStep,
    checksumAlgorithm,
    modelBits: Number(modelBits.toFixed(2)),
    residualBits: Number(residualBits.toFixed(2)),
    rationale,
  };
}

function parseSampleFrame(sample: Buffer | string, index: number): Buffer {
  if (Buffer.isBuffer(sample)) {
    if (sample.length === 0) {
      throw new Error(`MDL sample at index ${index} is empty.`);
    }
    if (sample.length > MAX_MDL_FRAME_BYTES) {
      throw new Error(
        `MDL sample at index ${index} (${sample.length} bytes) exceeds maximum frame limit of ${MAX_MDL_FRAME_BYTES} bytes.`
      );
    }
    return sample;
  }
  if (typeof sample !== 'string') {
    throw new Error(`MDL sample at index ${index} must be a Buffer or hexadecimal string.`);
  }
  const clean = sample.replace(/\s+/g, '');
  if (clean.length === 0) {
    throw new Error(`MDL hex sample at index ${index} is empty.`);
  }
  if (clean.length % 2 !== 0) {
    throw new Error(
      `Invalid hex sample at index ${index}: hexadecimal frame must have an even number of hex digits (got ${clean.length}).`
    );
  }
  if (!/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(
      `Invalid hex sample at index ${index}: contains non-hexadecimal characters.`
    );
  }
  if (clean.length / 2 > MAX_MDL_FRAME_BYTES) {
    throw new Error(
      `MDL sample at index ${index} (${clean.length / 2} bytes) exceeds maximum frame limit of ${MAX_MDL_FRAME_BYTES} bytes.`
    );
  }
  return Buffer.from(clean, 'hex');
}

function detectTrailingChecksum(
  frames: Buffer[],
  sameLength: boolean
): { length: number; algorithm: 'crc16_modbus' | 'crc16_ccitt' | 'sum8' | 'xor8' } | null {
  if (frames.length < 2) return null;
  if (frames.some((f) => f.length < 3)) return null;

  // Test CRC-16 Modbus (little-endian per Modbus RTU) and CRC-16 CCITT (big-endian)
  if (frames.every((f) => f.length >= 4)) {
    const crc16ModbusLE = frames.every((f) => ChecksumValidator.verifyTrailingChecksum(f, 'crc16_modbus', 'LE').valid);
    if (crc16ModbusLE) return { length: 2, algorithm: 'crc16_modbus' };
    const crc16CcittBE = frames.every((f) => ChecksumValidator.verifyTrailingChecksum(f, 'crc16_ccitt', 'BE').valid);
    if (crc16CcittBE) return { length: 2, algorithm: 'crc16_ccitt' };
  }

  // Test 1-byte XOR8 or SUM8 checksum (only if trailing byte varies so constants don't false-match)
  const lastBytes = new Set(frames.map((f) => f[f.length - 1]));
  if (lastBytes.size >= 2) {
    const xorOk = frames.every((f) => {
      let acc = 0;
      for (let i = 0; i < f.length - 1; i++) acc ^= f[i];
      return acc === f[f.length - 1];
    });
    if (xorOk && (sameLength || frames.every((f) => f.length >= 4))) {
      return { length: 1, algorithm: 'xor8' };
    }
    const sumOk = frames.every((f) => {
      let acc = 0;
      for (let i = 0; i < f.length - 1; i++) acc = (acc + f[i]) & 0xff;
      return acc === f[f.length - 1];
    });
    if (sumOk && (sameLength || frames.every((f) => f.length >= 4))) {
      return { length: 1, algorithm: 'sum8' };
    }
  }

  return null;
}

function buildCandidate(
  strategy: CompetingGrammarCandidate['strategy'],
  spans: Array<{ start: number; end: number; forceRole?: InferredFieldRole; checksumAlg?: 'crc16_modbus' | 'crc16_ccitt' | 'sum8' | 'xor8' }>,
  matrix: number[][],
  frames: Buffer[],
  profiles: ColumnProfile[],
  rawCorpusBits: number
): CompetingGrammarCandidate {
  const fields: MdlFieldRule[] = spans.map((sp, idx) =>
    scoreFieldSpan(idx, sp.start, sp.end, matrix, frames, profiles, sp.forceRole, sp.checksumAlg)
  );
  const modelBits = Number(fields.reduce((acc, f) => acc + f.modelBits, 0).toFixed(2));
  const residualBits = Number(fields.reduce((acc, f) => acc + f.residualBits, 0).toFixed(2));
  const totalMdlBits = Number((modelBits + residualBits).toFixed(2));
  const compressionGainPct =
    rawCorpusBits > 0 ? Number((((rawCorpusBits - totalMdlBits) / rawCorpusBits) * 100).toFixed(2)) : 0;

  return {
    candidateId: `cand_${strategy}`,
    strategy,
    fieldCount: fields.length,
    modelBits,
    residualBits,
    totalMdlBits,
    compressionGainPct,
    fields,
  };
}

/**
 * Reconstructs every frame byte-for-byte from a selected grammar + FrameResidualRecord[]
 * and verifies SHA-256 identity for 100% lossless round-trip fidelity.
 */
export function reconstructFramesFromMdlGrammar(
  grammar: MdlFieldRule[],
  residuals: FrameResidualRecord[]
): Buffer[] {
  return residuals.map((rec) => {
    const chunks: Buffer[] = [];
    const residualByIdx = new Map(rec.fieldResidualsHex.map((r) => [r.fieldIndex, r.residualHex]));
    for (const field of grammar) {
      const resHex = residualByIdx.get(field.fieldIndex);
      if (resHex !== undefined && resHex.length > 0) {
        chunks.push(Buffer.from(resHex, 'hex'));
      } else if (field.constantHex !== undefined && resHex === '') {
        // Constant field matched verbatim (0 residual stored)
        chunks.push(Buffer.from(field.constantHex, 'hex'));
      } else if (field.constantHex !== undefined && resHex === undefined) {
        chunks.push(Buffer.from(field.constantHex, 'hex'));
      }
    }
    return Buffer.concat(chunks);
  });
}

export class MdlBinaryGrammarInferenceEngine {
  private readonly storage?: StorageAdapter;
  private readonly history: Array<Omit<MdlGrammarInferenceReport, 'residuals'>> = [];

  constructor(storage?: StorageAdapter) {
    this.storage = storage;
  }

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const saved = await this.storage.list<Omit<MdlGrammarInferenceReport, 'residuals'>>(MDL_RUNS_NS);
    this.history.length = 0;
    const sorted = saved
      .filter((r) => Boolean(r?.runId))
      .sort((a, b) => a.executedAt.localeCompare(b.executedAt))
      .slice(-MAX_STORED_MDL_RUNS);
    this.history.push(...sorted);
  }

  getOverview() {
    const latest = this.history.length > 0 ? this.history[this.history.length - 1] : undefined;
    return {
      advisoryOrSandboxOnly: true as const,
      canBypassSecurityEngine: false as const,
      canBypassUral: false as const,
      totalRuns: this.history.length,
      latestRunId: latest?.runId ?? null,
      latestStrategy: latest?.selectedStrategy ?? null,
      latestCompressionGainPct: latest?.compressionGainPct ?? null,
      latestLosslessVerified: latest?.losslessProof.verified ?? null,
    };
  }

  getRecentRuns(limit = 10) {
    return this.history.slice(-Math.max(1, Math.min(limit, MAX_STORED_MDL_RUNS))).reverse();
  }

  /**
   * Infers the minimum-description-length binary field grammar across a corpus of frames.
   * Accepts hex strings or Buffer instances.
   */
  async inferGrammar(
    samples: Array<Buffer | string>,
    options: MdlInferenceOptions = {}
  ): Promise<MdlGrammarInferenceReport> {
    const started = performance.now();
    if (!Array.isArray(samples) || samples.length < 2) {
      throw new Error('MDL Binary Grammar Inference requires at least 2 non-empty binary frames.');
    }
    if (samples.length > MAX_MDL_FRAMES) {
      throw new Error(
        `MDL corpus size (${samples.length} frames) exceeds maximum limit of ${MAX_MDL_FRAMES} frames.`
      );
    }

    const frames = samples.map((s, idx) => parseSampleFrame(s, idx));

    const maxAlignLen = Math.min(MAX_ALIGNMENT_LENGTH, Math.max(32, options.maxAlignmentLength ?? MAX_ALIGNMENT_LENGTH));
    const rawCorpusBits = frames.reduce((acc, f) => acc + f.length * 8, 0);
    const sameLength = frames.every((f) => f.length === frames[0].length);

    // Detect trailing checksum BEFORE variable-length alignment so checksum bytes can be
    // anchored gap-free at the right edge of every aligned row.
    const trailingChecksum = detectTrailingChecksum(frames, sameLength);
    const aligned = alignCorpus(frames, maxAlignLen, trailingChecksum?.length ?? 0);
    const width = aligned.matrix[0]?.length ?? 0;
    const profiles = profileColumns(aligned.matrix, frames);

    const canAnchorChecksum =
      Boolean(trailingChecksum) &&
      width >= 3 &&
      frames.every((f) => f.length <= maxAlignLen) &&
      width > trailingChecksum!.length;
    const effectiveChecksum = canAnchorChecksum ? trailingChecksum : null;
    const bodyWidth = effectiveChecksum ? Math.max(1, width - effectiveChecksum.length) : width;

    // Candidate 1: Raw unsegmented baseline (1 single variable field covering whole frame)
    const candRaw = buildCandidate(
      'raw_unsegmented_baseline',
      [{ start: 0, end: width, forceRole: 'variable_payload' }],
      aligned.matrix,
      frames,
      profiles,
      rawCorpusBits
    );

    // Candidate 2: Per-byte overfitted model (1 field per aligned column — tests overfitting penalty!)
    const perByteSpans = Array.from({ length: width }, (_, col) => ({ start: col, end: col + 1 }));
    const candPerByte = buildCandidate(
      'per_byte_overfit',
      perByteSpans,
      aligned.matrix,
      frames,
      profiles,
      rawCorpusBits
    );

    // Candidate 3: Entropy-transition boundary clustering (splits wherever entropy changes >= 1.2 bits or constant<->variable)
    const entropySpans: Array<{ start: number; end: number }> = [];
    if (width > 0) {
      let spanStart = 0;
      for (let col = 1; col < width; col++) {
        const prev = profiles[col - 1];
        const curr = profiles[col];
        const boundary =
          prev.isConstant !== curr.isConstant ||
          prev.gapCount > 0 !== curr.gapCount > 0 ||
          Math.abs(prev.entropy - curr.entropy) >= 1.2;
        if (boundary) {
          entropySpans.push({ start: spanStart, end: col });
          spanStart = col;
        }
      }
      entropySpans.push({ start: spanStart, end: width });
    }
    const candEntropy = buildCandidate(
      'entropy_boundary_clustered',
      entropySpans,
      aligned.matrix,
      frames,
      profiles,
      rawCorpusBits
    );

    // Candidate 4: Role-clustered merged segmentation (merges contiguous constants, contiguous variable payloads, isolates counters/lengths/enums)
    const roleTag = (p: ColumnProfile): string => {
      if (p.isConstant) return p.isZeroPadding ? 'pad' : 'const';
      if (p.isLikelyLength) return 'len';
      if (p.isMonotonicCounter) return 'cnt';
      if (p.gapCount === 0 && p.distinctValues.size <= Math.min(6, Math.max(2, Math.floor(frames.length * 0.5)))) {
        return 'enum';
      }
      return 'var';
    };

    const buildRoleMergedSpans = (limitCol: number) => {
      const spans: Array<{ start: number; end: number; forceRole?: InferredFieldRole; checksumAlg?: 'crc16_modbus' | 'crc16_ccitt' | 'sum8' | 'xor8' }> = [];
      if (limitCol <= 0) return spans;
      let start = 0;
      let prevTag = roleTag(profiles[0]);
      for (let col = 1; col < limitCol; col++) {
        const currTag = roleTag(profiles[col]);
        // Length fields and counters remain 1-byte isolated; contiguous const/var/pad merge together
        const mustSplit =
          currTag !== prevTag ||
          prevTag === 'len' ||
          currTag === 'len' ||
          prevTag === 'cnt' ||
          currTag === 'cnt' ||
          prevTag === 'enum' ||
          currTag === 'enum';
        if (mustSplit) {
          spans.push({ start, end: col });
          start = col;
          prevTag = currTag;
        }
      }
      spans.push({ start, end: limitCol });
      return spans;
    };

    const candRoleMerged = buildCandidate(
      'mdl_role_merged',
      buildRoleMergedSpans(width),
      aligned.matrix,
      frames,
      profiles,
      rawCorpusBits
    );

    // Candidate 5: Length + checksum aware role-merged model
    const checksumSpans = buildRoleMergedSpans(bodyWidth);
    if (effectiveChecksum) {
      checksumSpans.push({
        start: bodyWidth,
        end: width,
        forceRole: 'checksum_candidate',
        checksumAlg: effectiveChecksum.algorithm,
      });
    }
    const candChecksumAware = buildCandidate(
      'length_and_checksum_aware',
      checksumSpans,
      aligned.matrix,
      frames,
      profiles,
      rawCorpusBits
    );

    const allCandidates: CompetingGrammarCandidate[] = [
      candRaw,
      candPerByte,
      candEntropy,
      candRoleMerged,
      candChecksumAware,
    ];

    // Objective MDL selection: minimize totalMdlBits = L(M) + L(D|M); tie-break by fewer fields (Occam's razor)
    const sortedCandidates = [...allCandidates].sort(
      (a, b) => a.totalMdlBits - b.totalMdlBits || a.fieldCount - b.fieldCount
    );
    const winner = sortedCandidates[0];

    // Build exact per-frame residual records for 100% lossless reconstruction
    // Note: if any frame exceeded maxAlignLen, append its untouched suffix on the final field residual.
    const residuals: FrameResidualRecord[] = frames.map((frame, frameIdx) => {
      const row = aligned.matrix[frameIdx];
      const fieldResidualsHex: Array<{ fieldIndex: number; residualHex: string }> = [];
      let consumedBytes = 0;

      for (const field of winner.fields) {
        const bytes: number[] = [];
        for (let c = field.startOffset; c < field.startOffset + field.length; c++) {
          const v = row[c];
          if (v !== -1) bytes.push(v);
        }
        consumedBytes += bytes.length;
        const sliceHex = Buffer.from(bytes).toString('hex');

        // For exact matching constants, omit redundant literal from residual (empty string signals "use grammar.constantHex")
        if (field.constantHex !== undefined && sliceHex === field.constantHex) {
          fieldResidualsHex.push({ fieldIndex: field.fieldIndex, residualHex: '' });
        } else {
          fieldResidualsHex.push({ fieldIndex: field.fieldIndex, residualHex: sliceHex });
        }
      }

      // Preserve any bytes beyond maxAlignLen losslessly on the last field
      if (consumedBytes < frame.length && fieldResidualsHex.length > 0) {
        const tailHex = frame.subarray(consumedBytes).toString('hex');
        const last = fieldResidualsHex[fieldResidualsHex.length - 1];
        const baseHex =
          last.residualHex === '' && winner.fields[last.fieldIndex]?.constantHex
            ? winner.fields[last.fieldIndex].constantHex!
            : last.residualHex;
        last.residualHex = baseHex + tailHex;
      }

      return {
        frameIndex: frameIdx,
        originalByteLength: frame.length,
        originalSha256: sha256Hex(frame),
        fieldResidualsHex,
      };
    });

    // Verify 100% bit-exact SHA-256 lossless reconstruction
    const reconstructed = reconstructFramesFromMdlGrammar(winner.fields, residuals);
    const frameChecks = frames.map((orig, idx) => {
      const origHash = sha256Hex(orig);
      const recHash = sha256Hex(reconstructed[idx]);
      return {
        frameIndex: idx,
        originalSha256: origHash,
        reconstructedSha256: recHash,
        byteExactMatch: origHash === recHash && orig.equals(reconstructed[idx]),
      };
    });
    const matchedFrames = frameChecks.filter((c) => c.byteExactMatch).length;

    const caveats: string[] = [];
    if (frames.length < 5) {
      caveats.push(
        `Small corpus (${frames.length} frames): constant vs. low-cardinality enum distinctions improve with >= 5–10 varied samples.`
      );
    }
    if (frames.some((f) => f.length > maxAlignLen)) {
      caveats.push(
        `One or more frames exceeded alignment window (${maxAlignLen}B); trailing bytes were preserved verbatim in residual storage.`
      );
    }

    const report: MdlGrammarInferenceReport = {
      runId: `mdl_${crypto.randomBytes(6).toString('hex')}`,
      executedAt: new Date().toISOString(),
      durationMs: Number((performance.now() - started).toFixed(3)),
      advisoryOrSandboxOnly: true,
      canBypassSecurityEngine: false,
      canBypassUral: false,
      corpusFrameCount: frames.length,
      rawCorpusBits,
      alignmentMode: aligned.mode,
      alignedWidth: width,
      selectedStrategy: winner.strategy,
      selectedGrammar: winner.fields,
      modelBits: winner.modelBits,
      residualBits: winner.residualBits,
      totalMdlBits: winner.totalMdlBits,
      compressionGainPct: winner.compressionGainPct,
      competingCandidates: sortedCandidates.map((c) => ({
        candidateId: c.candidateId,
        strategy: c.strategy,
        fieldCount: c.fieldCount,
        modelBits: c.modelBits,
        residualBits: c.residualBits,
        totalMdlBits: c.totalMdlBits,
        compressionGainPct: c.compressionGainPct,
        fieldSummary: c.fields.map((f) => `${f.role}[${f.startOffset}..${f.startOffset + f.length - 1}]`),
      })),
      residuals,
      losslessProof: {
        verified: matchedFrames === frames.length,
        totalFrames: frames.length,
        matchedFrames,
        frameChecks,
      },
      caveats,
    };

    if (options.persist !== false) {
      const { residuals: _omit, ...summary } = report;
      this.history.push(summary);
      const evicted: Array<Omit<MdlGrammarInferenceReport, 'residuals'>> = [];
      if (this.history.length > MAX_STORED_MDL_RUNS) {
        evicted.push(...this.history.splice(0, this.history.length - MAX_STORED_MDL_RUNS));
      }
      if (this.storage) {
        await this.storage.set(MDL_RUNS_NS, report.runId, summary);
        for (const old of evicted) {
          await this.storage.delete(MDL_RUNS_NS, old.runId);
        }
      }
    }

    return report;
  }
}
