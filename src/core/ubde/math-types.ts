import type { Endianness, UbdeChecksumAlgorithm, UbdeFormatId } from './types.js';
import type { ProvisionalCodecCandidate } from './semantic-types.js';

export type MathematicalConfidenceClass =
  | 'verified'
  | 'probable'
  | 'speculative'
  | 'undecodable_with_current_methods';

export type DataNatureClassification =
  | 'recognized_compression'
  | 'unknown_compressed_structure'
  | 'encoded_structured'
  | 'obfuscated_transform'
  | 'possible_encrypted_data'
  | 'hash_or_digest_candidate'
  | 'incomplete_or_corrupted'
  | 'high_entropy_ambiguous';

export interface BinaryFingerprint {
  byteLength: number;
  bitLength: number;
  sha256: string;
  zeroBits: number;
  oneBits: number;
  bitBalanceRatio: number; // 0.5 = balanced
  shannonEntropyBits: number; // 0..8
  conditionalEntropyBits: number; // H(X_t | X_{t-1}), 0..8
  entropyDropBits: number; // shannon - conditional (high => structured/Markov)
  chiSquaredUniformity: number; // lower => closer to uniform random
  printableAsciiRatio: number;
  nullByteRatio: number;
  uniqueByteCount: number;
  zlibCompressedRatio: number; // compressed/raw; < 0.85 indicates redundancy
  dominantPeriods: Array<{ lag: number; matchRatio: number }>;
  alignmentHints: Array<{ wordSizeBytes: 2 | 4 | 8; alignedZeroScore: number }>;
  detectedMagicSignatures: Array<{ signature: string; category: 'compression' | 'executable' | 'container' | 'encoding' | 'protocol'; detail: string }>;
  repeatingMotifs: Array<{ hex: string; count: number; offsets: number[] }>;
}

export interface MathematicalTransformStep {
  kind: 'xor_byte' | 'xor_repeating' | 'add_mod256' | 'affine_mod256' | 'rol_bits' | 'reverse_bits' | 'nibble_swap' | 'base64_decode' | 'hex_decode' | 'base32_decode' | 'gzip_decompress' | 'deflate_decompress';
  paramDescription: string;
  paramValue?: number | string;
}

export interface MathematicalHypothesisResult {
  hypothesisId: string;
  method:
    | 'known_codec'
    | 'compression_layer'
    | 'base_encoding'
    | 'xor_transform'
    | 'modular_arithmetic'
    | 'bitwise_transform'
    | 'numeric_sequence'
    | 'polynomial_checksum'
    | 'structural_framing'
    | 'prefix_entropy_coding'
    | 'composite_transform';
  description: string;
  transforms: MathematicalTransformStep[];
  recoveredFormat?: UbdeFormatId | 'utf8_text' | 'numeric_array' | 'framed_checksum_record';
  score: number; // 0..1
  confidence: MathematicalConfidenceClass;
  roundTripVerified: boolean;
  reconstructionMatchRatio: number; // 0..1
  evidence: string[];
  decodedPreview?: unknown;
  polynomialOrRecurrence?: {
    kind: 'arithmetic' | 'geometric' | 'linear_recurrence_order2' | 'crc_polynomial' | 'modular_sum';
    formula: string;
    residualError: number;
  };
}

export interface ExhaustiveAnalysisBudget {
  maxTimeMs: number;
  maxHypotheses: number;
  maxTransformDepth: number;
  maxInputBytes: number;
}

export const DEFAULT_EXHAUSTIVE_BUDGET: Readonly<ExhaustiveAnalysisBudget> = Object.freeze({
  maxTimeMs: 400,
  maxHypotheses: 600,
  maxTransformDepth: 2,
  maxInputBytes: 64 * 1024,
});

export interface DataNatureAssessment {
  classification: DataNatureClassification;
  confidence: number;
  encryptionLikelihood: 'low' | 'moderate' | 'high';
  compressionLikelihood: 'low' | 'moderate' | 'high';
  reasons: string[];
  caveat: string;
}

export interface ExhaustiveAnalysisReport {
  analysisId: string;
  createdAt: string;
  fingerprint: BinaryFingerprint;
  natureAssessment: DataNatureAssessment;
  methodsAttempted: string[];
  hypothesesEvaluated: number;
  searchSpaceCoverage: {
    budget: ExhaustiveAnalysisBudget;
    elapsedMs: number;
    budgetExhausted: boolean;
    stoppedReason: string;
  };
  topCandidates: MathematicalHypothesisResult[];
  overallConfidence: MathematicalConfidenceClass;
  unresolvedAmbiguities: string[];
  recommendedNextExperiments: string[];
  generatedProvisionalCandidate?: ProvisionalCodecCandidate;
  researchRecordId?: string;
}

export interface DifferentialSampleInput {
  sampleId?: string;
  rawBuffer: Buffer;
  /** Optional known input variable value (e.g. temperature=24.0, counter=1) for correlation inference. */
  variables?: Record<string, number | string | boolean>;
}

export interface DifferentialBitByteMap {
  offset: number;
  constant: boolean;
  xorMaskHex: string;
  constantBitMaskHex: string;
  toggledBitCount: number;
  toggledBitIndices: number[]; // bit 7 (MSB) .. bit 0 (LSB)
  partOfMultiByteField?: string;
}

export interface CrossSampleAlignmentSummary {
  variableLengthsDetected: boolean;
  minSampleLength: number;
  maxSampleLength: number;
  commonPrefixBytes: number;
  commonSuffixBytes: number;
  variableRegionOffset?: number;
  detectedLengthPrefixOffset?: number;
  detectedLengthPrefixWidth?: 1 | 2;
  note: string;
}

export interface DifferentialInferredField {
  offset: number;
  length: number;
  changeFrequency: number; // 0..1
  role:
    | 'constant_magic'
    | 'counter'
    | 'timestamp'
    | 'bit_flags'
    | 'correlated_metric'
    | 'checksum_or_hash_tail'
    | 'length_prefix'
    | 'variable_length_payload'
    | 'variable_data';
  inferredType: 'bytes' | 'uint8' | 'uint16' | 'uint32' | 'uint64' | 'float16' | 'float32' | 'float64' | 'ascii';
  endianness: Endianness;
  correlatedVariable?: string;
  correlationR?: number;
  verifiedChecksumAlgorithm?: UbdeChecksumAlgorithm;
  confidence: MathematicalConfidenceClass;
  confidenceScore?: number; // 0..1 calibrated numeric confidence
  includesConstantHighBytes?: boolean;
  toggledBitIndices?: number[];
  variableWidthRange?: { minLength: number; maxLength: number };
  preservedOriginalOffsets?: number[];
  evidence: string;
}

export interface DifferentialAnalysisReport {
  analysisId: string;
  createdAt: string;
  sampleCount: number;
  commonByteLength: number;
  variableLengthsDetected: boolean;
  constantByteCount: number;
  changingByteCount: number;
  constantBytesAbsorbedIntoMultiByteFields?: number;
  constantMaskHex: string;
  bitLevelDiffs?: DifferentialBitByteMap[];
  crossSampleAlignment?: CrossSampleAlignmentSummary;
  avalancheAssessment?: {
    meanBitFlipRatio: number;
    localizedChangeRatio: number;
    assessment: 'localized_structured_changes' | 'moderate_diffusion' | 'avalanche_like_diffusion';
    note: string;
  };
  inferredFields: DifferentialInferredField[];
  validationAgainstHeldOut?: {
    tested: boolean;
    fieldsConsistent: number;
    fieldsTotal: number;
  };
  provisionalCandidate?: ProvisionalCodecCandidate;
  summary: string;
}

export interface LearnedMathematicalPattern {
  patternId: string;
  name: string;
  transforms: MathematicalTransformStep[];
  innerFormat?: string;
  verifiedCount: number;
  lastUsedAt: string;
  provenance: 'verified_pattern' | 'experimental_pattern';
}

export interface UnsolvedResearchRecord {
  researchId: string;
  createdAt: string;
  updatedAt: string;
  status: 'open' | 'partially_explained' | 'resolved';
  sourceLabel?: string;
  sampleSha256List: string[];
  sampleHexPreviews: string[];
  latestFingerprint: BinaryFingerprint;
  natureAssessment: DataNatureAssessment;
  knownFacts: string[];
  methodsTested: string[];
  discoveredRelationships: string[];
  unresolvedAmbiguities: string[];
  recommendedExperiments: string[];
  revisitCount: number;
  resolvedByCodecId?: string;
}
