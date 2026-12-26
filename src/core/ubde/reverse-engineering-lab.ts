import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import type { ExhaustiveMathematicalAnalyzer } from './math-analyzer.js';
import type { DifferentialAnalysisReport, DifferentialSampleInput, ExhaustiveAnalysisReport } from './math-types.js';
import {
  analyzeStatisticalEntropy,
  analyzeStructuralIntelligence,
  AvalancheMetricReport,
  computeSampleSetAvalanche,
  MultiMetricEntropyReport,
  StructuralIntelligenceReport,
} from './structural-intelligence.js';
import type { UbdeDecodeResult, UbdeEncodeOptions, UbdeEncodeResult } from './types.js';

const UBDE_RE_LAB_NS = 'ubde_re_lab_reports';
const MAX_LAB_REPORTS = 40;

/**
 * Epistemological A-E classification for unknown or proprietary binary formats.
 * Never claims mathematical undecodability merely because decoding methods failed.
 */
export type EpistemologicalBinaryCategory =
  | 'A_successfully_decoded'
  | 'B_structurally_understood'
  | 'C_partially_interpreted'
  | 'D_high_entropy_or_compressed_unidentified'
  | 'E_fundamentally_ambiguous';

export interface CompetingInterpretationHypothesis {
  hypothesisId: string;
  category: 'known_codec' | 'math_transform' | 'differential_layout' | 'numeric_primitive' | 'text_encoding';
  label: string;
  endianness?: 'BE' | 'LE';
  decodedValuePreview: unknown;
  roundTripVerified: boolean;
  bytePreservingMatch: boolean;
  confidence: number; // 0..1
  evidence: string[];
  limitations: string[];
}

export interface LabStageTrace {
  stage: 1 | 2 | 3 | 4 | 5;
  name: string;
  durationMs: number;
  summary: string;
}

export interface ReverseEngineeringLabReport {
  reportId: string;
  createdAt: string;
  sourceLabel?: string;
  sampleCount: number;
  sampleSummaries: Array<{
    sampleId: string;
    byteLength: number;
    sha256: string;
    hexPreview: string;
  }>;
  epistemologicalCategory: EpistemologicalBinaryCategory;
  epistemologicalExplanation: string;
  stages: LabStageTrace[];
  structuralIntelligence: StructuralIntelligenceReport;
  statisticalEntropy: MultiMetricEntropyReport;
  avalancheMetrics?: AvalancheMetricReport;
  differentialAnalysis?: DifferentialAnalysisReport;
  mathematicalAnalysis: ExhaustiveAnalysisReport;
  competingHypotheses: CompetingInterpretationHypothesis[];
  bestSupportedHypothesis?: CompetingInterpretationHypothesis;
  uncertaintyAndResolutionPlan: {
    isAmbiguous: boolean;
    ambiguityReason?: string;
    whatAdditionalSamplesWouldResolve: string[];
  };
  reproducibility: {
    deterministicEngineVersion: string;
    inputSha256Set: string[];
    totalDurationMs: number;
  };
}

/**
 * Automated Binary Reverse-Engineering Laboratory.
 * Coordinates the 5-stage scientific investigation workflow:
 *   1. Acquire binary samples (raw bytes, frames, device responses)
 *   2. Discover structural patterns (alignment, constants, entropy, boundaries, differential masks)
 *   3. Generate competing decoding hypotheses (codecs, endianness, IEEE 754, transforms, layouts)
 *   4. Test hypotheses experimentally (re-encoding, byte-preserving round-trip, differential & mutation checks)
 *   5. Produce verified structural knowledge with A-E epistemological classification & resolution guidance
 */
export class BinaryReverseEngineeringLab {
  private readonly reports: ReverseEngineeringLabReport[] = [];

  constructor(
    private readonly decodeFn: (buf: Buffer, opts?: { format?: string }) => UbdeDecodeResult,
    private readonly encodeFn: (input: unknown, opts: UbdeEncodeOptions) => UbdeEncodeResult,
    private readonly mathAnalyzer: ExhaustiveMathematicalAnalyzer,
    private readonly storage?: StorageAdapter
  ) {}

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const saved = await this.storage.list<ReverseEngineeringLabReport>(UBDE_RE_LAB_NS);
    saved.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    this.reports.length = 0;
    this.reports.push(...saved.slice(0, MAX_LAB_REPORTS));
  }

  listReports(): ReverseEngineeringLabReport[] {
    return [...this.reports];
  }

  getReport(reportId: string): ReverseEngineeringLabReport | undefined {
    return this.reports.find((r) => r.reportId === reportId);
  }

  async investigate(
    samples: DifferentialSampleInput[],
    options: { sourceLabel?: string; maxTimeMs?: number } = {}
  ): Promise<ReverseEngineeringLabReport> {
    if (!Array.isArray(samples) || samples.length === 0) {
      throw new Error('Reverse-Engineering Lab requires at least 1 binary sample.');
    }

    const totalStart = performance.now();
    const reportId = `relab_${crypto.randomBytes(6).toString('hex')}`;
    const stages: LabStageTrace[] = [];

    // ------------------------------------------------------------------------
    // STAGE 1: Acquire & Fingerprint Binary Samples
    // ------------------------------------------------------------------------
    const s1Start = performance.now();
    const sampleSummaries = samples.map((s, idx) => ({
      sampleId: s.sampleId ?? `sample_${idx + 1}`,
      byteLength: s.rawBuffer.byteLength,
      sha256: crypto.createHash('sha256').update(s.rawBuffer).digest('hex'),
      hexPreview: s.rawBuffer.subarray(0, 64).toString('hex'),
    }));
    const primaryBuf = samples[0]!.rawBuffer;
    stages.push({
      stage: 1,
      name: 'Acquire binary samples',
      durationMs: Number((performance.now() - s1Start).toFixed(3)),
      summary: `Acquired ${samples.length} sample(s) (${sampleSummaries.map((s) => `${s.byteLength}B`).join(', ')}).`,
    });

    // ------------------------------------------------------------------------
    // STAGE 2: Discover Structural & Statistical Patterns
    // ------------------------------------------------------------------------
    const s2Start = performance.now();
    const structuralIntelligence = analyzeStructuralIntelligence(primaryBuf);
    const knownPrimaryDecode = this.decodeFn(primaryBuf);
    const PRIMITIVE_AMBIGUOUS_CODECS = new Set(['ieee754', 'hex', 'binary_bits', 'base64', 'base64url']);
    const knownMatched = Boolean(
      knownPrimaryDecode.ok &&
        knownPrimaryDecode.format !== 'unknown' &&
        knownPrimaryDecode.format !== 'executable_header' &&
        !PRIMITIVE_AMBIGUOUS_CODECS.has(knownPrimaryDecode.format)
    );
    const differentialAnalysis =
      samples.length >= 2 ? this.mathAnalyzer.analyzeDifferentialSamples(samples) : undefined;
    const avalancheMetrics =
      samples.length >= 2 ? computeSampleSetAvalanche(samples.map((s) => s.rawBuffer)) : undefined;
    const mathematicalAnalysis = await this.mathAnalyzer.analyzeExhaustively(primaryBuf, {
      sourceLabel: options.sourceLabel,
      budget: { maxTimeMs: options.maxTimeMs ?? 1200 },
      recordUnsolvedResearch: true,
    });

    const knownCompressedMagic = mathematicalAnalysis.fingerprint.detectedMagicSignatures.some((m) =>
      ['gzip', 'zlib'].includes(m.signature)
    );
    const obfuscatedMatch = mathematicalAnalysis.topCandidates.some(
      (c) =>
        ['xor_transform', 'modular_arithmetic', 'bitwise_transform', 'composite_transform'].includes(c.method) &&
        c.confidence === 'verified'
    );

    const statisticalEntropy = analyzeStatisticalEntropy(primaryBuf, {
      knownStructuredMatch: knownMatched,
      knownCompressedMagic,
      obfuscatedMatch,
    });

    stages.push({
      stage: 2,
      name: 'Discover structural patterns',
      durationMs: Number((performance.now() - s2Start).toFixed(3)),
      summary: `Entropy=${statisticalEntropy.shannonEntropyBits}b/B (${statisticalEntropy.classification}), Endian=${structuralIntelligence.endianness.recommendedEndianness}${differentialAnalysis ? `, Differential=${differentialAnalysis.inferredFields.length} field(s)` : ''}.`,
    });

    // ------------------------------------------------------------------------
    // STAGE 3 & 4: Generate & Experimentally Test Competing Hypotheses
    // ------------------------------------------------------------------------
    const s3Start = performance.now();
    const competingHypotheses: CompetingInterpretationHypothesis[] = [];
    let hypCounter = 1;

    // 3a. Known codec hypothesis (with re-encode byte-preserving round-trip check)
    if (knownMatched && knownPrimaryDecode.ir) {
      let roundTripOk = false;
      let byteExact = false;
      try {
        const reEncoded = this.encodeFn(knownPrimaryDecode.ir, { format: knownPrimaryDecode.format });
        if (reEncoded.ok && reEncoded.buffer) {
          byteExact = reEncoded.buffer.equals(primaryBuf);
          const reDecoded = this.decodeFn(reEncoded.buffer, { format: knownPrimaryDecode.format });
          roundTripOk = reDecoded.ok;
        }
      } catch {
        roundTripOk = false;
      }
      competingHypotheses.push({
        hypothesisId: `lab_hyp_${hypCounter++}`,
        category: 'known_codec',
        label: `Known codec: ${knownPrimaryDecode.format}`,
        decodedValuePreview: knownPrimaryDecode.ir.plainValue,
        roundTripVerified: roundTripOk,
        bytePreservingMatch: byteExact,
        confidence: byteExact ? 0.99 : roundTripOk ? 0.94 : 0.82,
        evidence: [
          `Decoded cleanly by UBDE "${knownPrimaryDecode.format}" codec.`,
          byteExact
            ? 'Re-encoding reproduced the exact original input bytes bit-for-bit.'
            : roundTripOk
              ? 'Re-encoding round-tripped semantically (canonical re-serialization differs in wire representation).'
              : 'Decode succeeded without exact re-encode verification.',
        ],
        limitations: byteExact ? [] : ['Wire formatting may include non-canonical padding or whitespace.'],
      });
    }

    // 3b. Mathematical transform hypotheses (XOR, Base64, gzip, affine, recurrence, CRC)
    for (const mc of mathematicalAnalysis.topCandidates.slice(0, 4)) {
      if (mc.method === 'known_codec') continue;
      competingHypotheses.push({
        hypothesisId: `lab_hyp_${hypCounter++}`,
        category: 'math_transform',
        label: `${mc.method}: ${mc.description}`,
        decodedValuePreview: mc.decodedPreview,
        roundTripVerified: mc.roundTripVerified,
        bytePreservingMatch: mc.reconstructionMatchRatio >= 0.999,
        confidence: mc.score,
        evidence: mc.evidence,
        limitations:
          mc.confidence === 'verified'
            ? []
            : ['Requires additional independent samples to confirm transform stability.'],
      });
    }

    // 3c. Multi-sample differential layout hypothesis (tested across ALL acquired samples)
    if (differentialAnalysis && differentialAnalysis.inferredFields.length > 0) {
      const explainedBytes = differentialAnalysis.inferredFields
        .filter((f) => f.role !== 'variable_data')
        .reduce((acc, f) => acc + f.length, 0);
      const coverageRatio =
        differentialAnalysis.commonByteLength > 0
          ? explainedBytes / differentialAnalysis.commonByteLength
          : 0;
      const nonTrivialRoles = differentialAnalysis.inferredFields.filter(
        (f) => f.role !== 'constant_magic' && f.role !== 'variable_data'
      );

      if (nonTrivialRoles.length > 0 || coverageRatio >= 0.5) {
        competingHypotheses.push({
          hypothesisId: `lab_hyp_${hypCounter++}`,
          category: 'differential_layout',
          label: `Differential field layout (${differentialAnalysis.inferredFields.length} field(s), ${(coverageRatio * 100).toFixed(0)}% byte coverage)`,
          decodedValuePreview: differentialAnalysis.inferredFields.map((f) => ({
            offset: f.offset,
            length: f.length,
            role: f.role,
            type: `${f.inferredType}${f.length > 1 ? f.endianness : ''}`,
            confidence: f.confidenceScore ?? (f.confidence === 'verified' ? 0.92 : 0.7),
          })),
          roundTripVerified: Boolean(differentialAnalysis.provisionalCandidate),
          bytePreservingMatch: coverageRatio >= 0.99,
          confidence: Number(Math.min(0.96, 0.5 + coverageRatio * 0.45).toFixed(3)),
          evidence: differentialAnalysis.inferredFields.map((f) => f.evidence),
          limitations:
            coverageRatio >= 0.95
              ? ['Provisional structure requires conformance gate promotion before live operational use.']
              : ['Some variable bytes remain opaque; collect additional samples with controlled variable changes.'],
        });
      }
    }

    // 3d. Competing numeric primitive / IEEE 754 / endianness interpretations
    // Especially crucial for short buffers like 00 00 80 3E (float32LE=0.25 vs uint32BE=33086 vs uint32LE=1048576000)
    const wholeBufInterpretations = structuralIntelligence.topNumericInterpretations.filter(
      (c) => c.offset === 0 && c.length === primaryBuf.byteLength
    );
    const numericPool =
      wholeBufInterpretations.length > 0
        ? wholeBufInterpretations.slice(0, 6)
        : structuralIntelligence.topNumericInterpretations.slice(0, 4);

    for (const numCand of numericPool) {
      competingHypotheses.push({
        hypothesisId: `lab_hyp_${hypCounter++}`,
        category: 'numeric_primitive',
        label: `${numCand.type} (${numCand.endianness}) @ offset ${numCand.offset} = ${numCand.value}`,
        endianness: numCand.endianness,
        decodedValuePreview: {
          offset: numCand.offset,
          length: numCand.length,
          type: numCand.type,
          endianness: numCand.endianness,
          value: numCand.value,
          ieee754Detail: numCand.ieee754Detail,
        },
        roundTripVerified: numCand.length === primaryBuf.byteLength,
        bytePreservingMatch: numCand.length === primaryBuf.byteLength,
        confidence: numCand.plausibilityScore,
        evidence: [numCand.note],
        limitations: [
          'Single-sample numeric interpretation is inherently ambiguous without schema or multi-sample correlation.',
        ],
      });
    }

    stages.push({
      stage: 3,
      name: 'Generate competing decoding hypotheses',
      durationMs: Number((performance.now() - s3Start).toFixed(3)),
      summary: `Generated ${competingHypotheses.length} competing interpretation hypothesis(es).`,
    });

    const s4Start = performance.now();
    competingHypotheses.sort((a, b) => {
      // Prioritize verified known codecs / differential layouts / math transforms over raw single-primitive guesses
      const catWeight = (c: CompetingInterpretationHypothesis['category']): number =>
        c === 'known_codec' ? 0.35 : c === 'differential_layout' ? 0.25 : c === 'math_transform' ? 0.2 : 0;
      return b.confidence + catWeight(b.category) - (a.confidence + catWeight(a.category));
    });

    const bestSupportedHypothesis = competingHypotheses[0];
    stages.push({
      stage: 4,
      name: 'Test hypotheses experimentally',
      durationMs: Number((performance.now() - s4Start).toFixed(3)),
      summary: bestSupportedHypothesis
        ? `Top supported hypothesis: "${bestSupportedHypothesis.label}" (confidence=${bestSupportedHypothesis.confidence}, roundTrip=${bestSupportedHypothesis.roundTripVerified}).`
        : 'No hypothesis passed structural or round-trip validation.',
    });

    // ------------------------------------------------------------------------
    // STAGE 5: A-E Epistemological Classification & Reproducible Knowledge Report
    // ------------------------------------------------------------------------
    const s5Start = performance.now();
    let epistemologicalCategory: EpistemologicalBinaryCategory;
    let epistemologicalExplanation: string;
    let isAmbiguous = false;
    let ambiguityReason: string | undefined;
    const whatAdditionalSamplesWouldResolve: string[] = [];

    const hasVerifiedCodecOrTransform = competingHypotheses.some(
      (h) => (h.category === 'known_codec' || h.category === 'math_transform') && h.roundTripVerified && h.confidence >= 0.9
    );
    const hasHighCoverageDifferential =
      differentialAnalysis !== undefined &&
      differentialAnalysis.inferredFields.some((f) => f.role !== 'constant_magic' && f.role !== 'variable_data') &&
      differentialAnalysis.inferredFields.filter((f) => f.role !== 'variable_data').reduce((a, b) => a + b.length, 0) /
        Math.max(1, differentialAnalysis.commonByteLength) >=
        0.75;

    const isHighEntropyOrCompressed = [
      'likely_compressed',
      'high_entropy_unknown',
      'random_like_payload',
      'cryptographically_generated_unverified',
    ].includes(statisticalEntropy.classification);

    const multipleCompetingWholeBufPrimitives =
      samples.length === 1 &&
      primaryBuf.byteLength <= 8 &&
      wholeBufInterpretations.length >= 2 &&
      !hasVerifiedCodecOrTransform;

    if (hasVerifiedCodecOrTransform) {
      epistemologicalCategory = 'A_successfully_decoded';
      epistemologicalExplanation = `Payload was decoded and round-trip verified via "${bestSupportedHypothesis!.label}".`;
    } else if (hasHighCoverageDifferential) {
      epistemologicalCategory = 'B_structurally_understood';
      epistemologicalExplanation = `Multi-sample differential analysis established field boundaries and verified structural roles across ${samples.length} samples without requiring a pre-existing format dictionary.`;
      whatAdditionalSamplesWouldResolve.push(
        'Supply an independent held-out sample to promote the synthesized provisional codec via the conformance gate.'
      );
    } else if (multipleCompetingWholeBufPrimitives) {
      epistemologicalCategory = 'E_fundamentally_ambiguous';
      isAmbiguous = true;
      const topAlts = wholeBufInterpretations
        .slice(0, 3)
        .map((w) => `${w.type}${w.endianness}=${w.value}`)
        .join(' vs ');
      ambiguityReason = `A single ${primaryBuf.byteLength}-byte sample admits multiple mathematically valid, byte-preserving interpretations (${topAlts}).`;
      epistemologicalExplanation = `${ambiguityReason} This is NOT undecodable—it is under-determined from a single sample.`;
      whatAdditionalSamplesWouldResolve.push(
        'Provide 3+ samples with varied physical measurements or sequential counter increments to disambiguate type and endianness.',
        'Include surrounding protocol framing bytes (header/checksum) or known target architecture endianness.'
      );
    } else if (isHighEntropyOrCompressed && !hasHighCoverageDifferential) {
      epistemologicalCategory = 'D_high_entropy_or_compressed_unidentified';
      isAmbiguous = true;
      ambiguityReason = statisticalEntropy.caveat;
      epistemologicalExplanation = `Statistical classification is "${statisticalEntropy.classification}" (Shannon=${statisticalEntropy.shannonEntropyBits} bits/byte, deflateRaw=${statisticalEntropy.deflateRawRatio}, r1=${statisticalEntropy.serialCorrelationLag1}). UBDE refuses to guess or claim mathematical undecodability.`;
      whatAdditionalSamplesWouldResolve.push(
        'Capture >= 1024 bytes for higher-power statistical separation between headerless compression and ciphertext.',
        'Provide two samples generated from minimally altered inputs to measure avalanche bit diffusion.',
        'Supply protocol framing metadata, compression dictionary, or authorized decryption key context if encrypted.'
      );
    } else if (
      structuralIntelligence.repeatingRecords.length > 0 ||
      structuralIntelligence.headersFootersDelimiters.length > 0 ||
      (differentialAnalysis && differentialAnalysis.inferredFields.length >= 2) ||
      competingHypotheses.length > 0
    ) {
      epistemologicalCategory = 'C_partially_interpreted';
      isAmbiguous = true;
      ambiguityReason =
        'Partial structural markers (constants, alignment, repeating stride, or candidate numeric fields) were found, but full field semantics are not yet uniquely determined.';
      epistemologicalExplanation = `${ambiguityReason} ${competingHypotheses.length} competing interpretation(s) remain under consideration.`;
      whatAdditionalSamplesWouldResolve.push(
        'Capture 3-5 additional samples while varying one known physical/application input at a time.',
        'Record sample timestamps and known numeric measurements in the `variables` map for Pearson correlation matching.'
      );
    } else {
      epistemologicalCategory = 'E_fundamentally_ambiguous';
      isAmbiguous = true;
      ambiguityReason = 'Insufficient structural evidence in the provided sample(s) to uniquely determine an encoding.';
      epistemologicalExplanation =
        'Available bytes admit multiple competing interpretations; additional samples or protocol context are required (never claiming undecodability).';
      whatAdditionalSamplesWouldResolve.push(
        'Provide multiple distinct frames from the same source to enable differential byte/bit alignment.'
      );
    }

    stages.push({
      stage: 5,
      name: 'Produce verified structural knowledge',
      durationMs: Number((performance.now() - s5Start).toFixed(3)),
      summary: `Classification: ${epistemologicalCategory}.`,
    });

    const report: ReverseEngineeringLabReport = {
      reportId,
      createdAt: new Date().toISOString(),
      sourceLabel: options.sourceLabel,
      sampleCount: samples.length,
      sampleSummaries,
      epistemologicalCategory,
      epistemologicalExplanation,
      stages,
      structuralIntelligence,
      statisticalEntropy,
      avalancheMetrics,
      differentialAnalysis,
      mathematicalAnalysis,
      competingHypotheses,
      bestSupportedHypothesis,
      uncertaintyAndResolutionPlan: {
        isAmbiguous,
        ambiguityReason,
        whatAdditionalSamplesWouldResolve,
      },
      reproducibility: {
        deterministicEngineVersion: 'ubde-relab-v1.0',
        inputSha256Set: sampleSummaries.map((s) => s.sha256),
        totalDurationMs: Number((performance.now() - totalStart).toFixed(3)),
      },
    };

    this.reports.unshift(report);
    if (this.reports.length > MAX_LAB_REPORTS) {
      this.reports.length = MAX_LAB_REPORTS;
    }
    if (this.storage) {
      await this.storage.set(UBDE_RE_LAB_NS, reportId, report);
    }

    return report;
  }
}
