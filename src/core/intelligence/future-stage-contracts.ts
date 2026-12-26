// ============================================================================
// SoSC STAGE 3–6 FUTURE INTELLIGENCE EXTENSION CONTRACTS (INTERFACES ONLY)
// ============================================================================
// Clean, zero-cycle TypeScript interfaces & architectural extension hooks for
// subsequent SoSC intelligence stages. These contracts intentionally define
// boundaries, safety invariants, and plugin signatures without prematurely
// implementing Stage 3–6 runtime engines inside Stage 2.
//
// Mandatory Invariant Across ALL Future Stages:
//   - Every search, fuzzing, novelty, self-directed investigation, or federated
//     learning module is STRICTLY advisory or sandbox-scoped.
//   - NO future stage plugin may bypass SecurityEngine authorization, SDIM
//     identity lifecycle checks, or URAL ResourceArbitrator leases.
// ============================================================================

export type FutureIntelligenceStageId =
  | 'stage_3_adaptive_search'
  | 'stage_4_sandboxed_fuzzing'
  | 'stage_5_novelty_and_investigation'
  | 'stage_6_federated_learning';

export interface MandatoryAuthorityGuardContract {
  /** Must always be true: stage plugins cannot bypass SecurityEngine or URAL */
  readonly advisoryOrSandboxOnly: true;
  readonly requiresSecurityEngineAuthorization: true;
  readonly requiresUralResourceArbitration: true;
  readonly forbidsRawProductionMutation: true;
}

// ----------------------------------------------------------------------------
// STAGE 3: Adaptive Evolutionary, Heuristic, Beam, MCTS & Bandit Search
// ----------------------------------------------------------------------------

export interface SearchCandidate<TGenome = unknown> {
  candidateId: string;
  generation: number;
  genome: TGenome;
  parentIds: string[];
  metadata?: Record<string, string | number | boolean>;
}

export interface SearchEvaluationResult {
  candidateId: string;
  score: number;
  metrics: Record<string, number>;
  valid: boolean;
  constraintViolations: string[];
  evaluatedAt: string;
}

export interface EvolutionarySearchConfig {
  strategy: 'evolutionary';
  populationSize: number;
  maxGenerations: number;
  mutationRate: number;
  crossoverRate: number;
  elitismCount: number;
  maxWallClockMs: number;
  deterministicSeed?: number;
}

export interface BeamSearchConfig {
  strategy: 'beam';
  beamWidth: number;
  maxDepth: number;
  pruningThreshold: number;
  maxEvaluations: number;
}

export interface MctsSearchConfig {
  strategy: 'mcts';
  explorationConstantC: number;
  maxSimulations: number;
  maxRolloutDepth: number;
  maxWallClockMs: number;
}

export interface BanditOptimizerConfig {
  strategy: 'bandit';
  algorithm: 'ucb1' | 'thompson_sampling' | 'exp3' | 'contextual_linucb';
  explorationWeight: number;
  minSamplesPerArm: number;
  decayFactor?: number;
}

export interface AdaptiveSearchStrategy<TGenome = unknown, TContext = Record<string, unknown>> {
  readonly strategyId: string;
  readonly stage: 'stage_3_adaptive_search';
  readonly guard: MandatoryAuthorityGuardContract;
  search(input: {
    context: TContext;
    initialCandidates: SearchCandidate<TGenome>[];
    config: EvolutionarySearchConfig | BeamSearchConfig | MctsSearchConfig;
    evaluate: (candidate: SearchCandidate<TGenome>) => Promise<SearchEvaluationResult>;
    abortSignal?: AbortSignal;
  }): Promise<{
    bestCandidate?: SearchCandidate<TGenome>;
    bestEvaluation?: SearchEvaluationResult;
    evaluationsRun: number;
    stoppedReason: 'completed' | 'budget_exhausted' | 'aborted' | 'converged';
  }>;
}

export interface BanditOptimizerContract<TArmId extends string = string> {
  readonly optimizerId: string;
  readonly stage: 'stage_3_adaptive_search';
  readonly guard: MandatoryAuthorityGuardContract;
  selectArm(input: {
    arms: TArmId[];
    contextFeatures?: Record<string, number>;
    config: BanditOptimizerConfig;
  }): Promise<{
    selectedArm: TArmId;
    expectedReward: number;
    explorationBonus: number;
    rationale: string;
  }>;
  recordReward(input: {
    arm: TArmId;
    reward: number;
    contextFeatures?: Record<string, number>;
    observedAt: string;
  }): Promise<void>;
}

// ----------------------------------------------------------------------------
// STAGE 4: Controlled Mutation & Differential Fuzzing (Strictly Sandboxed)
// ----------------------------------------------------------------------------

export type MutationOperatorKind =
  | 'bit_flip'
  | 'byte_splice'
  | 'length_boundary'
  | 'endian_swap'
  | 'checksum_recompute'
  | 'field_truncation'
  | 'structured_tlv_mutate';

export interface FuzzingBudgetPolicy {
  maxIterations: number;
  maxWallClockMs: number;
  maxPayloadBytes: number;
  maxMemoryMb: number;
  allowExternalNetwork: false;
  sandboxIsolationRequired: true;
}

export interface DifferentialTestObservation {
  caseId: string;
  inputHex: string;
  baselineCodecId: string;
  candidateCodecId: string;
  diverged: boolean;
  divergenceKind?: 'decode_mismatch' | 'encode_roundtrip_mismatch' | 'exception_asymmetry' | 'latency_spike';
  summary: string;
}

export interface SandboxedFuzzingHarness {
  readonly harnessId: string;
  readonly stage: 'stage_4_sandboxed_fuzzing';
  readonly guard: MandatoryAuthorityGuardContract;
  runCampaign(input: {
    seedPayloadsHex: string[];
    operators: MutationOperatorKind[];
    budget: FuzzingBudgetPolicy;
    targetFormatId: string;
    compareAgainstFormatId?: string;
    abortSignal?: AbortSignal;
  }): Promise<{
    campaignId: string;
    iterationsExecuted: number;
    uniqueFindings: DifferentialTestObservation[];
    coverageGainEstimate?: number;
    stoppedReason: 'completed' | 'budget_exhausted' | 'aborted';
  }>;
}

// ----------------------------------------------------------------------------
// STAGE 5: Novelty Detection & Self-Directed Sandbox Investigation
// ----------------------------------------------------------------------------

export interface NoveltySignal {
  signalId: string;
  domain: 'binary_structure' | 'protocol_behavior' | 'transport_topology' | 'operational_outcome';
  noveltyScore: number; // 0..1
  baselineRef?: string;
  observedAt: string;
  summary: string;
  evidenceRefs: string[];
}

export interface NoveltyDetectorContract {
  readonly detectorId: string;
  readonly stage: 'stage_5_novelty_and_investigation';
  readonly guard: MandatoryAuthorityGuardContract;
  evaluateNovelty(input: {
    domain: NoveltySignal['domain'];
    featureVector: Record<string, number>;
    payloadFingerprint?: string;
    contextTags?: string[];
  }): Promise<NoveltySignal>;
}

export interface SelfDirectedInvestigationProposal {
  proposalId: string;
  triggerSignalId: string;
  hypothesis: string;
  plannedSandboxExperiments: string[];
  estimatedCostMs: number;
  sandboxOnly: true;
  requiresOperatorApprovalForExternalAction: true;
  createdAt: string;
}

export interface SelfDirectedInvestigationContract {
  readonly investigatorId: string;
  readonly stage: 'stage_5_novelty_and_investigation';
  readonly guard: MandatoryAuthorityGuardContract;
  proposeInvestigation(signal: NoveltySignal): Promise<SelfDirectedInvestigationProposal>;
  executeSandboxedInvestigation(input: {
    proposal: SelfDirectedInvestigationProposal;
    maxWallClockMs: number;
    abortSignal?: AbortSignal;
  }): Promise<{
    proposalId: string;
    completed: boolean;
    provenance: 'inferred' | 'observed';
    findingsSummary: string;
    recommendedKnowledgeAssertions: Array<{
      subjectId: string;
      predicate: string;
      objectId: string;
      confidence: number;
    }>;
  }>;
}

// ----------------------------------------------------------------------------
// STAGE 6: Privacy-Preserving Federated Learning Exchange
// ----------------------------------------------------------------------------

export interface FederatedPrivacyPolicy {
  maxL2NormClip: number;
  differentialPrivacyEpsilon?: number;
  differentialPrivacyDelta?: number;
  requireEd25519Signature: true;
  forbidRawPayloadExport: true;
  outlierZScoreLimit: number;
}

export interface SignedFederatedModelDelta {
  deltaId: string;
  sourceNodeId: string;
  modelDomain: 'transport_reliability' | 'codec_recognition' | 'anomaly_scoring' | 'path_latency';
  baseModelVersion: string;
  parameterDeltas: Record<string, number>;
  sampleCount: number;
  l2Norm: number;
  createdAt: string;
  signatureAlgorithm: 'ed25519';
  signatureBase64: string;
}

export interface FederatedLearningExchangeContract {
  readonly exchangeId: string;
  readonly stage: 'stage_6_federated_learning';
  readonly guard: MandatoryAuthorityGuardContract;
  exportLocalDelta(input: {
    modelDomain: SignedFederatedModelDelta['modelDomain'];
    policy: FederatedPrivacyPolicy;
  }): Promise<SignedFederatedModelDelta>;
  verifyAndAggregateDeltas(input: {
    incomingDeltas: SignedFederatedModelDelta[];
    policy: FederatedPrivacyPolicy;
    verifyPeerSignature: (nodeId: string, payloadCanonicalJson: string, signatureBase64: string) => Promise<boolean>;
  }): Promise<{
    acceptedDeltaIds: string[];
    rejectedDeltas: Array<{ deltaId: string; reason: string }>;
    aggregatedWeights: Record<string, number>;
  }>;
}

// ----------------------------------------------------------------------------
// Extension Descriptor Registry (Pure Contract Metadata)
// ----------------------------------------------------------------------------

export interface FutureStagePluginDescriptor {
  stage: FutureIntelligenceStageId;
  pluginId: string;
  version: string;
  status: 'contract_defined' | 'registered_experimental' | 'active';
  description: string;
  guard: MandatoryAuthorityGuardContract;
}

export const STAGE_3_TO_6_CONTRACT_DESCRIPTORS: readonly FutureStagePluginDescriptor[] = [
  {
    stage: 'stage_3_adaptive_search',
    pluginId: 'contract.adaptive-search.evolutionary-beam-mcts-bandit',
    version: '1.0.0',
    status: 'contract_defined',
    description: 'Extensible interfaces for evolutionary, beam, MCTS, and contextual bandit optimization.',
    guard: {
      advisoryOrSandboxOnly: true,
      requiresSecurityEngineAuthorization: true,
      requiresUralResourceArbitration: true,
      forbidsRawProductionMutation: true,
    },
  },
  {
    stage: 'stage_4_sandboxed_fuzzing',
    pluginId: 'contract.sandboxed-fuzzing.mutation-differential',
    version: '1.0.0',
    status: 'contract_defined',
    description: 'Strictly isolated mutation and differential testing interfaces for protocol and codec hardening.',
    guard: {
      advisoryOrSandboxOnly: true,
      requiresSecurityEngineAuthorization: true,
      requiresUralResourceArbitration: true,
      forbidsRawProductionMutation: true,
    },
  },
  {
    stage: 'stage_5_novelty_and_investigation',
    pluginId: 'contract.novelty.self-directed-sandbox-investigation',
    version: '1.0.0',
    status: 'contract_defined',
    description: 'Novelty scoring and sandbox-first hypothesis investigation interfaces feeding inferred graph knowledge.',
    guard: {
      advisoryOrSandboxOnly: true,
      requiresSecurityEngineAuthorization: true,
      requiresUralResourceArbitration: true,
      forbidsRawProductionMutation: true,
    },
  },
  {
    stage: 'stage_6_federated_learning',
    pluginId: 'contract.federated-learning.signed-private-exchange',
    version: '1.0.0',
    status: 'contract_defined',
    description: 'Ed25519-signed, norm-clipped, outlier-rejected federated parameter exchange contracts.',
    guard: {
      advisoryOrSandboxOnly: true,
      requiresSecurityEngineAuthorization: true,
      requiresUralResourceArbitration: true,
      forbidsRawProductionMutation: true,
    },
  },
] as const;
