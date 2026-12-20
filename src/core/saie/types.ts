import { SdimAssuranceTier } from '../sdim/types.js';

export const SAIE_SPEC_VERSION = '1.0.0';

export type SaieEvaluationMode = 'live_measured' | 'controlled_benchmark';

export type SaieDeviceComputeProfile = 'full_trainer' | 'lightweight_edge' | 'inference_only';

/**
 * Hard-coded, immutable security governance invariants enforced by SAIE.
 * Machine learning outputs are strictly advisory and can NEVER independently mutate
 * or bypass authoritative SoSC security, identity, federation, or arbitration engines.
 */
export interface SaieSecurityBoundaryPolicy {
  readonly advisoryOnly: true;
  readonly canOverrideDeviceAuth: false;
  readonly canOverrideCryptographicTrust: false;
  readonly canElevatePermissions: false;
  readonly canModifyFederationMembership: false;
  readonly canOverrideLeaseOwnership: false;
  readonly canBypassArbitrationSecurity: false;
  readonly canBypassAccessControls: false;
}

export const SAIE_SECURITY_BOUNDARY_POLICY: SaieSecurityBoundaryPolicy = Object.freeze({
  advisoryOnly: true,
  canOverrideDeviceAuth: false,
  canOverrideCryptographicTrust: false,
  canElevatePermissions: false,
  canModifyFederationMembership: false,
  canOverrideLeaseOwnership: false,
  canBypassArbitrationSecurity: false,
  canBypassAccessControls: false,
});

export interface SaieTelemetryObservation {
  observationId?: string;
  timestamp?: string;
  sourceNodeId: string;
  sourceAuthenticated: boolean;
  systemId?: string;
  capabilityId?: string;
  resourceKey?: string;
  rttMs?: number;
  cpuLoadNorm?: number; // 0..1+
  memoryUtilizationPct?: number; // 0..100
  consecutiveFailures?: number;
  activeLeaseCount?: number;
  queueDepth?: number;
  contended?: boolean;
  connectivityDegraded?: boolean;
  resourceShortage?: boolean;
  eventKind?: string;
}

export interface SaieOutcomeFeedback {
  feedbackId?: string;
  timestamp?: string;
  actorId: string;
  sourceNodeId: string;
  systemId: string;
  capabilityId: string;
  resourceKey?: string;
  actionType:
    | 'orchestration_step'
    | 'capability_failover'
    | 'capability_verify'
    | 'lease_arbitration'
    | 'peer_sync'
    | 'security_attestation'
    | 'protocol_decode';
  succeeded: boolean;
  latencyMs: number;
  contentionOccurred?: boolean;
  recoveryMs?: number;
  errorCode?: string;
  contextFeatures?: {
    memoryUtilizationPct?: number;
    cpuLoadNorm?: number;
    rttMs?: number;
    assuranceTier?: SdimAssuranceTier;
  };
  note?: string;
}

export interface SaieCandidateInput {
  nodeId: string;
  systemId: string;
  capabilityId: string;
  verificationStatus: 'DECLARED' | 'AVAILABLE' | 'VERIFIED' | 'UNAVAILABLE';
  authorized: boolean;
  revoked?: boolean;
  suspended?: boolean;
  memoryUtilizationPct: number;
  cpuLoadNorm?: number;
  rttMs?: number | null;
  consecutiveFailures?: number;
  activeLeaseCount?: number;
  contendedResourceCount?: number;
  assuranceTier?: SdimAssuranceTier;
  hardwareBacked?: boolean;
  challengeLivenessVerified?: boolean;
}

export interface SaieRankedCandidate {
  nodeId: string;
  systemId: string;
  capabilityId: string;
  eligible: boolean;
  excludedReason?: string;
  compositeScore: number; // 0..1
  baselineRuleScore: number; // 0..1 (static rule comparison)
  predictedAvailability: number;
  predictedConnectivityRisk: number;
  predictedResourceShortageRisk: number;
  historicalSuccessRate: number;
  historicalSamples: number;
  sdimAssuranceWeight: number;
  rationale: string[];
}

export interface SaieRankAssignmentResult {
  recommendationId: string;
  evaluatedAt: string;
  evaluationMode: SaieEvaluationMode;
  inferenceLatencyMs: number;
  advisoryOnly: true;
  ranked: SaieRankedCandidate[];
  excluded: SaieRankedCandidate[];
  optimalCombinationSummary: string;
}

export interface SaiePredictionReport {
  nodeId: string;
  evaluatedAt: string;
  connectivityDegradationRisk: number; // 0..1
  resourceShortageRisk: number; // 0..1
  predictedNextMemoryPct: number;
  predictedNextRttMs: number;
  anomalyDetected: boolean;
  anomalyScoreZ: number;
  riskLevel: 'nominal' | 'elevated' | 'high';
  recommendedAdvisoryAction: string;
}

export interface SaieResourceArbitrationAdvisory {
  resourceKey: string;
  evaluatedAt: string;
  predictedContentionRisk: number; // 0..1
  observedConflictRate: number;
  recommendedPolicy: 'shared' | 'serialized' | 'exclusive_reject';
  recommendedTtlSeconds: number;
  advisoryOnly: true;
  rationale: string;
}

export interface SaieRecurringPattern {
  patternKey: string;
  fromEvent: string;
  toEvent: string;
  occurrences: number;
  transitionProbability: number;
  classification: 'healthy_flow' | 'contention_loop' | 'degradation_cascade' | 'operational_pattern';
  advisoryInsight: string;
}

export interface SaieInefficiencyAlert {
  alertId: string;
  detectedAt: string;
  severity: 'info' | 'warning' | 'critical';
  targetId: string;
  category: 'connectivity_drift' | 'resource_shortage' | 'low_reliability_provider' | 'contention_hotspot' | 'poisoning_blocked';
  summary: string;
  recommendedAction: string;
}

export interface SaieFederatedUpdatePayload {
  updateId: string;
  peerNodeId: string;
  deviceProfile: SaieDeviceComputeProfile;
  sampleCount: number;
  baseModelVersion: string;
  connectivityWeights: number[];
  connectivityBias: number;
  shortageWeights: number[];
  shortageBias: number;
  capturedAt: string;
}

export interface SaieFederatedAggregationResult {
  roundId: string;
  executedAt: string;
  acceptedPeers: string[];
  rejectedUpdates: Array<{ peerNodeId: string; reason: string }>;
  newModelVersionId: string | null;
  byzantineGuardTriggered: boolean;
  summary: string;
}

export interface SaieModelValidationReport {
  validatedAt: string;
  passed: boolean;
  prequentialAccuracy: number;
  brierScore: number;
  sampleCount: number;
  reason: string;
}

export interface SaieModelVersionSnapshot {
  versionId: string;
  createdAt: string;
  reason: string;
  active: boolean;
  validated: boolean;
  validationReport: SaieModelValidationReport;
  weights: {
    connectivity: { weights: number[]; bias: number; samples: number };
    shortage: { weights: number[]; bias: number; samples: number };
    rankerRewardWeights: number[];
  };
}

export interface SaiePoisoningRejectionRecord {
  rejectionId: string;
  timestamp: string;
  sourceNodeId: string;
  category: 'unauthenticated_source' | 'nan_or_infinite_feature' | 'extreme_outlier_clipped' | 'byzantine_federated_update' | 'revoked_peer_source';
  reason: string;
}

export interface SaieBenchmarkMetrics {
  evaluationMode: 'controlled_benchmark';
  executedAt: string;
  scenarioDescription: string;
  episodes: number;
  predictionAccuracy: {
    baselineRulePct: number;
    saieLearnedPct: number;
    deltaPct: number;
  };
  coordinationEfficiency: {
    baselineSuccessRatePct: number;
    saieSuccessRatePct: number;
    deltaPct: number;
  };
  resourceContentionAvoidance: {
    baselineConflictRatePct: number;
    saieConflictRatePct: number;
    reductionPct: number;
  };
  failoverRecoveryQuality: {
    baselineOptimalPickPct: number;
    saieOptimalPickPct: number;
    deltaPct: number;
  };
  latencyAndOverhead: {
    inferenceAvgMs: number;
    inferenceP50Ms: number;
    inferenceP95Ms: number;
    trainingStepAvgUs: number;
    estimatedModelMemoryKb: number;
  };
}

export interface SaieLearningEffectivenessMetrics {
  evaluationMode: 'live_measured';
  status: 'insufficient_live_samples' | 'measured';
  totalVerifiedOutcomes: number;
  windowSizeEachHalf: number;
  earlyWindowSuccessRatePct: number | null;
  recentWindowSuccessRatePct: number | null;
  successRateDeltaPct: number | null;
  earlyWindowAvgLatencyMs: number | null;
  recentWindowAvgLatencyMs: number | null;
  latencyDeltaMs: number | null;
  earlyWindowContentionRatePct: number | null;
  recentWindowContentionRatePct: number | null;
  contentionDeltaPct: number | null;
  summary: string;
}

