import { EvidenceCitation, EvidenceState } from '../udide/types.js';

export type IntelligenceMode =
  | 'single_intelligence'
  | 'independent_research'
  | 'collaborative_council'
  | 'evidence_verification'
  | 'technical_design'
  | 'continuous_knowledge';

export const ALL_INTELLIGENCE_MODES: readonly IntelligenceMode[] = [
  'single_intelligence',
  'independent_research',
  'collaborative_council',
  'evidence_verification',
  'technical_design',
  'continuous_knowledge',
] as const;

export type AiProviderVendor =
  | 'google_gemini'
  | 'openai'
  | 'anthropic'
  | 'local_llm'
  | 'custom_compatible'
  | 'sosc_local_evidence';

export type DataSharingPolicy = 'local_only' | 'redacted_technical' | 'full_non_secret';

export interface AiProviderConfig {
  providerId: string;
  displayName: string;
  vendor: AiProviderVendor;
  modelId: string;
  enabled: boolean;
  isExternalCloud: boolean;
  requiresCredentials: boolean;
  requiredEnvVars: string[];
  credentialsConfigured: boolean;
  status: 'available' | 'unconfigured_credentials' | 'disabled' | 'error';
  maxCostUsdPerSession: number;
  maxContextChars: number;
  timeoutMs: number;
  dataSharingPolicy: DataSharingPolicy;
  allowedModes: IntelligenceMode[];
  notes: string;
}

export interface StructuredModelClaim {
  claimText: string;
  category: 'capability' | 'protocol' | 'hardware' | 'compatibility' | 'security' | 'architecture' | 'limitation';
  supportingUrls: string[];
  applicableVersion?: string;
  /** Model self-reported confidence; NEVER treated as independent verification. */
  modelSelfConfidence?: number;
}

export interface ModelContribution {
  providerId: string;
  displayName: string;
  vendor: AiProviderVendor;
  modelId: string;
  round: number;
  status: 'succeeded' | 'unconfigured_credentials' | 'blocked_by_data_policy' | 'timeout' | 'cancelled' | 'budget_exceeded' | 'error';
  latencyMs: number;
  estimatedCostUsd: number;
  proposedAnswer: string;
  technicalClaims: StructuredModelClaim[];
  supportingSources: Array<{ title: string; url?: string; note?: string }>;
  assumptions: string[];
  uncertainties: string[];
  identifiedLimitations: string[];
  alternativeApproaches: string[];
  suggestedVerificationMethods: string[];
  challengedPeerPoints: string[];
  revisionsMade: string[];
  error?: string;
}

export type ReconciledEvidenceClassification =
  | 'independently_corroborated'
  | 'primary_documentation'
  | 'multiple_secondary_sources'
  | 'single_source_echo'
  | 'conflicting'
  | 'unverified_hypothesis'
  | 'unsupported'
  | 'outdated'
  | 'requires_practical_validation'
  | 'unknown';

export interface ReconciledClaim {
  claimId: string;
  statement: string;
  classification: ReconciledEvidenceClassification;
  evidenceState: EvidenceState;
  supportingModels: string[];
  dissentingModels: string[];
  distinctSourceUrls: string[];
  sharedSingleSourceWarning: boolean;
  evidenceQualityScore: number;
  rationale: string;
  udideCitations: EvidenceCitation[];
  disagreementSummary?: string;
}

export interface ConsolidatedIntelligenceResponse {
  directAnswer: string;
  areasOfAgreement: string[];
  areasOfDisagreement: string[];
  strongestSupportingEvidence: Array<{
    statement: string;
    classification: ReconciledEvidenceClassification;
    sources: string[];
  }>;
  alternativeApproaches: string[];
  remainingUncertainties: string[];
  practicalVerificationNextSteps: string[];
  originalSourceReferences: Array<{
    title: string;
    url?: string;
    provider: string;
    authority?: string;
  }>;
  evidenceBasedConfidence: 'high_verified' | 'moderate_corroborated' | 'low_documented_only' | 'unverified_hypothesis' | 'disputed';
  confidenceRationale: string;
  executionAuthorityNotice: 'Advisory intelligence only — never grants permissions or executes hardware operations.';
}

export interface CollaborativeDiscussionRound {
  roundNumber: number;
  startedAt: string;
  completedAt: string;
  contributions: ModelContribution[];
  converged: boolean;
  roundSummary: string;
}

export interface CollaborativeSessionRequest {
  prompt: string;
  mode?: IntelligenceMode | 'auto';
  providerIds?: string[];
  deviceRef?: string;
  entityId?: string;
  includeUdideResearch?: boolean;
  maxDiscussionRounds?: number;
  budgetLimitUsd?: number;
  timeoutMs?: number;
  stopOnConsensus?: boolean;
  dataSharingOverride?: DataSharingPolicy;
  actorId?: string;
}

export interface CollaborativeSession {
  sessionId: string;
  mode: IntelligenceMode;
  recommendedMode: IntelligenceMode;
  modeRecommendationReason: string;
  prompt: string;
  redactedPromptForExternal: string;
  redactionNotes: string[];
  deviceRef?: string;
  actorId: string;
  participatingProviderIds: string[];
  maxDiscussionRounds: number;
  roundsCompleted: number;
  stoppedReason: 'completed' | 'consensus_reached' | 'max_rounds_reached' | 'budget_limit_reached' | 'cancelled' | 'single_model_mode';
  budgetLimitUsd: number;
  estimatedTotalCostUsd: number;
  cancelled: boolean;
  independentContributions: ModelContribution[];
  discussionRounds: CollaborativeDiscussionRound[];
  reconciledClaims: ReconciledClaim[];
  consolidated: ConsolidatedIntelligenceResponse;
  udideResearchSessionId?: string;
  candidateClaimIds: string[];
  createdAt: string;
  completedAt: string;
}

export interface CollaborativeGovernanceConfig {
  defaultMaxDiscussionRounds: number;
  hardCapDiscussionRounds: number;
  defaultSessionBudgetUsd: number;
  defaultTimeoutMs: number;
  defaultExternalDataSharing: DataSharingPolicy;
  allowBackgroundContinuousKnowledge: boolean;
  backgroundResearchRateLimitPerHour: number;
  retentionDays: number;
}

export interface ModelTurnInput {
  prompt: string;
  systemInstruction: string;
  mode: IntelligenceMode;
  round: number;
  contextSummary: string;
  peerResponses?: Array<{
    providerId: string;
    displayName: string;
    proposedAnswer: string;
    claims: StructuredModelClaim[];
    assumptions: string[];
    uncertainties: string[];
  }>;
  signal?: AbortSignal;
}

export interface ModelProviderResult {
  proposedAnswer: string;
  technicalClaims: StructuredModelClaim[];
  supportingSources: Array<{ title: string; url?: string; note?: string }>;
  assumptions: string[];
  uncertainties: string[];
  identifiedLimitations: string[];
  alternativeApproaches: string[];
  suggestedVerificationMethods: string[];
  challengedPeerPoints: string[];
  revisionsMade: string[];
  estimatedCostUsd: number;
}
