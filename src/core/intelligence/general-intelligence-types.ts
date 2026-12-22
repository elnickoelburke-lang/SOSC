/**
 * SoSC General Intelligence Layer (GIL) — Domain-Independent Types
 *
 * Core Principle:
 *   Intelligence is general. Authority is specific. Execution is controlled.
 *
 * Strictly separates:
 *   1. What the intelligence knows (directly observed / verified facts)
 *   2. What the intelligence believes (inferred / hypothesized / corroborated claims)
 *   3. What the intelligence recommends (multi-criteria explainable options)
 *   4. What the intelligence is authorised to request (bounded advisory proposals)
 *   5. What the execution infrastructure is authorised to perform (live CAB/SDIM/SecurityEngine/URAL verdict)
 */

export type EpistemicOrigin =
  | 'physically_observed'
  | 'directly_observed'
  | 'verified'
  | 'inferred'
  | 'simulated';

export type IntelligenceCycleStage =
  | 'observe'
  | 'understand'
  | 'hypothesise'
  | 'verify'
  | 'reason'
  | 'recommend'
  | 'coordinate'
  | 'evaluate'
  | 'learn';

export const INTELLIGENCE_CYCLE_STAGES: IntelligenceCycleStage[] = [
  'observe',
  'understand',
  'hypothesise',
  'verify',
  'reason',
  'recommend',
  'coordinate',
  'evaluate',
  'learn',
];

export type ObservationSourceKind =
  | 'device'
  | 'software_service'
  | 'operational_event'
  | 'human_operator'
  | 'ai_model'
  | 'domain_adapter';

export interface ObservationRecord {
  observationId: string;
  domain: string;
  subjectRef: string;
  attributeKey: string;
  statement: string;
  structuredValue?: unknown;
  epistemicOrigin: EpistemicOrigin;
  isDirectObservation: boolean;
  sourceKind: ObservationSourceKind;
  sourceAdapterId: string;
  sourceActorId: string;
  confidence: number; // 0..1
  scope: string;
  observedAt: string;
  validUntilIso?: string;
  stale: boolean;
  staleReason?: string;
  contradictsObservationIds: string[];
  supersededById?: string;
  linkedEntityId?: string;
  grantsAuthority: false;
}

export interface HypothesisExplanation {
  explanationId: string;
  statement: string;
  distinguishingEvidenceRequired: string;
  supportingObservationIds: string[];
  refutingObservationIds: string[];
  confidence: number; // 0..1
}

export interface HypothesisVerificationRequest {
  requestId: string;
  requestedAt: string;
  requestedBy: string;
  method: 'read_only_probe' | 'operator_inspection' | 'cab_preflight_check' | 'isolated_conformance_test' | 'external_documentation';
  proposedCheck: string;
  requiredCapabilityId?: string;
  requiredOperationId?: string;
  permissionBoundaryNote: string;
  authorizedByLivePolicy: boolean;
  executed: false;
  status: 'requested' | 'completed' | 'denied_by_policy' | 'cancelled';
}

export interface HypothesisEvaluationEntry {
  evaluationId: string;
  evaluatedAt: string;
  evaluatedBy: string;
  outcome: 'supported' | 'refuted' | 'inconclusive' | 'revalidation_required';
  evidenceSummary: string;
  epistemicOrigin: EpistemicOrigin;
  supportingObservationIds: string[];
  resultingConfidence: number;
  selectedExplanationId?: string;
}

export interface HypothesisRecord {
  hypothesisId: string;
  domain: string;
  subjectRef: string;
  unknownCondition: string;
  explanations: HypothesisExplanation[];
  status:
    | 'open'
    | 'verification_requested'
    | 'supported'
    | 'refuted'
    | 'inconclusive'
    | 'stale_revalidation_required';
  confidence: number; // 0..1
  epistemicOrigin: 'inferred' | 'verified';
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  validUntilIso?: string;
  stale: boolean;
  staleReason?: string;
  verificationRequests: HypothesisVerificationRequest[];
  evaluations: HypothesisEvaluationEntry[];
  linkedObservationIds: string[];
  linkedEntityId?: string;
  grantsAuthority: false;
}

export interface DecisionCriteriaEvaluation {
  availableEvidenceSummary: string;
  evidenceStrength: 'strong_verified' | 'moderate_observed' | 'limited_inferred' | 'insufficient';
  objectiveAlignment: string;
  knownCapabilities: string[];
  operationalConstraints: string[];
  resourceAvailability: {
    checkedLive: boolean;
    contended: boolean;
    fenced: boolean;
    summary: string;
  };
  riskAndUncertainty: {
    riskLevel: 'low' | 'moderate' | 'high' | 'unknown';
    uncertainties: string[];
  };
  existingPermissions: {
    checkedLive: boolean;
    sdimLifecycleState: string;
    authorizedNow: boolean;
    missingScopes: string[];
    summary: string;
  };
  historicalOutcomes: {
    priorSuccessCount: number;
    priorFailureCount: number;
    lessonsReferenced: number;
    summary: string;
  };
}

export interface DecisionAlternativeOption {
  optionId: string;
  title: string;
  summary: string;
  tradeoffs: string;
  requiresExecution: boolean;
  estimatedRisk: 'low' | 'moderate' | 'high';
}

export interface EpistemicAuthoritySeparation {
  whatIntelligenceKnows: string[];
  whatIntelligenceBelieves: string[];
  whatIntelligenceRecommends: string;
  whatIntelligenceIsAuthorizedToRequest: string;
  whatExecutionInfrastructureIsAuthorizedToPerform: string;
  intelligenceImpliesPermission: false;
  autoExecutionEnabled: false;
}

export interface DecisionRecommendationRecord {
  recommendationId: string;
  domain: string;
  subjectRef: string;
  objective: string;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  proposedCapabilityId?: string;
  proposedOperationId?: string;
  proposedSystemId?: string;
  recommendedActionSummary: string;
  justification: string;
  confidence: number; // 0..1
  epistemicOrigin: 'inferred';
  requiresHumanApproval: true;
  autoExecuted: false;
  status:
    | 'proposed'
    | 'awaiting_operator_approval'
    | 'coordinated_via_cab_advisory'
    | 'executed_via_authorized_cab'
    | 'blocked_by_authority'
    | 'dismissed';
  criteria: DecisionCriteriaEvaluation;
  alternatives: DecisionAlternativeOption[];
  authoritySeparation: EpistemicAuthoritySeparation;
  collaborativeSessionId?: string;
  collaborativeDisagreements: string[];
  cabArbitrationVerdict?: Record<string, unknown>;
  coordinationOutcomeSummary?: string;
}

export interface ReflectionLessonRecord {
  lessonId: string;
  domain: string;
  subjectRef: string;
  operationRef: string;
  recommendationId?: string;
  hypothesisId?: string;
  expectedOutcome: string;
  actualOutcome: string;
  matchedExpectation: boolean;
  varianceSummary: string;
  lessonStatement: string;
  epistemicOrigin: EpistemicOrigin;
  confidence: number; // 0..1
  scope: string;
  recordedAt: string;
  validUntilIso?: string;
  stale: boolean;
  staleReason?: string;
  sourceProvenance: string;
  grantsAuthority: false;
}

export interface IntelligenceCycleSession {
  cycleId: string;
  domain: string;
  subjectRef: string;
  objective: string;
  readOnlyMode: boolean;
  currentStage: IntelligenceCycleStage;
  completedStages: IntelligenceCycleStage[];
  status: 'active' | 'paused_for_human' | 'terminated_by_operator' | 'completed_advisory';
  terminationReason?: string;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  observationIds: string[];
  hypothesisIds: string[];
  collaborativeSessionIds: string[];
  recommendationIds: string[];
  lessonIds: string[];
  stageNotes: Array<{
    stage: IntelligenceCycleStage;
    timestamp: string;
    actorId: string;
    note: string;
  }>;
}

export interface PendingApprovalSummary {
  approvalId: string;
  sourceSubsystem: 'eac' | 'are' | 'gil_recommendation';
  title: string;
  targetRef: string;
  riskOrReason: string;
  requestedAt: string;
  status: string;
}

export interface EnvironmentUnderstandingSnapshot {
  generatedAt: string;
  operatingMode: 'central' | 'hybrid' | 'local_fallback';
  executionCapabilityAvailable: boolean;
  intelligenceOperationalWithoutExecution: true;
  contents: {
    registeredSystemsCount: number;
    connectedSystemsCount: number;
    discoveredDevicesCount: number;
    utkiEntitiesCount: number;
    activeAdaptersCount: number;
    domainsRepresented: string[];
    items: Array<{
      id: string;
      name: string;
      kind: 'system' | 'device' | 'utki_entity' | 'domain_subject';
      domain: string;
      epistemicOrigin: EpistemicOrigin;
      status: string;
    }>;
  };
  relationships: {
    utkiEdgesCount: number;
    federatedPeersCount: number;
    links: Array<{
      from: string;
      to: string;
      relation: string;
      epistemicOrigin: EpistemicOrigin;
    }>;
  };
  capabilities: {
    verifiedLiveCount: number;
    documentedOnlyCount: number;
    unavailableOrUnverifiedCount: number;
    genericOperationsCount: number;
    verifiedCapabilityIds: string[];
  };
  operationalBehavior: {
    totalRecordedOperations: number;
    succeededOperations: number;
    failedOperations: number;
    activeLessonsCount: number;
    saieObservationsIngested: number;
    saieAlertsCount: number;
  };
  dependenciesAndConstraints: {
    sdimLifecycleState: string;
    sdimHardwareBacked: boolean;
    activeResourceLeasesCount: number;
    contendedResourcesCount: number;
    fencedResourcesCount: number;
    pendingApprovalsCount: number;
    authorityBoundaryNote: string;
  };
  unknownsAndContradictions: {
    openHypothesesCount: number;
    staleObservationsCount: number;
    contradictoryObservationsCount: number;
    conflictingEvidenceClaimsCount: number;
    staleLessonsCount: number;
    items: Array<{
      kind: 'open_hypothesis' | 'stale_observation' | 'contradictory_observation' | 'conflicting_claim' | 'stale_lesson';
      id: string;
      subjectRef: string;
      summary: string;
    }>;
  };
}

export interface DomainObservationAdapter {
  readonly adapterId: string;
  readonly displayName: string;
  readonly domain: string;
  readonly description: string;
  collectObservations(): Promise<
    Array<{
      subjectRef: string;
      attributeKey: string;
      statement: string;
      structuredValue?: unknown;
      epistemicOrigin: EpistemicOrigin;
      confidence: number;
      scope: string;
      validUntilIso?: string;
      linkedEntityId?: string;
    }>
  >;
}

export interface ReevaluationReport {
  evaluatedAt: string;
  newlyMarkedStaleObservations: number;
  newlyMarkedStaleHypotheses: number;
  newlyMarkedStaleLessons: number;
  contradictionPairsDetected: number;
  revalidationItems: Array<{
    kind: 'observation' | 'hypothesis' | 'lesson';
    id: string;
    subjectRef: string;
    reason: string;
  }>;
}
