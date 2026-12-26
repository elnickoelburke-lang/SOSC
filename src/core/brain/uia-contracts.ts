/**
 * SoSC — Unified Intelligence Architecture (UIA v1.0) Interface Contracts.
 *
 * Pure TypeScript contract definitions for the frozen UIA v1.0 specification.
 * This module defines interfaces and types ONLY — it does not introduce any
 * additional intelligence engine or competing coordination authority.
 *
 * Architectural invariants encoded here:
 * 1. CentralApplicationBrain (CAB) remains the single coordination authority.
 * 2. SecurityEngine authorization and URAL resource arbitration are inseparable
 *    prerequisites for state-changing execution.
 * 3. Binary-first means evidence-led pathway selection, never blind binary transmission.
 * 4. Execution outcomes are explicitly separated from independent verification via the
 *    5-state terminal outcome model (`verified_success`, `executed_unverified`, `denied`,
 *    `failed`, `indeterminate`).
 */

export type UiaTerminalOutcome =
  | 'verified_success'
  | 'executed_unverified'
  | 'denied'
  | 'failed'
  | 'indeterminate';

export type UiaIntelligenceLayerRole =
  | 'conversational_intelligence'
  | 'operational_intelligence';

export type UiaPathwayKind =
  | 'binary_native'
  | 'protocol_framed'
  | 'usic_connector'
  | 'host_agent'
  | 'privilege_pathway'
  | 'fallback_verified';

export interface ConversationalTurnInput {
  turnId: string;
  sessionId: string;
  operatorId: string;
  utterance: string;
  receivedAt: string;
  contextSnapshot: SharedOperationalContextSnapshot;
}

export interface ConversationalIntentTranslation {
  turnId: string;
  summary: string;
  requiresOperationalExecution: boolean;
  intentRequest?: OperationalIntentRequest;
  clarifyingQuestions?: string[];
  hypotheses?: UnverifiedInvestigationHypothesis[];
  providerId: string;
  modelId: string;
  generatedAt: string;
}

export interface ConversationalExplanationInput {
  turnId: string;
  sessionId: string;
  operatorId: string;
  envelope: OperationalOutcomeEnvelope;
  contextSnapshot: SharedOperationalContextSnapshot;
}

/**
 * Layer 1 (Human-Facing Conversational Intelligence) Provider Contract.
 * Translates natural human intent into structured operational requests and explains
 * verified operational outcomes back to the human without ever holding direct
 * execution authority, permission-granting authority, or URAL lease authority.
 */
export interface ConversationalIntelligenceProvider {
  readonly providerId: string;
  readonly modelId: string;
  readonly layerRole: 'conversational_intelligence';
  readonly canBypassCab: false;
  readonly canGrantPermissions: false;
  readonly canAcquireUralLeases: false;

  translateIntent(input: ConversationalTurnInput): Promise<ConversationalIntentTranslation>;
  explainOutcome(input: ConversationalExplanationInput): Promise<{
    message: string;
    highlightedRisks: string[];
    suggestedNextSteps: string[];
    generatedAt: string;
  }>;
}

/**
 * Sanitized, read-only operational state snapshot shared across the Intelligence Interface
 * between Layer 1 (Conversational) and Layer 2 (SoSC Operational Intelligence).
 */
export interface SharedOperationalContextSnapshot {
  snapshotId: string;
  capturedAt: string;
  localNodeId: string;
  operatingMode: 'central' | 'hybrid' | 'local_fallback';
  sdimLifecycleState: string;
  connectedSystemCount: number;
  verifiedCapabilityCount: number;
  activeLeaseCount: number;
  pendingApprovalCount: number;
  recentOutcomeCounts: Record<UiaTerminalOutcome, number>;
  activeAlertSummaries: string[];
  grantsAuthority: false;
}

/**
 * Structured technical intent handed from Layer 1 (or operator controls) into Layer 2
 * (CAB + Operational Intelligence) for authorization, arbitration, pathway selection,
 * execution, and independent verification.
 */
export interface OperationalIntentRequest {
  intentId: string;
  correlationId: string;
  actorId: string;
  objective: string;
  targetSystemId?: string;
  targetDeviceId?: string;
  capabilityId?: string;
  operationId?: string;
  parameters: Record<string, unknown>;
  mutatesState: boolean;
  preferredPathway?: UiaPathwayKind;
  requireIndependentVerification: boolean;
  priority?: number;
  timeoutMs?: number;
  createdAt: string;
}

/**
 * Advisory-only hypothesis produced during investigation (e.g., unknown binary protocol
 * inference, anomaly triage, candidate remediation). Never executable without explicit
 * evidence verification, SecurityEngine authorization, and URAL arbitration.
 */
export interface UnverifiedInvestigationHypothesis {
  hypothesisId: string;
  createdAt: string;
  sourceLayer: UiaIntelligenceLayerRole;
  subjectId: string;
  statement: string;
  confidence: number;
  supportingEvidenceRefs: string[];
  requiredVerificationChecks: string[];
  executableDirectly: false;
  grantsAuthority: false;
}

/**
 * Auditable 6-stage operational receipt owned exclusively by CentralApplicationBrain (CAB).
 */
export interface SixStageExecutionReceipt {
  receiptId: string;
  cabDecisionId: string;
  correlationId: string;
  recordedAt: string;
  stage1Coordination: {
    authority: 'cab';
    sourcePath: string;
    selectedNodeId: string;
    selectedSystemId: string;
  };
  stage2Authorization: {
    checked: boolean;
    allowed: boolean;
    subjectSystemId: string;
    targetSystemId: string;
    capabilityId: string;
    requiredScopes: string[];
    auditRecordId?: string;
    denialReason?: string;
  };
  stage3Arbitration: {
    checked: boolean;
    granted: boolean;
    resourceKey?: string;
    leaseId?: string;
    denialReason?: string;
  };
  stage4AdaptiveCommunication: {
    pathwayKind: UiaPathwayKind;
    protocolId?: string;
    evidenceLedReason: string;
  };
  stage5Execution: {
    attempted: boolean;
    succeeded: boolean;
    durationMs: number;
    errorCode?: string;
    errorMessage?: string;
  };
  stage6IndependentVerification: {
    performed: boolean;
    verified: boolean;
    evidenceSummary: string;
  };
  terminalOutcome: UiaTerminalOutcome;
}

/**
 * Standardized outcome envelope returned by Layer 2 (Operational Intelligence) to Layer 1
 * (Conversational Intelligence) and operator interfaces.
 */
export interface OperationalOutcomeEnvelope {
  envelopeId: string;
  intentId: string;
  correlationId: string;
  terminalOutcome: UiaTerminalOutcome;
  summary: string;
  receipt: SixStageExecutionReceipt;
  output?: Record<string, unknown>;
  warnings: string[];
  completedAt: string;
}

/**
 * Proactive operational event emitted by Layer 2 (e.g., contention, revocation interrupt,
 * hardware fault, drift alert) for Layer 1 to communicate to the human operator.
 */
export interface ProactiveOperationalEvent {
  eventId: string;
  emittedAt: string;
  severity: 'info' | 'warning' | 'critical';
  category:
    | 'revocation_interrupt'
    | 'resource_contention'
    | 'connectivity_change'
    | 'verification_drift'
    | 'approval_required'
    | 'task_progress';
  subjectId?: string;
  summary: string;
  requiresHumanDecision: boolean;
  payload: Record<string, unknown>;
}
