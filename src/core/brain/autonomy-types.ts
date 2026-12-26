// ============================================================================
// SoSC CENTRAL INTELLIGENCE — GRADUATED AUTONOMY, BCI & AUTONOMOUS TASK TYPES
// ============================================================================
// Preserves the strict SoSC architectural invariant:
//   Knowledge != Capability != Authority
//   AI exercises user-delegated authority strictly inside revocable envelopes
//   enforced by SecurityEngine and URAL — NEVER grants itself authority.
// ============================================================================

export type AutonomyLevel = 0 | 1 | 2 | 3 | 4 | 5;

export type DelegatedAutonomyLevel = 0 | 1 | 2 | 3 | 4;

export type AutonomyDomain =
  | 'connectivity'
  | 'operations'
  | 'coordination'
  | 'intelligence'
  | 'federation'
  | 'monitoring'
  | 'security';

export type DelegatedScope = 'read' | 'discover' | 'connect' | 'execute';

export type BciCognitiveStage =
  | 'observe'
  | 'understand'
  | 'plan'
  | 'coordinate'
  | 'execute';

export type NeuralFaceState =
  | 'idle'
  | 'listening'
  | 'thinking'
  | 'speaking'
  | 'processing'
  | 'alert';

/**
 * Non-overridable action denylist: these operations ALWAYS escalate to Level 5
 * human approval regardless of configured autonomy level or envelope.
 */
export const ALWAYS_ESCALATE_ACTIONS: readonly string[] = [
  'revoke_identity',
  'revoke_untrusted_peer',
  'grant_permission',
  'firmware_flash',
  'factory_reset',
  'delete_system',
  'modify_security_policy',
  'modify_autonomy_envelope',
];

export const VALID_AUTONOMY_DOMAINS: readonly AutonomyDomain[] = [
  'connectivity',
  'operations',
  'coordination',
  'intelligence',
  'federation',
  'monitoring',
  'security',
];

export const VALID_DELEGATED_SCOPES: readonly DelegatedScope[] = [
  'read',
  'discover',
  'connect',
  'execute',
];

export interface DelegatedAuthorityEnvelope {
  envelopeId: string;
  label: string;
  grantedByOperatorId: string;
  createdAt: string;
  updatedAt: string;
  expiresAt: string | null;
  revokedAt?: string;
  revocationReason?: string;
  /** Maximum autonomy level delegated under this envelope (0..4; 5 always escalates) */
  maxAutonomyLevel: DelegatedAutonomyLevel;
  allowedDomains: AutonomyDomain[];
  allowedActionKinds: string[];
  allowedTargetSystemIds: string[];
  allowedScopes: DelegatedScope[];
  limits: {
    maxStepsPerTask: number;
    maxConcurrentTasks: number;
    maxRetriesPerStep: number;
    maxTaskDurationMs: number;
  };
  /** Non-overridable denylist merged with ALWAYS_ESCALATE_ACTIONS */
  alwaysEscalateActions: string[];
}

export interface EnvelopeEvaluationRequest {
  domain: AutonomyDomain;
  actionKind: string;
  requiredLevel: AutonomyLevel;
  targetSystemId?: string;
  requiredScopes: string[];
  stepIndex?: number;
  activeTasksCount?: number;
  envelopeId?: string;
}

export interface EnvelopeEvaluationResult {
  allowedAutonomously: boolean;
  requiresEscalation: boolean;
  effectiveLevel: AutonomyLevel;
  matchedEnvelopeId?: string;
  reason: string;
  denialCode?:
    | 'always_escalate_action'
    | 'no_matching_envelope'
    | 'envelope_revoked'
    | 'envelope_expired'
    | 'level_exceeded'
    | 'domain_not_allowed'
    | 'action_not_allowed'
    | 'target_not_allowed'
    | 'scope_not_allowed'
    | 'step_limit_exceeded'
    | 'concurrency_limit_exceeded';
}

export type AutonomousTaskStatus =
  | 'queued'
  | 'observing'
  | 'planning'
  | 'awaiting_approval'
  | 'executing'
  | 'verifying'
  | 'recovering'
  | 'paused'
  | 'completed'
  | 'cancelled'
  | 'failed';

export type AutonomousTaskStepStatus =
  | 'pending'
  | 'running'
  | 'awaiting_approval'
  | 'verified'
  | 'recovered'
  | 'skipped'
  | 'cancelled'
  | 'failed';

export interface AutonomousTaskStep {
  stepId: string;
  index: number;
  title: string;
  stage: BciCognitiveStage;
  domain: AutonomyDomain;
  actionKind: string;
  requiredLevel: AutonomyLevel;
  targetSystemId?: string;
  requiredScopes: string[];
  status: AutonomousTaskStepStatus;
  attempts: number;
  startedAt?: string;
  completedAt?: string;
  outcomeSummary?: string;
  verificationEvidence?: string;
  escalationId?: string;
}

export interface AutonomousTask {
  taskId: string;
  threadId?: string;
  objective: string;
  domain: AutonomyDomain;
  priority: 'operator_interactive' | 'live_coordination' | 'background_monitoring';
  requestedByOperatorId: string;
  envelopeId?: string;
  status: AutonomousTaskStatus;
  activeStage: BciCognitiveStage;
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
  recoveryReason?: string;
  steps: AutonomousTaskStep[];
  heldLeaseIds: string[];
  citations: BciExplanationCitation[];
  summary: string;
}

export interface BciExplanationCitation {
  citationId: string;
  sourceSubsystem: string;
  provenance: 'verified' | 'observed' | 'inferred';
  summary: string;
  referenceId?: string;
  /** Forward-compatible hook for Computational Synthesis Phase 1 MachineReadableProvenanceEnvelope */
  provenanceEnvelopeId?: string;
}

export interface BciEscalationRecord {
  escalationId: string;
  taskId?: string;
  stepId?: string;
  threadId?: string;
  title: string;
  domain: AutonomyDomain;
  actionKind: string;
  targetSystemId?: string;
  requiredScopes: string[];
  rationale: string;
  denialReason: string;
  provenance: 'verified' | 'observed' | 'inferred';
  status: 'pending' | 'approved_once' | 'approved_envelope' | 'rejected';
  createdAt: string;
  resolvedAt?: string;
  resolvedBy?: string;
  resolutionNote?: string;
}

export interface BciConversationMessage {
  messageId: string;
  threadId: string;
  role: 'user' | 'assistant' | 'proactive';
  inputMode?: 'text' | 'voice';
  text: string;
  timestamp: string;
  sanitizedFlags?: string[];
  taskId?: string;
  escalationId?: string;
  stepSummaries?: string[];
  citations?: BciExplanationCitation[];
  faceState?: NeuralFaceState;
  cognitiveStage?: BciCognitiveStage;
}

export interface BciConversationThread {
  threadId: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  messageCount: number;
  lastMessagePreview: string;
  activeTaskIds: string[];
}

export interface ProactiveNotificationRecord {
  notificationId: string;
  dedupKey: string;
  severity: 'info' | 'warning' | 'critical';
  title: string;
  summary: string;
  sourceSubsystem: string;
  createdAt: string;
  escalationId?: string;
  taskId?: string;
  acknowledged: boolean;
}
