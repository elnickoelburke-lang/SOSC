import { SdimAssuranceTier, SdimLifecycleState } from '../sdim/types.js';
import { SaieEvaluationMode } from '../saie/types.js';

export const EAC_SPEC_VERSION = '1.0.0';

export type EacPrivilegeLevel = 'standard' | 'elevated' | 'critical';

export type EacActionCategory =
  | 'device_operations'
  | 'connector_operations'
  | 'federation_operations'
  | 'security_identity'
  | 'orchestration_intelligence'
  | 'resource_arbitration';

export type EacLifecycleStageName =
  | 'receive_command'
  | 'sdim_identity_and_permissions'
  | 'saie_condition_assessment'
  | 'sosc_resource_coordination'
  | 'agent_subsystem_execution'
  | 'verify_and_record';

export type EacExecutionStatus =
  | 'awaiting_approval'
  | 'running'
  | 'completed'
  | 'partially_completed'
  | 'failed'
  | 'denied'
  | 'rejected';

export interface EacActionParameterSpec {
  name: string;
  label: string;
  type: 'string' | 'number' | 'boolean' | 'select';
  required: boolean;
  defaultValue?: string | number | boolean;
  options?: string[];
  description: string;
}

export interface EacActionDefinition {
  actionId: string;
  title: string;
  description: string;
  category: EacActionCategory;
  privilegeLevel: EacPrivilegeLevel;
  requiresApprovalByDefault: boolean;
  source: 'sosc_builtin' | 'registered_usic_operation';
  targetKind: 'local_node' | 'registered_system' | 'connector' | 'federated_peer' | 'resource' | 'platform';
  targetSystemId?: string;
  capabilityId?: string;
  operationId?: string;
  resourceKey?: string;
  ready: boolean;
  prerequisite?: string;
  parameters: EacActionParameterSpec[];
}

export interface EacCommandStepInput {
  actionId: string;
  targetSystemId?: string;
  targetNodeId?: string;
  parameters?: Record<string, unknown>;
}

export interface EacCommandSubmission {
  title?: string;
  intentSummary?: string;
  steps: EacCommandStepInput[];
  requestedBy: string;
  priority?: number;
  stopOnFailure?: boolean;
  elevationGrantId?: string;
  source?: 'operator_console' | 'device_operations' | 'automation_rule' | 'recovery_action';
  automationRuleId?: string;
}

export interface EacLifecycleStageRecord {
  stage: EacLifecycleStageName;
  status: 'passed' | 'blocked' | 'awaiting_approval' | 'failed' | 'skipped';
  timestamp: string;
  durationMs: number;
  summary: string;
  details?: Record<string, unknown>;
}

export interface EacSdimVerificationSummary {
  localNodeId: string;
  localLifecycleState: SdimLifecycleState;
  localAssuranceTier: SdimAssuranceTier;
  hardwareBacked: boolean;
  highestPrivilegeRequired: EacPrivilegeLevel;
  elevationRequired: boolean;
  elevationGrantId?: string;
  targetNodeChecks: Array<{
    nodeId: string;
    enrolled: boolean;
    revoked: boolean;
    challengeLivenessVerified: boolean;
    assuranceTier?: SdimAssuranceTier;
  }>;
  authorized: boolean;
  requiresExplicitApproval: boolean;
  reason: string;
}

export interface EacSaieAssessmentSummary {
  advisoryOnly: true;
  evaluationMode: SaieEvaluationMode;
  predictedDegradationRisk: number;
  predictedShortageRisk: number;
  topRecommendedTarget?: {
    nodeId: string;
    systemId: string;
    capabilityId: string;
    score: number;
    confidence: number;
  };
  warnings: string[];
  explanation: string;
}

export interface EacCommandStepResult {
  stepIndex: number;
  actionId: string;
  actionTitle: string;
  targetSystemId?: string;
  targetNodeId?: string;
  status: 'succeeded' | 'failed' | 'skipped' | 'denied';
  startedAt: string;
  completedAt: string;
  durationMs: number;
  verified: boolean;
  verificationNote: string;
  outputDigestSha256?: string;
  output?: Record<string, unknown>;
  errorCode?: string;
  errorMessage?: string;
}

export interface EacRecoveryOption {
  recoveryAction:
    | 'retry_command'
    | 'request_elevation'
    | 'reconnect_connector'
    | 'reverify_capability'
    | 'release_contending_lease'
    | 'discover_local_host';
  label: string;
  description: string;
  targetId?: string;
}

export interface EacExecutionRecord {
  executionId: string;
  correlationId: string;
  title: string;
  intentSummary: string;
  source: 'operator_console' | 'device_operations' | 'automation_rule' | 'recovery_action';
  automationRuleId?: string;
  requestedBy: string;
  priority: number;
  stopOnFailure: boolean;
  status: EacExecutionStatus;
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
  totalDurationMs: number;
  stepsRequested: EacCommandStepInput[];
  highestPrivilegeLevel: EacPrivilegeLevel;
  sdimCheck: EacSdimVerificationSummary;
  saieAdvisory?: EacSaieAssessmentSummary;
  coordinatedLeaseIds: string[];
  lifecycleTrace: EacLifecycleStageRecord[];
  stepResults: EacCommandStepResult[];
  approvalDecision?: {
    decision: 'approved' | 'rejected';
    decidedBy: string;
    decidedAt: string;
    reason: string;
  };
  recoveryOptions: EacRecoveryOption[];
  feedbackRecordedInSaie: boolean;
  auditRecorded: boolean;
}

export interface EacPrivilegeElevationGrant {
  elevationId: string;
  operatorId: string;
  grantedBy: string;
  level: 'elevated' | 'critical';
  allowedCategories: EacActionCategory[];
  justification: string;
  grantedAt: string;
  expiresAt: string;
  status: 'active' | 'expired' | 'revoked';
  revokedBy?: string;
  revokedAt?: string;
  revokedReason?: string;
}

export type EacAutomationTriggerType =
  | 'manual_sequence'
  | 'scheduled_interval'
  | 'conditional_trigger';

export type EacAutomationConditionMetric =
  | 'saie_degradation_risk_gte'
  | 'saie_shortage_risk_gte'
  | 'contended_resources_gte'
  | 'offline_connectors_gte'
  | 'unverified_capabilities_gte'
  | 'hybrid_local_fallback';

export interface EacAutomationCondition {
  metric: EacAutomationConditionMetric;
  threshold?: number;
}

export interface EacAutomationRule {
  ruleId: string;
  name: string;
  description: string;
  triggerType: EacAutomationTriggerType;
  intervalSeconds?: number;
  condition?: EacAutomationCondition;
  steps: EacCommandStepInput[];
  enabled: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  lastEvaluatedAt?: string;
  lastTriggeredAt?: string;
  lastExecutionId?: string;
  lastConditionResult?: {
    matched: boolean;
    observedValue: number | boolean;
    detail: string;
  };
  runCount: number;
}

export interface EacDeviceOperationTarget {
  targetId: string;
  targetKind: 'local_node' | 'registered_system' | 'federated_peer';
  displayName: string;
  subtitle: string;
  status: string;
  authorized: boolean;
  revoked: boolean;
  assuranceTier?: SdimAssuranceTier;
  hardwareBacked?: boolean;
  challengeLivenessVerified?: boolean;
  connectorId?: string;
  capabilities: string[];
  availableActions: Array<{
    actionId: string;
    label: string;
    privilegeLevel: EacPrivilegeLevel;
    parameters?: Record<string, unknown>;
  }>;
}

export interface EacOverviewSnapshot {
  subsystem: 'SoSC Executable Actions Console (EAC)';
  specVersion: string;
  architecturalBoundary: {
    isIndependentBrain: false;
    role: 'Authorised human & automation operational command interface to the SoSC coordination brain';
    enforcesSdimFailClosed: true;
    saieAdvisoryOnly: true;
    coordinatesViaArbitrator: true;
  };
  metrics: {
    totalActionsDiscovered: number;
    readyActions: number;
    totalExecutions: number;
    completedExecutions: number;
    awaitingApprovalCount: number;
    deniedOrFailedExecutions: number;
    activeElevationsCount: number;
    enabledAutomationsCount: number;
    totalAutomationsCount: number;
  };
  actionLibrary: EacActionDefinition[];
  deviceTargets: EacDeviceOperationTarget[];
  pendingApprovals: EacExecutionRecord[];
  elevations: EacPrivilegeElevationGrant[];
  automations: EacAutomationRule[];
  executions: EacExecutionRecord[];
}
