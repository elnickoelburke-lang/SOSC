import { IntegrationOrigin } from '../usic/types.js';

export const ORCHESTRATOR_SYSTEM_ID = 'sosc.orchestrator.core';

/**
 * DOMAIN 6: Systems Orchestration Engine Types
 * Strictly separates AI-assisted objective interpretation from
 * deterministic planning, validation, security enforcement, and execution.
 */

export type WorkflowStatus =
  | 'draft'
  | 'awaiting_approval'
  | 'approved'
  | 'running'
  | 'verified'
  | 'failed'
  | 'rejected';

export interface OrchestrationObjectiveInput {
  title: string;
  description: string;
  requestedBy: string;
  preferredPlanner?: 'deterministic' | 'gemini';
  parameters?: Record<string, unknown>;
}

export interface RecommendedStep {
  stepId: string;
  title: string;
  requiredCapabilityId: string;
  operationId: string;
  preferredSystemId?: string;
  dependsOn: string[];
  inputTemplate: Record<string, unknown>;
  plane: 'control' | 'data';
}

export interface StrategyRecommendation {
  providerName: string;
  providerType: 'deterministic' | 'ai_assisted';
  summary: string;
  steps: RecommendedStep[];
  confidenceNote: string;
}

/**
 * Modular AI-Provider interface so SoSC is never tied to a single LLM vendor
 * and always functions cleanly without an AI service.
 */
export interface OrchestrationAIProvider {
  readonly providerId: string;
  readonly providerName: string;
  readonly providerType: 'deterministic' | 'ai_assisted';
  isAvailable(): boolean;
  recommendStrategy(
    objective: OrchestrationObjectiveInput,
    availableCapabilities: Array<{
      systemId: string;
      systemName: string;
      capabilityId: string;
      operations: string[];
      description: string;
      verificationStatus: string;
    }>
  ): Promise<StrategyRecommendation>;
}

export interface ValidatedPlanStep {
  stepId: string;
  title: string;
  systemId: string;
  systemName: string;
  systemOrigin: IntegrationOrigin;
  targetNodeId?: string;
  targetType?: 'local' | 'remote';
  saieScore?: number;
  negotiationStatus?: string;
  capabilityId: string;
  operationId: string;
  dependsOn: string[];
  plane: 'control' | 'data';
  requiredPermissions: string[];
  requiresApproval: boolean;
  permissionStatus: 'authorized' | 'approval_required' | 'denied';
  pendingPermissionRequestId?: string;
  inputTemplate: Record<string, unknown>;
  compatibilityCheck: {
    compatible: boolean;
    usicVersion: string;
    availability: string;
    note: string;
  };
}

export interface StepExecutionResult {
  stepId: string;
  systemId: string;
  operationId: string;
  executedOnNodeId?: string;
  leaseId?: string;
  failoverUsed?: boolean;
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped' | 'recovered';
  startedAt?: string;
  completedAt?: string;
  durationMs?: number;
  correlationId?: string;
  deliveryReceiptId?: string;
  auditRecordId?: string;
  output?: Record<string, unknown>;
  error?: {
    code: string;
    message: string;
  };
  verificationPassed?: boolean;
  verificationDetail?: string;
}

export interface ExecutionPlan {
  planId: string;
  correlationId: string;
  objective: OrchestrationObjectiveInput;
  strategySource: {
    providerName: string;
    providerType: 'deterministic' | 'ai_assisted';
    summary: string;
  };
  status: WorkflowStatus;
  approvalRequired: boolean;
  approvedBy?: string;
  approvedAt?: string;
  steps: ValidatedPlanStep[];
  results: StepExecutionResult[];
  verificationSummary?: {
    verified: boolean;
    details: string;
    checkedAt: string;
  };
  failureSummary?: string;
  createdAt: string;
  updatedAt: string;
}
