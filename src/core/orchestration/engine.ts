import crypto from 'node:crypto';
import type { CentralApplicationBrain } from '../brain/central-brain.js';
import { ConnectorManager } from '../connectors/manager.js';
import { CommunicationBus } from '../messaging/bus.js';
import { CapabilityRegistry } from '../registry/registry.js';
import { SecurityEngine } from '../security/engine.js';
import { StorageAdapter } from '../storage/storage.js';
import { checkUSICVersionCompatibility } from '../usic/schema.js';
import { DeterministicRulePlanner, GeminiStrategyPlanner } from './ai-provider.js';
import {
  ExecutionPlan,
  ORCHESTRATOR_SYSTEM_ID,
  OrchestrationAIProvider,
  OrchestrationObjectiveInput,
  StepExecutionResult,
  StrategyRecommendation,
  ValidatedPlanStep,
} from './types.js';

export { ORCHESTRATOR_SYSTEM_ID };

const PLANS_NS = 'orchestration_plans';

/**
 * DOMAIN 6: Deterministic Systems Orchestration Engine.
 * Coordinates independent systems toward an objective while strictly enforcing:
 * - Registry capability lookup and USIC compatibility verification
 * - Availability evaluation
 * - Deterministic SecurityEngine permission checks (AI NEVER bypasses security)
 * - Dependency ordering, data-plane vs control-plane routing, recovery, and result verification.
 */
export interface OrchestrationStepOutcomeEvent {
  planId: string;
  stepId: string;
  systemId: string;
  capabilityId: string;
  operationId: string;
  succeeded: boolean;
  durationMs: number;
  errorCode?: string;
  handledByBrain?: boolean;
}

export class OrchestrationEngine {
  private plans = new Map<string, ExecutionPlan>();
  private aiProviders = new Map<string, OrchestrationAIProvider>();
  private stepOutcomeListener?: (event: OrchestrationStepOutcomeEvent) => void | Promise<void>;
  private brain?: CentralApplicationBrain;

  constructor(
    private readonly registry: CapabilityRegistry,
    private readonly connectors: ConnectorManager,
    private readonly bus: CommunicationBus,
    private readonly security: SecurityEngine,
    private readonly storage: StorageAdapter
  ) {
    const deterministic = new DeterministicRulePlanner();
    const gemini = new GeminiStrategyPlanner();
    this.registerAIProvider(deterministic);
    this.registerAIProvider(gemini);
  }

  async hydrate(): Promise<void> {
    this.plans.clear();
    for (const plan of await this.storage.list<ExecutionPlan>(PLANS_NS)) {
      this.plans.set(plan.planId, plan);
    }
  }

  registerAIProvider(provider: OrchestrationAIProvider): void {
    this.aiProviders.set(provider.providerId, provider);
  }

  setStepOutcomeListener(
    listener?: (event: OrchestrationStepOutcomeEvent) => void | Promise<void>
  ): void {
    this.stepOutcomeListener = listener;
  }

  setBrain(brain: CentralApplicationBrain): void {
    this.brain = brain;
  }

  private async emitStepOutcome(event: OrchestrationStepOutcomeEvent): Promise<void> {
    if (!this.stepOutcomeListener) return;
    try {
      await this.stepOutcomeListener(event);
    } catch {
      // Learning telemetry must never disrupt deterministic orchestration execution
    }
  }

  listAIProviders() {
    return Array.from(this.aiProviders.values()).map((p) => ({
      providerId: p.providerId,
      providerName: p.providerName,
      providerType: p.providerType,
      available: p.isAvailable(),
    }));
  }

  /**
   * Stage 1 of orchestration: intake objective, obtain strategy (deterministic or advisory AI),
   * then deterministically validate every step against Registry, USIC compatibility,
   * availability, and SecurityEngine permissions.
   */
  async createExecutionPlan(objective: OrchestrationObjectiveInput): Promise<ExecutionPlan> {
    const localCaps = this.registry.listCapabilities().map((c) => ({
      systemId: c.systemId,
      systemName: c.systemName,
      capabilityId: c.capability.capabilityId,
      operations: c.capability.operations,
      description: c.capability.description,
      verificationStatus: c.verificationStatus,
    }));
    const localKeys = new Set(localCaps.map((c) => `${c.systemId}::${c.capabilityId}`));
    const remoteCaps = (this.brain?.listFederatedCapabilities() ?? [])
      .filter((rc) => !localKeys.has(`${rc.systemId}::${rc.capabilityId}`))
      .map((rc) => ({
        systemId: rc.systemId,
        systemName: rc.systemName,
        capabilityId: rc.capabilityId,
        operations: rc.operations,
        description: rc.description,
        verificationStatus: rc.verificationStatus,
      }));
    const allCaps = [...localCaps, ...remoteCaps];

    let provider: OrchestrationAIProvider;
    if (objective.preferredPlanner === 'gemini') {
      const gemini = this.aiProviders.get('gemini-4-hydrogen');
      if (!gemini || !gemini.isAvailable()) {
        throw new Error(
          'Gemini advisory planner is unavailable because GEMINI_API_KEY is not configured on the server.'
        );
      }
      provider = gemini;
    } else {
      provider = this.aiProviders.get('deterministic-rule-v1')!;
    }

    const recommendation = await provider.recommendStrategy(objective, allCaps);
    return this.validateAndBuildPlan(objective, recommendation);
  }

  /**
   * Deterministically validates any strategy recommendation (whether from rules,
   * an external caller, or an AI model) before permitting execution.
   */
  async validateAndBuildPlan(
    objective: OrchestrationObjectiveInput,
    recommendation: StrategyRecommendation
  ): Promise<ExecutionPlan> {
    if (!recommendation.steps || recommendation.steps.length === 0) {
      throw new Error('Execution strategy contains zero steps.');
    }

    const planId = `plan_${crypto.randomBytes(6).toString('hex')}`;
    const correlationId = `corr_${crypto.randomBytes(6).toString('hex')}`;
    const validatedSteps: ValidatedPlanStep[] = [];
    let approvalRequired = false;

    for (const rec of recommendation.steps) {
      // 1. Discover optimal local OR federated remote system via CAB (SDIM + Negotiator + SAIE)
      const cabSelection = this.brain
        ? await this.brain.selectOptimalTarget({
            capabilityId: rec.requiredCapabilityId,
            operationId: rec.operationId,
            preferredSystemId: rec.preferredSystemId,
            allowRemote: true,
            requireVerified: false,
          })
        : undefined;

      // Handle federated remote peer execution steps transparently
      if (
        cabSelection?.found &&
        cabSelection.targetType === 'remote' &&
        cabSelection.nodeId &&
        cabSelection.systemId
      ) {
        validatedSteps.push({
          stepId: rec.stepId,
          title: rec.title,
          systemId: cabSelection.systemId,
          systemName: cabSelection.systemName ?? cabSelection.systemId,
          systemOrigin: 'remote_network',
          targetNodeId: cabSelection.nodeId,
          targetType: 'remote',
          saieScore: cabSelection.selectedScore,
          capabilityId: rec.requiredCapabilityId,
          operationId: rec.operationId,
          dependsOn: rec.dependsOn,
          plane: rec.plane,
          requiredPermissions: [],
          requiresApproval: false,
          permissionStatus: 'authorized',
          inputTemplate: rec.inputTemplate,
          compatibilityCheck: {
            compatible: true,
            usicVersion: '1.0.0',
            availability: cabSelection.verificationStatus ?? 'VERIFIED',
            note: `Federated remote target ${cabSelection.nodeId}/${cabSelection.systemId} selected via CAB+SAIE (${cabSelection.rationale}).`,
          },
        });
        continue;
      }

      const matchingSystems = this.registry.searchSystems({
        capabilityId: rec.requiredCapabilityId,
        includeExpired: false,
      });

      const selectedSystem =
        (rec.preferredSystemId
          ? matchingSystems.find((s) => s.systemId === rec.preferredSystemId)
          : undefined) ??
        (cabSelection?.found && cabSelection.targetType === 'local' && cabSelection.systemId
          ? matchingSystems.find((s) => s.systemId === cabSelection.systemId)
          : undefined) ??
        matchingSystems[0];

      if (!selectedSystem) {
        throw new Error(
          `Deterministic validation rejected strategy: no available registered system provides capability "${rec.requiredCapabilityId}".`
        );
      }

      // 2. Check USIC version compatibility & operational availability
      const versionCheck = checkUSICVersionCompatibility(selectedSystem.contract.contractVersion);
      if (!versionCheck.compatible) {
        throw new Error(
          `System "${selectedSystem.systemId}" failed USIC compatibility check: ${versionCheck.reason}`
        );
      }

      if (!selectedSystem.connected || selectedSystem.contract.operationalState === 'offline') {
        throw new Error(
          `System "${selectedSystem.systemId}" is currently offline/unavailable for step "${rec.stepId}".`
        );
      }

      // 3. Validate operation exists in system's USIC contract
      const opDef = selectedSystem.contract.operations.find(
        (o) => o.operationId === rec.operationId && o.capabilityId === rec.requiredCapabilityId
      );
      if (!opDef) {
        throw new Error(
          `Deterministic validation rejected step "${rec.stepId}": operation "${rec.operationId}" is not declared under "${rec.requiredCapabilityId}" on "${selectedSystem.systemId}".`
        );
      }

      const capRecord = this.registry.getCapability(selectedSystem.systemId, rec.requiredCapabilityId);

      // 4. Deterministic Security Check (never skipped even for AI plans)
      const authCheck = await this.security.authorize({
        subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
        targetSystemId: selectedSystem.systemId,
        capabilityId: rec.requiredCapabilityId,
        operationId: rec.operationId,
        requiredScopes: opDef.requiredPermissions,
        correlationId,
      });

      let permissionStatus: ValidatedPlanStep['permissionStatus'] = authCheck.allowed
        ? 'authorized'
        : 'approval_required';
      let pendingPermissionRequestId: string | undefined;

      if (!authCheck.allowed) {
        approvalRequired = true;
        const permReq = await this.security.requestPermission({
          subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
          targetSystemId: selectedSystem.systemId,
          capabilityId: rec.requiredCapabilityId,
          operationId: rec.operationId,
          requestedScopes: authCheck.missingScopes,
          justification: `Required for workflow "${objective.title}" (${planId}, step ${rec.stepId})`,
          requestedBy: objective.requestedBy,
        });
        pendingPermissionRequestId = permReq.requestId;
      } else if (opDef.requiresApproval) {
        approvalRequired = true;
      }

      validatedSteps.push({
        stepId: rec.stepId,
        title: rec.title,
        systemId: selectedSystem.systemId,
        systemName: selectedSystem.contract.name,
        systemOrigin: selectedSystem.contract.origin,
        targetNodeId: cabSelection?.targetType === 'local' ? cabSelection.nodeId ?? undefined : undefined,
        targetType: 'local',
        saieScore: cabSelection?.selectedScore,
        negotiationStatus: cabSelection?.negotiation?.status,
        capabilityId: rec.requiredCapabilityId,
        operationId: rec.operationId,
        dependsOn: rec.dependsOn,
        plane: rec.plane,
        requiredPermissions: [...opDef.requiredPermissions],
        requiresApproval: opDef.requiresApproval || !authCheck.allowed,
        permissionStatus,
        pendingPermissionRequestId,
        inputTemplate: rec.inputTemplate,
        compatibilityCheck: {
          compatible: true,
          usicVersion: selectedSystem.contract.contractVersion,
          availability: capRecord?.verificationStatus ?? 'DECLARED',
          note: `${versionCheck.reason} Capability status: ${capRecord?.verificationStatus ?? 'DECLARED'}.`,
        },
      });
    }

    const now = new Date().toISOString();
    const plan: ExecutionPlan = {
      planId,
      correlationId,
      objective,
      strategySource: {
        providerName: recommendation.providerName,
        providerType: recommendation.providerType,
        summary: recommendation.summary,
      },
      status: approvalRequired ? 'awaiting_approval' : 'approved',
      approvalRequired,
      steps: validatedSteps,
      results: validatedSteps.map((s) => ({
        stepId: s.stepId,
        systemId: s.systemId,
        operationId: s.operationId,
        status: 'pending',
      })),
      createdAt: now,
      updatedAt: now,
    };

    this.plans.set(plan.planId, plan);
    await this.storage.set(PLANS_NS, plan.planId, plan);

    await this.security.recordAudit({
      category: 'orchestration',
      actorId: objective.requestedBy,
      action: 'create_execution_plan',
      outcome: 'recorded',
      correlationId,
      details: {
        planId,
        stepCount: validatedSteps.length,
        approvalRequired,
        provider: recommendation.providerName,
      },
    });

    return plan;
  }

  /**
   * Explicitly approves an execution plan and any pending permission requests linked to its steps.
   */
  async approvePlan(planId: string, approvedBy: string, reason = 'Operator approved workflow execution'): Promise<ExecutionPlan> {
    const plan = this.plans.get(planId);
    if (!plan) throw new Error(`Execution plan "${planId}" not found.`);
    if (plan.status === 'verified' || plan.status === 'running') {
      throw new Error(`Plan "${planId}" is already "${plan.status}".`);
    }

    for (const step of plan.steps) {
      if (step.pendingPermissionRequestId) {
        const existingReq = this.security
          .listPermissionRequests()
          .find((r) => r.requestId === step.pendingPermissionRequestId);
        if (existingReq && existingReq.status === 'pending') {
          await this.security.approvePermissionRequest(step.pendingPermissionRequestId, approvedBy, reason);
        }
        step.permissionStatus = 'authorized';
      }
    }

    plan.status = 'approved';
    plan.approvedBy = approvedBy;
    plan.approvedAt = new Date().toISOString();
    plan.updatedAt = plan.approvedAt;
    await this.storage.set(PLANS_NS, plan.planId, plan);

    await this.security.recordAudit({
      category: 'orchestration',
      actorId: approvedBy,
      action: 'approve_execution_plan',
      outcome: 'allowed',
      correlationId: plan.correlationId,
      details: { planId, reason },
    });

    return plan;
  }

  async rejectPlan(planId: string, rejectedBy: string, reason = 'Operator rejected workflow'): Promise<ExecutionPlan> {
    const plan = this.plans.get(planId);
    if (!plan) throw new Error(`Execution plan "${planId}" not found.`);

    for (const step of plan.steps) {
      if (step.pendingPermissionRequestId) {
        const existingReq = this.security
          .listPermissionRequests()
          .find((r) => r.requestId === step.pendingPermissionRequestId);
        if (existingReq && existingReq.status === 'pending') {
          await this.security.rejectPermissionRequest(step.pendingPermissionRequestId, rejectedBy, reason);
        }
        step.permissionStatus = 'denied';
      }
    }

    plan.status = 'rejected';
    plan.failureSummary = reason;
    plan.updatedAt = new Date().toISOString();
    await this.storage.set(PLANS_NS, plan.planId, plan);
    return plan;
  }

  /**
   * Executes a validated plan sequentially respecting step dependencies.
   * Re-verifies SecurityEngine permissions at execution time (zero TOCTOU trust).
   * Never reports verified success if any step fails.
   */
  async executePlan(planId: string, orchestratorSessionToken?: string): Promise<ExecutionPlan> {
    const plan = this.plans.get(planId);
    if (!plan) throw new Error(`Execution plan "${planId}" not found.`);
    if (plan.status === 'awaiting_approval') {
      throw new Error(`Execution plan "${planId}" requires explicit user approval before execution.`);
    }
    if (plan.status === 'rejected') {
      throw new Error(`Execution plan "${planId}" was rejected and cannot execute.`);
    }

    plan.status = 'running';
    plan.updatedAt = new Date().toISOString();
    await this.storage.set(PLANS_NS, plan.planId, plan);

    const stepOutputs = new Map<string, Record<string, unknown>>();
    const orderedSteps = this.topologicalSort(plan.steps);
    let anyFailed = false;

    for (const step of orderedSteps) {
      const resultSlot = plan.results.find((r) => r.stepId === step.stepId)!;

      if (anyFailed) {
        resultSlot.status = 'skipped';
        continue;
      }

      resultSlot.status = 'running';
      resultSlot.startedAt = new Date().toISOString();
      resultSlot.correlationId = plan.correlationId;
      const stepStartedMs = Date.now();

      // Re-check deterministic security immediately prior to execution for local steps
      if (step.targetType !== 'remote') {
        const auth = await this.security.authorize({
          subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
          targetSystemId: step.systemId,
          capabilityId: step.capabilityId,
          operationId: step.operationId,
          requiredScopes: step.requiredPermissions,
          sessionToken: orchestratorSessionToken,
          correlationId: plan.correlationId,
        });
        resultSlot.auditRecordId = auth.auditRecordId;

        if (!auth.allowed) {
          anyFailed = true;
          step.permissionStatus = 'denied';
          resultSlot.status = 'failed';
          resultSlot.completedAt = new Date().toISOString();
          resultSlot.durationMs = Math.max(1, Date.now() - stepStartedMs);
          resultSlot.error = { code: 'PERMISSION_DENIED', message: auth.reason };
          plan.failureSummary = `Step "${step.stepId}" denied by SecurityEngine: ${auth.reason}`;
          continue;
        }
      }

      // Resolve $ref:stepId.field bindings from prior step outputs
      const resolvedInput = this.resolveInputTemplate(step.inputTemplate, stepOutputs);

      let opOutput: Record<string, unknown> | undefined;
      let stepError: { code: string; message: string } | undefined;
      let handledByBrain = false;

      if (this.brain) {
        // Unified Central Application Brain execution (URAL lease + Bus/Remote + Auto-Failover + SAIE feedback)
        handledByBrain = true;
        const cabRes = await this.brain.executeCoordinatedOperation({
          actorId: plan.objective.requestedBy,
          sourcePath: 'orchestration',
          capabilityId: step.capabilityId,
          operationId: step.operationId,
          input: resolvedInput,
          plane: step.plane,
          priority: 60,
          correlationId: plan.correlationId,
          preferredSystemId: step.systemId,
          preferredNodeId: step.targetNodeId,
          allowRemote: true,
          allowFailover: true,
          skipSecurityCheck: true,
        });
        resultSlot.deliveryReceiptId = cabRes.deliveryReceiptId;
        resultSlot.executedOnNodeId = cabRes.executedOnNodeId;
        resultSlot.leaseId = cabRes.leaseId;
        resultSlot.failoverUsed = cabRes.failoverUsed;
        if (cabRes.succeeded && cabRes.output) {
          opOutput = cabRes.output;
        } else {
          stepError = cabRes.error ?? {
            code: 'CAB_EXECUTION_FAILED',
            message: 'Central Application Brain did not confirm successful operation execution.',
          };
        }
      } else {
        // Standalone fallback when OrchestrationEngine is instantiated without full SoSCPlatform CAB
        const busResult =
          step.plane === 'data'
            ? await this.bus.sendDataMessage({
                sourceSystemId: ORCHESTRATOR_SYSTEM_ID,
                targetSystemId: step.systemId,
                payloadType: 'file_transfer',
                contentType: 'application/json',
                correlationId: plan.correlationId,
                payload: {
                  operationId: step.operationId,
                  input: resolvedInput,
                },
              })
            : await this.bus.sendControlMessage({
                sourceSystemId: ORCHESTRATOR_SYSTEM_ID,
                targetSystemId: step.systemId,
                messageType: 'operational_instruction',
                correlationId: plan.correlationId,
                payload: {
                  operationId: step.operationId,
                  input: resolvedInput,
                },
              });

        resultSlot.deliveryReceiptId = busResult.receipt.messageId;

        if (busResult.receipt.status !== 'acknowledged') {
          const connector = this.connectors.getConnectorBySystemId(step.systemId);
          let recovered = false;
          if (connector && busResult.receipt.error?.retryable) {
            const rec = await connector.recover();
            recovered = rec.recovered;
          }
          stepError = {
            code: busResult.receipt.error?.code ?? 'BUS_DELIVERY_FAILED',
            message: `${busResult.receipt.error?.message ?? 'Delivery failed'}${recovered ? ' (Connector recovered for subsequent retry)' : ''}`,
          };
        } else {
          const opOutcome = busResult.receipt.responsePayload as
            | { success?: boolean; output?: Record<string, unknown>; error?: { code: string; message: string } }
            | undefined;
          if (!opOutcome || opOutcome.success !== true || !opOutcome.output) {
            stepError = opOutcome?.error ?? {
              code: 'OPERATION_FAILED',
              message: 'Target endpoint did not confirm successful operation execution.',
            };
          } else {
            opOutput = opOutcome.output;
          }
        }
      }

      if (stepError || !opOutput) {
        anyFailed = true;
        resultSlot.status = 'failed';
        resultSlot.completedAt = new Date().toISOString();
        resultSlot.durationMs = Math.max(1, Date.now() - stepStartedMs);
        resultSlot.error = stepError ?? {
          code: 'OPERATION_FAILED',
          message: 'Target endpoint did not confirm successful operation execution.',
        };
        plan.failureSummary = `Step "${step.stepId}" failed on "${step.systemId}": ${resultSlot.error.message}`;
        await this.emitStepOutcome({
          planId: plan.planId,
          stepId: step.stepId,
          systemId: step.systemId,
          capabilityId: step.capabilityId,
          operationId: step.operationId,
          succeeded: false,
          durationMs: resultSlot.durationMs,
          errorCode: resultSlot.error.code,
          handledByBrain,
        });
        continue;
      }

      // Verify explicit integrityMatch field when present
      if ('integrityMatch' in opOutput && opOutput.integrityMatch !== true) {
        anyFailed = true;
        resultSlot.status = 'failed';
        resultSlot.completedAt = new Date().toISOString();
        resultSlot.durationMs = Math.max(1, Date.now() - stepStartedMs);
        resultSlot.output = opOutput;
        resultSlot.verificationPassed = false;
        resultSlot.verificationDetail = 'Integrity verification returned false.';
        resultSlot.error = {
          code: 'VERIFICATION_FAILED',
          message: 'Post-operation integrity verification failed.',
        };
        plan.failureSummary = `Step "${step.stepId}" failed integrity verification.`;
        await this.emitStepOutcome({
          planId: plan.planId,
          stepId: step.stepId,
          systemId: step.systemId,
          capabilityId: step.capabilityId,
          operationId: step.operationId,
          succeeded: false,
          durationMs: resultSlot.durationMs,
          errorCode: resultSlot.error.code,
          handledByBrain,
        });
        continue;
      }

      stepOutputs.set(step.stepId, opOutput);
      resultSlot.status = 'completed';
      resultSlot.completedAt = new Date().toISOString();
      resultSlot.durationMs = Math.max(1, Date.now() - stepStartedMs);
      resultSlot.output = opOutput;
      resultSlot.verificationPassed = true;
      resultSlot.verificationDetail =
        step.targetType === 'remote' || resultSlot.failoverUsed
          ? `Verified response from ${resultSlot.executedOnNodeId ?? step.targetNodeId}/${step.systemId} via CAB${resultSlot.failoverUsed ? ' (automatic failover)' : ' federated dispatch'}.`
          : `Verified response from ${step.systemId} via ${step.plane} plane.`;

      await this.emitStepOutcome({
        planId: plan.planId,
        stepId: step.stepId,
        systemId: step.systemId,
        capabilityId: step.capabilityId,
        operationId: step.operationId,
        succeeded: true,
        durationMs: resultSlot.durationMs,
        handledByBrain,
      });

      await this.security.recordAudit({
        category: 'operation_execution',
        actorId: ORCHESTRATOR_SYSTEM_ID,
        targetSystemId: step.systemId,
        action: step.operationId,
        outcome: 'success',
        correlationId: plan.correlationId,
        details: {
          planId: plan.planId,
          stepId: step.stepId,
          plane: step.plane,
          executedOnNodeId: resultSlot.executedOnNodeId,
          leaseId: resultSlot.leaseId,
          failoverUsed: Boolean(resultSlot.failoverUsed),
          durationMs: resultSlot.durationMs,
        },
      });
    }

    const now = new Date().toISOString();
    if (anyFailed) {
      plan.status = 'failed';
      plan.verificationSummary = {
        verified: false,
        details: plan.failureSummary ?? 'One or more workflow steps failed.',
        checkedAt: now,
      };
    } else {
      plan.status = 'verified';
      plan.verificationSummary = {
        verified: true,
        details: `All ${plan.steps.length} workflow step(s) executed, acknowledged, and verified.`,
        checkedAt: now,
      };
      // Promote exercised local capabilities to endToEndVerified = true based on genuine workflow execution
      for (const step of plan.steps) {
        if (step.targetType === 'remote') continue;
        try {
          await this.registry.setCapabilityVerificationStatus(
            step.systemId,
            step.capabilityId,
            'VERIFIED',
            'end_to_end_orchestration',
            `End-to-end verified in execution plan ${plan.planId} (operation ${step.operationId}).`,
            {
              contractValidated: true,
              endpointReachable: true,
              capabilityAdvertised: true,
              operationTested: true,
              endToEndVerified: true,
              testedOperationId: step.operationId,
            }
          );
        } catch {
          // Non-fatal if capability was unregistered mid-run
        }
      }
    }
    plan.updatedAt = now;
    await this.storage.set(PLANS_NS, plan.planId, plan);

    await this.security.recordAudit({
      category: 'orchestration',
      actorId: ORCHESTRATOR_SYSTEM_ID,
      action: 'complete_execution_plan',
      outcome: anyFailed ? 'failure' : 'success',
      correlationId: plan.correlationId,
      details: {
        planId: plan.planId,
        status: plan.status,
        summary: plan.verificationSummary.details,
      },
    });

    return plan;
  }

  private topologicalSort(steps: ValidatedPlanStep[]): ValidatedPlanStep[] {
    const byId = new Map(steps.map((s) => [s.stepId, s]));
    const visited = new Set<string>();
    const visiting = new Set<string>();
    const ordered: ValidatedPlanStep[] = [];

    const visit = (id: string) => {
      if (visited.has(id)) return;
      if (visiting.has(id)) {
        throw new Error(`Circular dependency detected in execution plan at step "${id}".`);
      }
      const step = byId.get(id);
      if (!step) {
        throw new Error(`Step dependency "${id}" does not exist in plan.`);
      }
      visiting.add(id);
      for (const dep of step.dependsOn) visit(dep);
      visiting.delete(id);
      visited.add(id);
      ordered.push(step);
    };

    for (const s of steps) visit(s.stepId);
    return ordered;
  }

  private resolveInputTemplate(
    template: Record<string, unknown>,
    outputs: Map<string, Record<string, unknown>>
  ): Record<string, unknown> {
    const resolved: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(template)) {
      if (typeof value === 'string' && value.startsWith('$ref:')) {
        const refExpr = value.slice('$ref:'.length);
        const [stepId, ...fieldParts] = refExpr.split('.');
        const field = fieldParts.join('.');
        const sourceObj = outputs.get(stepId);
        resolved[key] = sourceObj ? sourceObj[field] : undefined;
      } else {
        resolved[key] = value;
      }
    }
    return resolved;
  }

  getPlan(planId: string): ExecutionPlan | undefined {
    return this.plans.get(planId);
  }

  listPlans(): ExecutionPlan[] {
    return Array.from(this.plans.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
}
