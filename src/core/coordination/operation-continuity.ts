import crypto from 'node:crypto';
import type {
  UoicMultiStepPlan,
  UniversalOperationCompiler,
} from '../operations/uoic-compiler.js';
import type { UniversalExecutionCompatibilityLayer } from '../operations/uecl-layer.js';
import type { UeclExecutionResult } from '../operations/types.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, type StorageAdapter } from '../storage/storage.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { LindaTupleSpace } from '../udca/distributed-extensions.js';

const CONTINUITY_NS = 'sosc_operation_continuity';

export type ContinuityOperationStatus =
  | 'planned'
  | 'running'
  | 'interrupted'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'blocked_revalidation';

export interface StepCheckpointRecord {
  taskId: string;
  title: string;
  operationKey: string;
  idempotencyKey: string;
  repeatable: boolean;
  dependsOn: string[];
  targetSystemId?: string;
  targetDeviceId?: string;
  resourceKey?: string;
  parameters: Record<string, unknown>;
  status: 'pending' | 'completed' | 'failed' | 'skipped_non_repeatable_completed' | 'blocked_revalidation';
  attempts: number;
  executionCount: number;
  lastExecutionId?: string;
  outputDigestSha256?: string;
  output?: Record<string, unknown>;
  errorCode?: string;
  errorMessage?: string;
  completedAt?: string;
  updatedAt: string;
}

export interface ContinuityHistoryEntry {
  timestamp: string;
  event:
    | 'created'
    | 'step_started'
    | 'step_completed'
    | 'step_failed'
    | 'step_skipped_idempotent'
    | 'interrupted'
    | 'resumed_revalidated'
    | 'resume_blocked_revalidation'
    | 'cancelled'
    | 'completed';
  taskId?: string;
  detail: string;
}

export interface TrackedOperationRecord {
  operationId: string;
  correlationId: string;
  planId: string;
  actorId: string;
  intendedOutcome: string;
  status: ContinuityOperationStatus;
  selectedPathId?: string;
  activeLeaseIds: string[];
  parallelWaves: string[][];
  checkpoints: StepCheckpointRecord[];
  completedIdempotencyKeys: string[];
  retryCount: number;
  maxRetries: number;
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
  lastRevalidation?: {
    checkedAt: string;
    passed: boolean;
    reasons: string[];
  };
  history: ContinuityHistoryEntry[];
}

export interface TrackedExecutionOptions {
  operationId?: string;
  correlationId?: string;
  actorId: string;
  explicitApprovalGranted?: boolean;
  approvedBy?: string;
  selectedPathId?: string;
  maxRetries?: number;
  /** Cooperative interruption point for testing or controlled pause after a specific task completes */
  interruptAfterTaskId?: string;
  signal?: AbortSignal;
}

/**
 * Stage 10: Operation Continuity Manager.
 *
 * Provides durable operation IDs, step-level checkpoints, controlled retries, cancellation,
 * interruption recovery, live permission & URAL lease revalidation on resume, and strict
 * duplicate-execution prevention for non-repeatable actions.
 * Exposed through EAC and REST APIs without duplicating CAB or UECL execution pipelines.
 */
export class OperationContinuityManager {
  private readonly operations = new Map<string, TrackedOperationRecord>();
  private readonly storage: StorageAdapter;

  constructor(
    private readonly deps: {
      uoic: UniversalOperationCompiler;
      uecl: UniversalExecutionCompatibilityLayer;
      arbitrator: ResourceArbitrator;
      sdim: SdimSecurityKernel;
      security: SecurityEngine;
      tupleSpace?: LindaTupleSpace;
      storage?: StorageAdapter;
    }
  ) {
    this.storage = deps.storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<TrackedOperationRecord>(CONTINUITY_NS);
    for (const op of saved) {
      if (op?.operationId) {
        this.operations.set(op.operationId, op);
      }
    }
  }

  listOperations(limit = 50): TrackedOperationRecord[] {
    return Array.from(this.operations.values())
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .slice(0, limit);
  }

  getOperation(operationId: string): TrackedOperationRecord | undefined {
    return this.operations.get(operationId);
  }

  private async persist(record: TrackedOperationRecord): Promise<void> {
    record.updatedAt = new Date().toISOString();
    this.operations.set(record.operationId, record);
    await this.storage.set(CONTINUITY_NS, record.operationId, record);
  }

  /**
   * Executes a validated UOIC multi-step plan with persistent step-level checkpoints,
   * tuple-space progress traces, and duplicate-execution idempotency guards.
   */
  async executeTrackedPlan(
    plan: UoicMultiStepPlan,
    options: TrackedExecutionOptions
  ): Promise<TrackedOperationRecord> {
    const now = new Date().toISOString();
    const operationId = options.operationId ?? `opcont_${crypto.randomBytes(6).toString('hex')}`;
    const correlationId = options.correlationId ?? `corr_${crypto.randomBytes(6).toString('hex')}`;

    const record: TrackedOperationRecord = {
      operationId,
      correlationId,
      planId: plan.planId,
      actorId: options.actorId,
      intendedOutcome: plan.intendedOutcome,
      status: plan.valid ? 'running' : 'failed',
      selectedPathId: options.selectedPathId,
      activeLeaseIds: [],
      parallelWaves: plan.parallelWaves.map((w) => [...w]),
      checkpoints: plan.tasks.map((t) => ({
        taskId: t.taskId,
        title: t.title,
        operationKey: t.compiledIr.genericOperation.operationKey,
        idempotencyKey: `${operationId}::${t.taskId}`,
        repeatable: t.repeatable,
        dependsOn: [...t.dependsOn],
        targetSystemId: t.compiledIr.selectedTarget.systemId,
        targetDeviceId: t.compiledIr.selectedTarget.deviceId,
        resourceKey: t.resourceConstraint?.resourceKey,
        parameters: { ...t.compiledIr.normalizedIntent.parameters },
        status: 'pending',
        attempts: 0,
        executionCount: 0,
        updatedAt: now,
      })),
      completedIdempotencyKeys: [],
      retryCount: 0,
      maxRetries: Math.max(0, Math.min(5, options.maxRetries ?? 2)),
      createdAt: now,
      updatedAt: now,
      history: [
        {
          timestamp: now,
          event: 'created',
          detail: plan.valid
            ? `Created tracked operation "${operationId}" for plan "${plan.planId}" (${plan.tasks.length} tasks).`
            : `Plan "${plan.planId}" invalid: ${plan.validationErrors.join(' | ')}`,
        },
      ],
    };

    await this.persist(record);
    if (!plan.valid) return record;

    if (this.deps.tupleSpace) {
      await this.deps.tupleSpace.out(
        'pending_work',
        {
          operationId,
          planId: plan.planId,
          intendedOutcome: plan.intendedOutcome,
          taskCount: plan.tasks.length,
        },
        options.actorId,
        600,
        {
          ownerId: options.actorId,
          correlationId,
          idempotencyKey: `cont_work:${operationId}`,
        }
      );
    }

    const compiledByTask = new Map(plan.tasks.map((t) => [t.taskId, t.compiledIr]));
    return this.runRemainingWaves(record, compiledByTask, options);
  }

  /**
   * Cancels an active or interrupted operation cleanly and records an audit trail.
   */
  async cancelOperation(
    operationId: string,
    actorId: string,
    reason = 'Cancelled by operator'
  ): Promise<TrackedOperationRecord> {
    const record = this.operations.get(operationId);
    if (!record) throw new Error(`Tracked operation "${operationId}" not found.`);
    if (record.status === 'completed' || record.status === 'cancelled') {
      return record;
    }

    record.status = 'cancelled';
    record.completedAt = new Date().toISOString();
    record.history.push({
      timestamp: record.completedAt,
      event: 'cancelled',
      detail: `Cancelled by ${actorId}: ${reason}`,
    });
    await this.persist(record);
    await this.deps.security.recordAudit({
      category: 'orchestration',
      actorId,
      action: 'operation_continuity_cancelled',
      outcome: 'allowed',
      details: { operationId, reason },
    });
    return record;
  }

  /**
   * Stage 10: Resumes an interrupted or failed tracked operation AFTER mandatory live revalidation
   * of SDIM identity, SecurityEngine permissions, capability availability, and URAL resource fences.
   * Strictly skips already-completed non-repeatable steps to prevent duplicate side effects.
   */
  async resumeOperation(
    operationId: string,
    options: {
      actorId: string;
      explicitApprovalGranted?: boolean;
      approvedBy?: string;
      interruptAfterTaskId?: string;
      signal?: AbortSignal;
    }
  ): Promise<TrackedOperationRecord> {
    const record = this.operations.get(operationId);
    if (!record) throw new Error(`Tracked operation "${operationId}" not found.`);
    if (record.status === 'completed') return record;
    if (record.status === 'cancelled') {
      throw new Error(`Tracked operation "${operationId}" was cancelled and cannot be resumed.`);
    }

    const revalidationReasons: string[] = [];
    const sdimState = this.deps.sdim.getLifecycleState();
    if (sdimState === 'REVOKED' || sdimState === 'SUSPENDED') {
      revalidationReasons.push(`Local SDIM identity is "${sdimState}"; resume blocked fail-closed.`);
    }

    const fencedSet = new Set(
      this.deps.arbitrator
        .listFederationOwnership()
        .filter((f) => Boolean(f.fencedLocalLeaseId && !f.fenceCleared))
        .map((f) => f.resourceKey)
    );

    // Recompile & revalidate every incomplete step live before resuming execution
    const recompiledMap = new Map<string, Awaited<ReturnType<UniversalOperationCompiler['compile']>>>();

    for (const cp of record.checkpoints) {
      const alreadyDone =
        cp.status === 'completed' ||
        cp.status === 'skipped_non_repeatable_completed' ||
        record.completedIdempotencyKeys.includes(cp.idempotencyKey);

      if (alreadyDone && !cp.repeatable) {
        // Non-repeatable step already executed — never re-execute!
        cp.status = 'skipped_non_repeatable_completed';
        cp.updatedAt = new Date().toISOString();
        record.history.push({
          timestamp: cp.updatedAt,
          event: 'step_skipped_idempotent',
          taskId: cp.taskId,
          detail: `Skipped already-completed non-repeatable step "${cp.taskId}" (idempotencyKey=${cp.idempotencyKey}) to prevent duplicate execution.`,
        });
        continue;
      }

      if (alreadyDone && cp.repeatable && cp.status === 'completed') {
        continue;
      }

      if (cp.resourceKey && fencedSet.has(cp.resourceKey)) {
        revalidationReasons.push(`Resource "${cp.resourceKey}" for task "${cp.taskId}" is fenced in URAL.`);
        cp.status = 'blocked_revalidation';
        continue;
      }

      const freshIr = await this.deps.uoic.compile({
        operationKey: cp.operationKey,
        actorId: options.actorId,
        targetSystemId: cp.targetSystemId,
        targetDeviceId: cp.targetDeviceId,
        parameters: cp.parameters,
        bypassTranslationCache: true,
      });
      const irVal = this.deps.uoic.validateIR(freshIr);
      if (!freshIr.executable || !irVal.valid || !freshIr.authorizationCheck.authorized) {
        const msg =
          freshIr.blockingReasons.join(' | ') ||
          irVal.errors.join(' | ') ||
          freshIr.authorizationCheck.reason;
        revalidationReasons.push(`Task "${cp.taskId}" failed live revalidation on resume: ${msg}`);
        cp.status = 'blocked_revalidation';
        cp.errorCode = 'RESUME_REVALIDATION_BLOCKED';
        cp.errorMessage = msg;
        cp.updatedAt = new Date().toISOString();
        continue;
      }
      recompiledMap.set(cp.taskId, freshIr);
    }

    const checkedAt = new Date().toISOString();
    if (revalidationReasons.length > 0) {
      record.status = 'blocked_revalidation';
      record.lastRevalidation = {
        checkedAt,
        passed: false,
        reasons: revalidationReasons,
      };
      record.history.push({
        timestamp: checkedAt,
        event: 'resume_blocked_revalidation',
        detail: `Resume blocked by live revalidation: ${revalidationReasons.join(' ; ')}`,
      });
      await this.persist(record);
      await this.deps.security.recordAudit({
        category: 'authorization_check',
        actorId: options.actorId,
        action: 'operation_continuity_resume_blocked',
        outcome: 'denied',
        details: { operationId, reasons: revalidationReasons },
      });
      return record;
    }

    record.status = 'running';
    record.lastRevalidation = {
      checkedAt,
      passed: true,
      reasons: ['SDIM identity, SecurityEngine permissions, capability availability, and URAL fences revalidated cleanly.'],
    };
    record.history.push({
      timestamp: checkedAt,
      event: 'resumed_revalidated',
      detail: `Resumed operation "${operationId}" after live permission & lease revalidation.`,
    });
    await this.persist(record);

    return this.runRemainingWaves(record, recompiledMap, {
      actorId: options.actorId,
      explicitApprovalGranted: options.explicitApprovalGranted,
      approvedBy: options.approvedBy,
      interruptAfterTaskId: options.interruptAfterTaskId,
      signal: options.signal,
    });
  }

  private async runRemainingWaves(
    record: TrackedOperationRecord,
    compiledByTask: Map<string, Awaited<ReturnType<UniversalOperationCompiler['compile']>>>,
    options: {
      actorId: string;
      explicitApprovalGranted?: boolean;
      approvedBy?: string;
      interruptAfterTaskId?: string;
      signal?: AbortSignal;
    }
  ): Promise<TrackedOperationRecord> {
    const cpById = new Map(record.checkpoints.map((c) => [c.taskId, c]));

    for (const wave of record.parallelWaves) {
      for (const taskId of wave) {
        if (options.signal?.aborted) {
          record.status = 'interrupted';
          record.history.push({
            timestamp: new Date().toISOString(),
            event: 'interrupted',
            taskId,
            detail: `Interrupted by AbortSignal before executing task "${taskId}".`,
          });
          await this.persist(record);
          return record;
        }

        const cp = cpById.get(taskId);
        if (!cp) continue;

        if (
          cp.status === 'completed' ||
          cp.status === 'skipped_non_repeatable_completed' ||
          (!cp.repeatable && record.completedIdempotencyKeys.includes(cp.idempotencyKey))
        ) {
          continue;
        }

        const ir = compiledByTask.get(taskId);
        if (!ir) {
          cp.status = 'failed';
          cp.errorCode = 'MISSING_COMPILED_IR';
          cp.errorMessage = `No compiled IR available for task "${taskId}".`;
          record.status = 'failed';
          await this.persist(record);
          return record;
        }

        let execResult: UeclExecutionResult | undefined;
        const maxAttempts = cp.repeatable ? 1 + record.maxRetries : 1;

        while (cp.attempts < maxAttempts) {
          cp.attempts += 1;
          cp.updatedAt = new Date().toISOString();
          record.history.push({
            timestamp: cp.updatedAt,
            event: 'step_started',
            taskId,
            detail: `Executing task "${taskId}" (attempt ${cp.attempts}/${maxAttempts}, repeatable=${cp.repeatable}).`,
          });
          await this.persist(record);

          execResult = await this.deps.uecl.executeCompiledIR(ir, {
            actorId: options.actorId,
            explicitApprovalGranted: options.explicitApprovalGranted,
            approvedBy: options.approvedBy,
            correlationId: record.correlationId,
            signal: options.signal,
          });
          cp.executionCount += 1;
          cp.lastExecutionId = execResult.executionId;

          if (execResult.uralLeaseId && !record.activeLeaseIds.includes(execResult.uralLeaseId)) {
            record.activeLeaseIds.push(execResult.uralLeaseId);
          }

          if (execResult.succeeded) {
            cp.status = 'completed';
            cp.output = execResult.output;
            cp.outputDigestSha256 = execResult.verification.outputDigestSha256;
            cp.completedAt = execResult.completedAt;
            cp.errorCode = undefined;
            cp.errorMessage = undefined;
            if (!record.completedIdempotencyKeys.includes(cp.idempotencyKey)) {
              record.completedIdempotencyKeys.push(cp.idempotencyKey);
            }
            record.history.push({
              timestamp: execResult.completedAt,
              event: 'step_completed',
              taskId,
              detail: `Task "${taskId}" succeeded and checkpointed (digest=${cp.outputDigestSha256.slice(0, 12)}).`,
            });
            await this.persist(record);
            break;
          }

          cp.errorCode = execResult.error?.code ?? 'STEP_FAILED';
          cp.errorMessage = execResult.error?.message ?? execResult.summary;
          if (cp.repeatable && cp.attempts < maxAttempts) {
            record.retryCount += 1;
          } else {
            cp.status = 'failed';
            record.status = 'failed';
            record.history.push({
              timestamp: new Date().toISOString(),
              event: 'step_failed',
              taskId,
              detail: `Task "${taskId}" failed after ${cp.attempts} attempt(s): ${cp.errorMessage}`,
            });
            await this.persist(record);
            return record;
          }
        }

        if (options.interruptAfterTaskId && options.interruptAfterTaskId === taskId) {
          record.status = 'interrupted';
          record.history.push({
            timestamp: new Date().toISOString(),
            event: 'interrupted',
            taskId,
            detail: `Controlled interruption persisted cleanly after checkpointing task "${taskId}".`,
          });
          await this.persist(record);
          return record;
        }
      }
    }

    record.status = 'completed';
    record.completedAt = new Date().toISOString();
    record.history.push({
      timestamp: record.completedAt,
      event: 'completed',
      detail: `All ${record.checkpoints.length} checkpointed step(s) completed for operation "${record.operationId}".`,
    });
    await this.persist(record);

    if (this.deps.tupleSpace) {
      await this.deps.tupleSpace.out(
        'completion_events',
        {
          operationId: record.operationId,
          planId: record.planId,
          status: 'completed',
          completedSteps: record.checkpoints.length,
        },
        options.actorId,
        600,
        {
          ownerId: options.actorId,
          correlationId: record.correlationId,
          idempotencyKey: `cont_done:${record.operationId}`,
        }
      );
    }

    return record;
  }
}
