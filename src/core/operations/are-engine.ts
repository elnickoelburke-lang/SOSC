import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { DACP_SCOPE, type DacpNodeEngine } from '../dacp/protocol.js';
import type { UniversalDeviceCapabilityRegistry } from '../discovery/udcr.js';
import type { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import { UniversalOperationCatalogue } from './catalogue.js';
import {
  ARE_SPEC_VERSION,
  AutonomousRoutineRecord,
  BackgroundServiceCapabilityReport,
  RoutineConditionRule,
  RoutineExecutionHistoryEntry,
  RoutineLifecycleState,
  RoutineOperatingWindow,
  RoutineRetryPolicy,
  RoutineStepSpec,
  RoutineStopConditions,
  RoutineTriggerKind,
  UeclExecutionOptions,
  UeclExecutionResult,
  UoicCompiledIR,
  UoicCompileRequest,
} from './types.js';
import { UniversalExecutionCompatibilityLayer } from './uecl-layer.js';
import { UniversalOperationCompiler } from './uoic-compiler.js';

const ARE_ROUTINES_NS = 'sosc_are_routines';
const ARE_HISTORY_NS = 'sosc_are_history';

function computeRoutineScopeHash(params: {
  authorizedActorId: string;
  boundDeviceIds: string[];
  boundSystemIds: string[];
  steps: RoutineStepSpec[];
}): string {
  const canonical = JSON.stringify({
    authorizedActorId: params.authorizedActorId,
    boundDeviceIds: [...params.boundDeviceIds].sort(),
    boundSystemIds: [...params.boundSystemIds].sort(),
    steps: params.steps.map((s) => ({
      stepId: s.stepId,
      operationKey: s.compileRequest.operationKey ?? s.compileRequest.intentText ?? '',
      targetDeviceId: s.compileRequest.targetDeviceId ?? null,
      targetSystemId: s.compileRequest.targetSystemId ?? null,
      dependsOnStepIds: s.dependsOnStepIds ?? [],
    })),
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function topologicalOrderSteps(steps: RoutineStepSpec[]): RoutineStepSpec[] {
  const byId = new Map(steps.map((s) => [s.stepId, s]));
  const visited = new Set<string>();
  const visiting = new Set<string>();
  const ordered: RoutineStepSpec[] = [];

  const visit = (step: RoutineStepSpec) => {
    if (visited.has(step.stepId)) return;
    if (visiting.has(step.stepId)) {
      throw new Error(`Cyclic step dependency detected at step "${step.stepId}".`);
    }
    visiting.add(step.stepId);
    for (const depId of step.dependsOnStepIds ?? []) {
      const dep = byId.get(depId);
      if (!dep) {
        throw new Error(`Step "${step.stepId}" depends on unknown step "${depId}".`);
      }
      visit(dep);
    }
    visiting.delete(step.stepId);
    visited.add(step.stepId);
    ordered.push(step);
  };

  for (const step of steps) {
    visit(step);
  }
  return ordered;
}

function isWithinOperatingWindow(window: RoutineOperatingWindow | undefined, now: Date): boolean {
  if (!window) return true;
  const day = now.getUTCDay();
  const hour = now.getUTCHours();
  if (window.daysOfWeekUtc && window.daysOfWeekUtc.length > 0 && !window.daysOfWeekUtc.includes(day)) {
    return false;
  }
  if (window.startHourUtc <= window.endHourUtc) {
    return hour >= window.startHourUtc && hour < window.endHourUtc;
  }
  // Wrap-around window (e.g., 22:00 -> 06:00 UTC)
  return hour >= window.startHourUtc || hour < window.endHourUtc;
}

function sleepInterruptible(delayMs: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve(true);
    }, Math.max(1, delayMs));
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

export interface CreateRoutineRequest {
  name: string;
  description?: string;
  createdBy: string;
  authorizedActorId?: string;
  trigger: {
    kind: RoutineTriggerKind;
    intervalSeconds?: number;
    eventTopic?: string;
    condition?: RoutineConditionRule;
  };
  operatingWindow?: RoutineOperatingWindow;
  retryPolicy?: Partial<RoutineRetryPolicy>;
  stopConditions?: Partial<RoutineStopConditions>;
  resourceAwareScheduling?: {
    deferOnContention?: boolean;
    priority?: number;
  };
  boundDeviceIds?: string[];
  boundSystemIds?: string[];
  steps: RoutineStepSpec[];
  autoApproveStandard?: boolean;
}

/**
 * ARE — Autonomous Routine Engine.
 *
 * Supports two explicit execution modes on top of the shared UOIC -> UECL -> CAB/URAL pipeline:
 *  - Mode A (Single Action): Compile, verify, execute once, verify outcome, and terminate cleanly.
 *  - Mode B (Autonomous Routine): Persistent scheduled, event-driven, and conditional multi-step
 *    workflows with operating windows, dependency ordering, URAL contention awareness, retries,
 *    stop conditions, failure thresholds, disconnect/reconnect full revalidation, and
 *    interrupt-driven revocation termination.
 */
export class AutonomousRoutineEngine {
  readonly specVersion = ARE_SPEC_VERSION;

  private readonly storage: StorageAdapter;
  private routines = new Map<string, AutonomousRoutineRecord>();
  private history: RoutineExecutionHistoryEntry[] = [];
  private timers = new Map<string, ReturnType<typeof setInterval>>();
  private activeRunAbortFlags = new Set<string>();
  private inFlightRuns = new Set<string>();
  private activeAbortControllers = new Map<string, AbortController>();

  constructor(
    private readonly deps: {
      catalogue: UniversalOperationCatalogue;
      uoic: UniversalOperationCompiler;
      uecl: UniversalExecutionCompatibilityLayer;
      arbitrator: ResourceArbitrator;
      udcr: UniversalDeviceCapabilityRegistry;
      sdim: SdimSecurityKernel;
      security: SecurityEngine;
      saie: AdaptiveIntelligenceEngine;
      dacp?: DacpNodeEngine;
      storage?: StorageAdapter;
    }
  ) {
    this.storage = deps.storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const savedRoutines = await this.storage.list<AutonomousRoutineRecord>(ARE_ROUTINES_NS);
    this.routines.clear();
    this.inFlightRuns.clear();
    this.activeAbortControllers.clear();
    this.activeRunAbortFlags.clear();
    for (const r of savedRoutines) {
      // Recover any routine interrupted mid-run across a crash/restart back to active for safe re-evaluation
      if (r.state === 'running') {
        r.state = 'active';
        r.updatedAt = new Date().toISOString();
        r.statusNote = 'Recovered from process restart; re-armed for next authorized execution.';
        await this.persistRoutine(r);
      }
      this.routines.set(r.routineId, r);
      if (r.state === 'active' && r.trigger.kind === 'scheduled_interval' && r.trigger.intervalSeconds) {
        this.armIntervalTimer(r);
      }
    }

    const savedHistory = await this.storage.list<RoutineExecutionHistoryEntry>(ARE_HISTORY_NS);
    this.history = savedHistory
      .sort((a, b) => b.startedAt.localeCompare(a.startedAt))
      .slice(0, 300);
  }

  close(): void {
    for (const timer of this.timers.values()) {
      clearInterval(timer);
    }
    this.timers.clear();
    for (const [routineId, controller] of this.activeAbortControllers.entries()) {
      this.activeRunAbortFlags.add(routineId);
      controller.abort('ARE engine shutting down');
    }
    this.activeAbortControllers.clear();
    this.inFlightRuns.clear();
  }

  /**
   * MODE A — Single Action Execution.
   * Compiles via UOIC, executes once via UECL, verifies result, and terminates cleanly.
   */
  async executeSingleAction(
    compileReq: UoicCompileRequest,
    execOptions: Omit<UeclExecutionOptions, 'actorId'> = {}
  ): Promise<{ ir: UoicCompiledIR; execution: UeclExecutionResult }> {
    const ir = await this.deps.uoic.compile({
      ...compileReq,
      mode: 'single_action',
    });
    const execution = await this.deps.uecl.executeCompiledIR(ir, {
      ...execOptions,
      actorId: compileReq.actorId,
    });
    return { ir, execution };
  }

  /**
   * MODE B — Create a persistent autonomous routine.
   */
  async createRoutine(req: CreateRoutineRequest): Promise<AutonomousRoutineRecord> {
    if (!req.name?.trim()) {
      throw new Error('Routine name is required.');
    }
    if (!Array.isArray(req.steps) || req.steps.length === 0) {
      throw new Error('At least one routine step is required.');
    }

    // Validate DAG / step dependencies eagerly
    const orderedSteps = topologicalOrderSteps(req.steps);
    const authorizedActorId = req.authorizedActorId?.trim() || req.createdBy;

    // Inspect generic operations to enforce Mode B eligibility & approval gates
    let requiresApproval = false;
    const derivedDevices = new Set<string>(req.boundDeviceIds ?? []);
    const derivedSystems = new Set<string>(req.boundSystemIds ?? []);

    for (const step of orderedSteps) {
      if (step.compileRequest.targetDeviceId) derivedDevices.add(step.compileRequest.targetDeviceId);
      if (step.compileRequest.targetSystemId) derivedSystems.add(step.compileRequest.targetSystemId);

      const resolvedOp = step.compileRequest.operationKey
        ? this.deps.catalogue.getGenericOperation(step.compileRequest.operationKey)
        : step.compileRequest.intentText
          ? this.deps.catalogue.resolveOperationByIntent(step.compileRequest.intentText)
          : undefined;

      if (resolvedOp && !resolvedOp.supportsRoutineMode) {
        throw new Error(
          `Operation "${resolvedOp.operationKey}" prohibits autonomous routine mode (single-action only).`
        );
      }
      if (
        !resolvedOp ||
        resolvedOp.riskTier !== 'standard' ||
        resolvedOp.constraints.mutatesDeviceState
      ) {
        requiresApproval = true;
      }
    }

    if (!req.autoApproveStandard) {
      requiresApproval = true;
    }

    const nowIso = new Date().toISOString();
    const routineId = `rtn_${crypto.randomBytes(6).toString('hex')}`;
    const boundDeviceIds = Array.from(derivedDevices);
    const boundSystemIds = Array.from(derivedSystems);
    const scopeHash = computeRoutineScopeHash({
      authorizedActorId,
      boundDeviceIds,
      boundSystemIds,
      steps: orderedSteps,
    });

    const record: AutonomousRoutineRecord = {
      routineId,
      name: req.name.trim(),
      description: req.description?.trim() || 'Autonomous operational routine',
      createdBy: req.createdBy,
      authorizedActorId,
      createdAt: nowIso,
      updatedAt: nowIso,
      state: requiresApproval ? 'pending_approval' : 'active',
      requiresApproval,
      approval: requiresApproval
        ? undefined
        : {
            approved: true,
            approvedBy: req.createdBy,
            approvedAt: nowIso,
            scopeHash,
            note: 'Auto-approved standard read-only/non-mutating routine.',
          },
      trigger: {
        kind: req.trigger.kind,
        intervalSeconds:
          req.trigger.kind === 'scheduled_interval'
            ? Math.max(1, Math.floor(req.trigger.intervalSeconds ?? 60))
            : undefined,
        eventTopic: req.trigger.eventTopic?.trim() || undefined,
        condition: req.trigger.condition,
      },
      operatingWindow: req.operatingWindow,
      retryPolicy: {
        maxRetries: Math.max(0, Math.min(5, Math.floor(req.retryPolicy?.maxRetries ?? 1))),
        backoffMs: Math.max(10, Math.min(30_000, Math.floor(req.retryPolicy?.backoffMs ?? 50))),
        backoffMultiplier: Math.max(1, Math.min(4, req.retryPolicy?.backoffMultiplier ?? 2)),
      },
      stopConditions: {
        maxExecutions:
          typeof req.stopConditions?.maxExecutions === 'number' && req.stopConditions.maxExecutions > 0
            ? Math.floor(req.stopConditions.maxExecutions)
            : undefined,
        maxConsecutiveFailures: Math.max(1, Math.floor(req.stopConditions?.maxConsecutiveFailures ?? 3)),
        stopAtIso: req.stopConditions?.stopAtIso,
        stopOnOutputEquals: req.stopConditions?.stopOnOutputEquals,
      },
      resourceAwareScheduling: {
        deferOnContention: req.resourceAwareScheduling?.deferOnContention ?? true,
        priority: Math.max(0, Math.min(100, Math.floor(req.resourceAwareScheduling?.priority ?? 40))),
      },
      boundDeviceIds,
      boundSystemIds,
      steps: orderedSteps,
      totalRuns: 0,
      successfulRuns: 0,
      failedRuns: 0,
      consecutiveFailures: 0,
      statusNote: requiresApproval
        ? 'Awaiting explicit operator approval before activation.'
        : 'Routine active and armed under approved authority boundary.',
    };

    this.routines.set(routineId, record);
    await this.persistRoutine(record);

    if (record.state === 'active' && record.trigger.kind === 'scheduled_interval') {
      this.armIntervalTimer(record);
    }

    await this.deps.security.recordAudit({
      category: 'orchestration',
      actorId: req.createdBy,
      action: 'are_routine_created',
      outcome: 'allowed',
      details: {
        routineId,
        name: record.name,
        triggerKind: record.trigger.kind,
        state: record.state,
        stepCount: record.steps.length,
        boundDeviceIds,
      },
    });

    return record;
  }

  async approveRoutine(
    routineId: string,
    approvedBy: string,
    note = 'Operator approved routine scope.'
  ): Promise<AutonomousRoutineRecord> {
    const routine = this.routines.get(routineId);
    if (!routine) throw new Error(`Routine "${routineId}" not found.`);
    if (routine.state === 'revoked_terminated') {
      throw new Error(`Routine "${routineId}" was revoked and cannot be re-approved.`);
    }

    const scopeHash = computeRoutineScopeHash({
      authorizedActorId: routine.authorizedActorId,
      boundDeviceIds: routine.boundDeviceIds,
      boundSystemIds: routine.boundSystemIds,
      steps: routine.steps,
    });

    routine.approval = {
      approved: true,
      approvedBy,
      approvedAt: new Date().toISOString(),
      scopeHash,
      note,
    };
    routine.state = 'active';
    routine.updatedAt = new Date().toISOString();
    routine.statusNote = `Approved by ${approvedBy}; active under scope ${scopeHash.slice(0, 10)}.`;

    await this.persistRoutine(routine);
    if (routine.trigger.kind === 'scheduled_interval') {
      this.armIntervalTimer(routine);
    }

    await this.deps.security.recordAudit({
      category: 'permission_decision',
      actorId: approvedBy,
      action: 'are_routine_approved',
      outcome: 'allowed',
      details: { routineId, scopeHash },
    });

    return routine;
  }

  async suspendRoutine(routineId: string, actorId: string, reason = 'Operator suspended routine.'): Promise<AutonomousRoutineRecord> {
    const routine = this.routines.get(routineId);
    if (!routine) throw new Error(`Routine "${routineId}" not found.`);
    if (routine.state === 'revoked_terminated') {
      throw new Error(`Routine "${routineId}" is permanently revoked.`);
    }
    this.disarmTimer(routineId);
    this.activeRunAbortFlags.add(routineId);
    this.activeAbortControllers.get(routineId)?.abort(reason);
    routine.state = 'suspended';
    routine.updatedAt = new Date().toISOString();
    routine.statusNote = reason;
    await this.persistRoutine(routine);
    await this.deps.security.recordAudit({
      category: 'orchestration',
      actorId,
      action: 'are_routine_suspended',
      outcome: 'recorded',
      details: { routineId, reason },
    });
    return routine;
  }

  async resumeRoutine(routineId: string, actorId: string): Promise<AutonomousRoutineRecord> {
    const routine = this.routines.get(routineId);
    if (!routine) throw new Error(`Routine "${routineId}" not found.`);
    if (routine.state === 'revoked_terminated') {
      throw new Error(`Routine "${routineId}" was revoked and cannot be resumed.`);
    }
    if (routine.state === 'paused_device_disconnected') {
      throw new Error(
        `Routine "${routineId}" is paused due to device disconnection; full device reconnection revalidation is required.`
      );
    }
    if (routine.requiresApproval && !routine.approval?.approved) {
      throw new Error(`Routine "${routineId}" requires explicit approval before activation.`);
    }
    routine.state = 'active';
    routine.consecutiveFailures = 0;
    routine.updatedAt = new Date().toISOString();
    routine.statusNote = `Resumed by ${actorId}.`;
    await this.persistRoutine(routine);
    if (routine.trigger.kind === 'scheduled_interval') {
      this.armIntervalTimer(routine);
    }
    return routine;
  }

  async revokeAndTerminateRoutine(
    routineId: string,
    actorId: string,
    reason = 'Authority revoked by operator.'
  ): Promise<AutonomousRoutineRecord> {
    const routine = this.routines.get(routineId);
    if (!routine) throw new Error(`Routine "${routineId}" not found.`);

    this.activeRunAbortFlags.add(routineId);
    this.activeAbortControllers.get(routineId)?.abort(reason);
    this.disarmTimer(routineId);
    routine.state = 'revoked_terminated';
    routine.revocationReason = reason;
    routine.updatedAt = new Date().toISOString();
    routine.statusNote = `Immediately terminated due to revocation: ${reason}`;

    // Reclaim any URAL leases held by this routine's actor
    await this.deps.arbitrator.revokeActorAccess(routine.authorizedActorId, reason);
    await this.persistRoutine(routine);

    await this.deps.security.recordAudit({
      category: 'permission_revocation',
      actorId,
      action: 'are_routine_revoked_terminated',
      outcome: 'denied',
      details: { routineId, authorizedActorId: routine.authorizedActorId, reason },
    });

    return routine;
  }

  /**
   * Interrupt-driven revocation handler wired directly into SecurityEngine, DACP, and URAL.
   * Immediately halts all active/paused routines bound to the revoked subject or device.
   */
  async handleRevocationInterrupt(params: {
    subjectId: string;
    deviceId?: string;
    reason: string;
  }): Promise<{ terminatedRoutineIds: string[]; reclaimedLeaseCount: number }> {
    const terminatedRoutineIds: string[] = [];
    for (const routine of this.routines.values()) {
      if (routine.state === 'revoked_terminated') continue;
      const matchesActor = routine.authorizedActorId === params.subjectId || routine.createdBy === params.subjectId;
      const matchesDevice =
        (params.deviceId && routine.boundDeviceIds.includes(params.deviceId)) ||
        routine.boundDeviceIds.includes(params.subjectId);
      const matchesSystem = routine.boundSystemIds.includes(params.subjectId);
      if (matchesActor || matchesDevice || matchesSystem) {
        this.activeRunAbortFlags.add(routine.routineId);
        this.activeAbortControllers.get(routine.routineId)?.abort(params.reason);
        this.disarmTimer(routine.routineId);
        routine.state = 'revoked_terminated';
        routine.revocationReason = params.reason;
        routine.updatedAt = new Date().toISOString();
        routine.statusNote = `Terminated immediately on revocation interrupt: ${params.reason}`;
        await this.persistRoutine(routine);
        terminatedRoutineIds.push(routine.routineId);
      }
    }

    const reclaimed = await this.deps.arbitrator.revokeActorAccess(params.subjectId, params.reason);
    let extraReclaimed = 0;
    if (params.deviceId && params.deviceId !== params.subjectId) {
      const devReclaimed = await this.deps.arbitrator.revokeActorAccess(params.deviceId, params.reason);
      extraReclaimed = devReclaimed.reclaimedLeases.length;
    }

    // Fail-closed Dynablock cache invalidation on any revocation interrupt (Box64 + SDIM/DACP safety)
    this.deps.uecl.cache.invalidateAll(
      `Revocation interrupt for "${params.subjectId}"${params.deviceId ? ` (device=${params.deviceId})` : ''}: ${params.reason}`
    );

    if (terminatedRoutineIds.length > 0) {
      await this.deps.security.recordAudit({
        category: 'permission_revocation',
        actorId: 'sosc-revocation-interrupt',
        action: 'are_revocation_interrupt_terminated_routines',
        outcome: 'denied',
        details: {
          subjectId: params.subjectId,
          deviceId: params.deviceId,
          terminatedRoutineIds,
          reclaimedLeaseCount: reclaimed.reclaimedLeases.length + extraReclaimed,
          reason: params.reason,
        },
      });
    }

    return {
      terminatedRoutineIds,
      reclaimedLeaseCount: reclaimed.reclaimedLeases.length + extraReclaimed,
    };
  }

  /**
   * Device disconnect handler: immediately aborts in-flight work, pauses bound routines,
   * disarms timers, invalidates cached Dynablocks, and reclaims all orphaned URAL leases
   * owned by or referencing the disconnected device.
   */
  async handleDeviceDisconnect(
    deviceId: string,
    reason = 'Device disconnected from transport.'
  ): Promise<{ pausedRoutineIds: string[]; reclaimedLeaseCount: number }> {
    // Also propagate disconnection into UDCR if present
    if (this.deps.udcr.getDevice(deviceId)) {
      await this.deps.udcr.markDeviceDisconnected(deviceId, reason);
    }

    // Invalidate any cached Dynablocks bound to the disconnected device
    this.deps.uecl.cache.invalidateMatching(
      (entry) => entry.ir.selectedTarget.deviceId === deviceId,
      `Device "${deviceId}" disconnected: ${reason}`
    );

    const pausedRoutineIds: string[] = [];
    for (const routine of this.routines.values()) {
      if (
        (routine.state === 'active' || routine.state === 'running') &&
        routine.boundDeviceIds.includes(deviceId)
      ) {
        this.activeRunAbortFlags.add(routine.routineId);
        this.activeAbortControllers.get(routine.routineId)?.abort(`Device "${deviceId}" disconnected: ${reason}`);
        this.disarmTimer(routine.routineId);
        routine.state = 'paused_device_disconnected';
        routine.lastRevalidationPassed = false;
        routine.updatedAt = new Date().toISOString();
        routine.statusNote = `Paused: bound device "${deviceId}" disconnected (${reason}). Full revalidation required on reconnect.`;
        await this.persistRoutine(routine);
        pausedRoutineIds.push(routine.routineId);
      }
    }

    // Reclaim any URAL leases held by or targeting the disconnected device so no orphaned ownership remains
    let reclaimedLeaseCount = 0;
    const actorReclaimed = await this.deps.arbitrator.revokeActorAccess(deviceId, reason);
    reclaimedLeaseCount += actorReclaimed.reclaimedLeases.length;

    const remainingLeases = this.deps.arbitrator.listLeases(false);
    for (const lease of remainingLeases) {
      if (
        lease.ownerSystemId === deviceId ||
        lease.holderSystemId === deviceId ||
        lease.resourceKey === deviceId ||
        lease.resourceKey.includes(`:${deviceId}:`) ||
        lease.resourceKey.endsWith(`:${deviceId}`)
      ) {
        try {
          const rel = await this.deps.arbitrator.releaseLeaseWithPromotion(lease.leaseId, {
            actorSystemId: 'sosc-are-disconnect-reclaim',
            operatorOverride: true,
          });
          if (rel.released) {
            reclaimedLeaseCount += 1;
          }
        } catch {
          // Lease already released concurrently
        }
      }
    }

    await this.deps.security.recordAudit({
      category: 'hybrid_event',
      actorId: 'sosc-are-lifecycle',
      action: 'are_device_disconnected_routines_paused',
      targetSystemId: deviceId,
      outcome: 'recorded',
      details: { deviceId, pausedRoutineIds, reclaimedLeaseCount, reason },
    });

    return { pausedRoutineIds, reclaimedLeaseCount };
  }

  /**
   * Device reconnect handler: performs FULL security, identity, revocation, UDCR stage,
   * and UOIC compilation revalidation before resuming any paused routine.
   */
  async handleDeviceReconnect(deviceId: string): Promise<{
    deviceId: string;
    revalidated: boolean;
    resumedRoutineIds: string[];
    blockedRoutineIds: string[];
    errors: string[];
  }> {
    const errors: string[] = [];
    const resumedRoutineIds: string[] = [];
    const blockedRoutineIds: string[] = [];
    const nowIso = new Date().toISOString();

    // 1. Local SDIM check
    const sdimState = this.deps.sdim.getLifecycleState();
    if (sdimState === 'REVOKED' || sdimState === 'SUSPENDED') {
      errors.push(`Local SDIM identity state "${sdimState}" prevents revalidation.`);
    }

    // 2. DACP revocation & uncertainty check
    const allScopesMask =
      DACP_SCOPE.SENSING |
      DACP_SCOPE.ACTUATION |
      DACP_SCOPE.COMMUNICATION |
      DACP_SCOPE.ADMINISTRATIVE;
    const dacpSnap = this.deps.dacp?.getOverviewSnapshot();
    if (this.deps.dacp) {
      if (dacpSnap?.authorityUncertain) {
        errors.push(`DACP authority uncertain: ${dacpSnap.authorityUncertaintyReason ?? 'ledger conflict'}.`);
      }
      if (this.deps.dacp.isScopeRevoked(deviceId, allScopesMask)) {
        errors.push(`Device "${deviceId}" is revoked in DACP revocation ledger.`);
      }
    }

    // 3. UDCR live verification stage check (must be re-verified to connected or operational after reconnect)
    const udcrDev = this.deps.udcr.getDevice(deviceId);
    if (!udcrDev) {
      errors.push(`Device "${deviceId}" not found in UDCR.`);
    } else if (
      !udcrDev.stageMatrix.connected.verified ||
      (udcrDev.highestVerifiedStage !== 'connected' && udcrDev.highestVerifiedStage !== 'operational')
    ) {
      errors.push(
        `Device "${deviceId}" has not completed post-reconnect identity/capability verification (stage=${udcrDev.highestVerifiedStage}).`
      );
    }

    const affected = Array.from(this.routines.values()).filter(
      (r) => r.state === 'paused_device_disconnected' && r.boundDeviceIds.includes(deviceId)
    );

    for (const routine of affected) {
      const routineErrors = [...errors];

      // Check actor revocation
      if (this.deps.dacp?.isScopeRevoked(routine.authorizedActorId, allScopesMask)) {
        routineErrors.push(`Authorized actor "${routine.authorizedActorId}" is revoked in DACP.`);
      }

      // Verify scope hash has not been tampered with
      const currentScopeHash = computeRoutineScopeHash({
        authorizedActorId: routine.authorizedActorId,
        boundDeviceIds: routine.boundDeviceIds,
        boundSystemIds: routine.boundSystemIds,
        steps: routine.steps,
      });
      if (routine.approval && routine.approval.scopeHash !== currentScopeHash) {
        routineErrors.push('Routine approval scope hash mismatch; re-approval required.');
      }

      // Re-compile every step through UOIC to verify live compatibility & permissions
      if (routineErrors.length === 0) {
        for (const step of routine.steps) {
          const ir = await this.deps.uoic.compile({
            ...step.compileRequest,
            actorId: routine.authorizedActorId,
            mode: 'autonomous_routine',
          });
          if (!ir.executable) {
            routineErrors.push(
              `Step "${step.stepId}" failed post-reconnect UOIC revalidation: ${ir.blockingReasons.join('; ')}`
            );
          }
        }
      }

      routine.lastRevalidationAt = nowIso;
      if (routineErrors.length === 0) {
        this.activeRunAbortFlags.delete(routine.routineId);
        routine.state = 'active';
        routine.lastRevalidationPassed = true;
        routine.updatedAt = nowIso;
        routine.statusNote = `Revalidated device "${deviceId}" (SDIM, DACP, UDCR, UOIC) and resumed routine.`;
        await this.persistRoutine(routine);
        if (routine.trigger.kind === 'scheduled_interval') {
          this.armIntervalTimer(routine);
        }
        resumedRoutineIds.push(routine.routineId);
      } else {
        routine.lastRevalidationPassed = false;
        routine.updatedAt = nowIso;
        routine.statusNote = `Reconnect revalidation failed: ${routineErrors[0]}`;
        await this.persistRoutine(routine);
        blockedRoutineIds.push(routine.routineId);
      }
    }

    await this.deps.security.recordAudit({
      category: 'permission_decision',
      actorId: 'sosc-are-lifecycle',
      action: 'are_device_reconnected_revalidation',
      targetSystemId: deviceId,
      outcome: blockedRoutineIds.length === 0 && errors.length === 0 ? 'allowed' : 'denied',
      details: { deviceId, resumedRoutineIds, blockedRoutineIds, errors },
    });

    return {
      deviceId,
      revalidated: errors.length === 0 && blockedRoutineIds.length === 0,
      resumedRoutineIds,
      blockedRoutineIds,
      errors,
    };
  }

  /**
   * Emits a named operational event to trigger matching event-driven routines.
   */
  async emitEvent(
    topic: string,
    payload: Record<string, unknown> = {}
  ): Promise<{ topic: string; triggeredRuns: RoutineExecutionHistoryEntry[] }> {
    const triggeredRuns: RoutineExecutionHistoryEntry[] = [];
    for (const routine of this.routines.values()) {
      if (
        routine.state === 'active' &&
        routine.trigger.kind === 'event_triggered' &&
        routine.trigger.eventTopic === topic
      ) {
        const run = await this.triggerRoutineRun(
          routine.routineId,
          `event:${topic} (${Object.keys(payload).length} field(s))`
        );
        triggeredRuns.push(run);
      }
    }
    return { topic, triggeredRuns };
  }

  /**
   * Executes one iteration of a routine, enforcing operating window, condition evaluation,
   * live revocation checks, URAL contention deferral, dependency ordering, retries,
   * failure thresholds, and stop conditions.
   */
  async triggerRoutineRun(
    routineId: string,
    triggerReason = 'manual_trigger',
    nowOverride?: Date
  ): Promise<RoutineExecutionHistoryEntry> {
    const routine = this.routines.get(routineId);
    if (!routine) throw new Error(`Routine "${routineId}" not found.`);

    const startedDate = nowOverride ?? new Date();
    const startedMs = Date.now();
    const startedAt = startedDate.toISOString();
    const runId = `run_${crypto.randomBytes(6).toString('hex')}`;

    // 0. Synchronous concurrency guard (BEFORE any await) to eliminate overlapping runs & duplicate lease races
    if (this.inFlightRuns.has(routineId)) {
      const completedAt = new Date().toISOString();
      const dupEntry: RoutineExecutionHistoryEntry = {
        runId,
        routineId,
        runNumber: routine.totalRuns,
        triggerReason,
        startedAt,
        completedAt,
        durationMs: Math.max(1, Date.now() - startedMs),
        status: 'skipped_concurrent_duplicate',
        stepResults: [],
        summary: `Deduplicated concurrent trigger (${triggerReason}): routine "${routine.name}" already has an active run in flight.`,
      };
      this.history.unshift(dupEntry);
      if (this.history.length > 300) this.history = this.history.slice(0, 300);
      await this.storage.set(ARE_HISTORY_NS, runId, dupEntry);
      return dupEntry;
    }

    this.inFlightRuns.add(routineId);
    const runController = new AbortController();
    this.activeAbortControllers.set(routineId, runController);

    try {
      const runNumber = routine.totalRuns + 1;

      const finalizeHistory = async (
        status: RoutineExecutionHistoryEntry['status'],
        stepResults: RoutineExecutionHistoryEntry['stepResults'],
        summary: string
      ): Promise<RoutineExecutionHistoryEntry> => {
        const entry: RoutineExecutionHistoryEntry = {
          runId,
          routineId,
          runNumber,
          triggerReason,
          startedAt,
          completedAt: new Date().toISOString(),
          durationMs: Math.max(1, Date.now() - startedMs),
          status,
          stepResults,
          summary,
        };
        this.history.unshift(entry);
        if (this.history.length > 300) this.history = this.history.slice(0, 300);
        await this.storage.set(ARE_HISTORY_NS, runId, entry);
        routine.lastRunAt = entry.completedAt;
        routine.lastRunId = runId;
        routine.lastRunStatus = status;
        routine.updatedAt = entry.completedAt;
        await this.persistRoutine(routine);
        return entry;
      };

      // 1. State gate
      if (routine.state !== 'active') {
        return finalizeHistory(
          routine.state === 'revoked_terminated' ? 'revoked_aborted' : 'blocked_revalidation',
          [],
          `Routine "${routine.name}" is in state "${routine.state}" and cannot run.`
        );
      }

      // 2. Stop-condition pre-check (time limit or maxExecutions)
      if (
        routine.stopConditions.stopAtIso &&
        startedDate.getTime() >= Date.parse(routine.stopConditions.stopAtIso)
      ) {
        this.disarmTimer(routineId);
        routine.state = 'completed_stop_condition';
        routine.statusNote = `Stop condition reached: stopAtIso (${routine.stopConditions.stopAtIso}).`;
        return finalizeHistory('skipped_window', [], routine.statusNote);
      }
      if (
        routine.stopConditions.maxExecutions &&
        routine.totalRuns >= routine.stopConditions.maxExecutions
      ) {
        this.disarmTimer(routineId);
        routine.state = 'completed_stop_condition';
        routine.statusNote = `Stop condition reached: maxExecutions (${routine.stopConditions.maxExecutions}).`;
        return finalizeHistory('skipped_window', [], routine.statusNote);
      }

      // 3. Operating window check
      if (!isWithinOperatingWindow(routine.operatingWindow, startedDate)) {
        return finalizeHistory(
          'skipped_window',
          [],
          `Skipped run: current UTC time (${startedDate.toISOString()}) is outside configured operating window.`
        );
      }

      // 4. Conditional trigger evaluation
      if (routine.trigger.kind === 'conditional_trigger' && routine.trigger.condition) {
        const condResult = this.evaluateCondition(routine.trigger.condition);
        if (!condResult.matched) {
          return finalizeHistory('skipped_condition', [], `Condition not met: ${condResult.detail}`);
        }
      }

      // 5. Live authority & revocation pre-flight (SDIM + DACP + approval scope hash)
      const allScopesMask =
        DACP_SCOPE.SENSING |
        DACP_SCOPE.ACTUATION |
        DACP_SCOPE.COMMUNICATION |
        DACP_SCOPE.ADMINISTRATIVE;
      const dacpSnap = this.deps.dacp?.getOverviewSnapshot();
      const isRevoked =
        this.deps.sdim.getLifecycleState() === 'REVOKED' ||
        this.deps.sdim.getLifecycleState() === 'SUSPENDED' ||
        Boolean(dacpSnap?.authorityUncertain) ||
        Boolean(this.deps.dacp?.isScopeRevoked(routine.authorizedActorId, allScopesMask)) ||
        routine.boundDeviceIds.some((d) => Boolean(this.deps.dacp?.isScopeRevoked(d, allScopesMask)));

      if (isRevoked) {
        await this.revokeAndTerminateRoutine(
          routineId,
          'sosc-are-preflight',
          'Revoked identity or uncertain authority detected at routine pre-flight.'
        );
        return finalizeHistory(
          'revoked_aborted',
          [],
          'Routine aborted and terminated immediately: actor or bound device authority revoked.'
        );
      }

      // Check bound UDCR devices are still connected & verified
      for (const devId of routine.boundDeviceIds) {
        const dev = this.deps.udcr.getDevice(devId);
        if (dev && !dev.stageMatrix.connected.verified) {
          await this.handleDeviceDisconnect(devId, `UDCR stage is ${dev.highestVerifiedStage}`);
          return finalizeHistory(
            'blocked_revalidation',
            [],
            `Routine paused: bound device "${devId}" is in stage "${dev.highestVerifiedStage}".`
          );
        }
      }

      // Check approval scope hash (never elevate or silently expand permissions across repetitions)
      const currentScopeHash = computeRoutineScopeHash({
        authorizedActorId: routine.authorizedActorId,
        boundDeviceIds: routine.boundDeviceIds,
        boundSystemIds: routine.boundSystemIds,
        steps: routine.steps,
      });
      if (routine.approval && routine.approval.scopeHash !== currentScopeHash) {
        routine.state = 'suspended';
        routine.statusNote = 'Suspended: routine scope hash changed after approval; re-approval required.';
        return finalizeHistory('blocked_revalidation', [], routine.statusNote);
      }

      // 6. Execute steps in topological dependency order
      this.activeRunAbortFlags.delete(routineId);
      routine.state = 'running';
      await this.persistRoutine(routine);
      const orderedSteps = topologicalOrderSteps(routine.steps);
      const stepResults: RoutineExecutionHistoryEntry['stepResults'] = [];
      let allSucceeded = true;
      let deferredByContention = false;
      let interruptedMidRun = false;
      let revokedMidRun = false;
      let stopOnOutputMatched = false;

      for (const step of orderedSteps) {
        if (this.activeRunAbortFlags.has(routineId) || runController.signal.aborted) {
          interruptedMidRun = true;
          break;
        }

        // Check dependencies succeeded
        const depFailed = (step.dependsOnStepIds ?? []).some(
          (depId) => !stepResults.find((r) => r.stepId === depId)?.succeeded
        );
        if (depFailed) {
          allSucceeded = false;
          stepResults.push({
            stepId: step.stepId,
            operationKey: step.compileRequest.operationKey ?? step.compileRequest.intentText ?? 'unknown',
            succeeded: false,
            attempts: 0,
            verified: false,
            errorCode: 'DEPENDENCY_FAILED',
            errorMessage: 'Skipped because an upstream dependency step failed.',
          });
          continue;
        }

        // Compile fresh UOIC-IR for this iteration (strictly preserving authority boundaries)
        const ir = await this.deps.uoic.compile({
          ...step.compileRequest,
          actorId: routine.authorizedActorId,
          mode: 'autonomous_routine',
          priority: step.compileRequest.priority ?? routine.resourceAwareScheduling.priority,
        });

        if (this.activeRunAbortFlags.has(routineId) || runController.signal.aborted) {
          interruptedMidRun = true;
          break;
        }

        // URAL resource-aware scheduling deferral check
        if (routine.resourceAwareScheduling.deferOnContention && ir.resourceArbitrationPreview.currentlyContended) {
          const activeLeases = this.deps.arbitrator
            .listLeases(false)
            .filter((l) => l.resourceKey === ir.executionPathway.resourceKey);
          const heldByOtherExclusive = activeLeases.some(
            (l) => l.holderSystemId !== routine.authorizedActorId && l.mode === 'exclusive'
          );
          if (heldByOtherExclusive) {
            deferredByContention = true;
            stepResults.push({
              stepId: step.stepId,
              operationKey: ir.genericOperation.operationKey,
              succeeded: false,
              attempts: 0,
              irId: ir.irId,
              verified: false,
              errorCode: 'DEFERRED_URAL_CONTENTION',
              errorMessage: `Deferred run: URAL resource "${ir.executionPathway.resourceKey}" is exclusively held by another actor.`,
            });
            break;
          }
        }

        // Execute with retry & interruptible bounded exponential backoff
        const maxAttempts = routine.retryPolicy.maxRetries + 1;
        let attempts = 0;
        let lastExec: UeclExecutionResult | undefined;

        for (let attempt = 1; attempt <= maxAttempts; attempt++) {
          if (this.activeRunAbortFlags.has(routineId) || runController.signal.aborted) {
            interruptedMidRun = true;
            break;
          }
          attempts = attempt;
          lastExec = await this.deps.uecl.executeCompiledIR(ir, {
            actorId: routine.authorizedActorId,
            explicitApprovalGranted: Boolean(routine.approval?.approved),
            approvedBy: routine.approval?.approvedBy,
            allowCompatibilityFallback: step.compileRequest.allowFallbackPathways,
            routineId,
            signal: runController.signal,
          });

          if (lastExec.status === 'revoked') {
            revokedMidRun = true;
            interruptedMidRun = true;
            break;
          }
          if (lastExec.status === 'cancelled' || runController.signal.aborted) {
            interruptedMidRun = true;
            break;
          }
          if (lastExec.status === 'blocked_resource_contention') {
            deferredByContention = true;
            break;
          }
          if (lastExec.succeeded) {
            break;
          }
          if (attempt < maxAttempts) {
            const delayMs = Math.min(
              500,
              Math.round(routine.retryPolicy.backoffMs * Math.pow(routine.retryPolicy.backoffMultiplier, attempt - 1))
            );
            const completedSleep = await sleepInterruptible(delayMs, runController.signal);
            if (!completedSleep) {
              interruptedMidRun = true;
              break;
            }
          }
        }

        if (interruptedMidRun) {
          const stateNow = routine.state as RoutineLifecycleState;
          const isDisconnect = stateNow === 'paused_device_disconnected';
          const isSuspended = stateNow === 'suspended';
          stepResults.push({
            stepId: step.stepId,
            operationKey: ir.genericOperation.operationKey,
            succeeded: false,
            attempts,
            executionId: lastExec?.executionId,
            irId: ir.irId,
            verified: false,
            errorCode: isDisconnect
              ? 'DEVICE_DISCONNECTED_MID_RUN'
              : isSuspended
                ? 'SUSPENDED_MID_RUN'
                : 'REVOKED_MID_RUN',
            errorMessage:
              lastExec?.error?.message ??
              (isDisconnect
                ? 'Bound device disconnected during routine execution.'
                : isSuspended
                  ? 'Routine suspended during execution.'
                  : 'Revocation interrupt received during routine execution.'),
          });
          break;
        }

        if (deferredByContention) {
          stepResults.push({
            stepId: step.stepId,
            operationKey: ir.genericOperation.operationKey,
            succeeded: false,
            attempts,
            executionId: lastExec?.executionId,
            irId: ir.irId,
            verified: false,
            errorCode: 'URAL_RESOURCE_CONTENTION',
            errorMessage: lastExec?.error?.message ?? 'URAL resource contention deferred execution.',
          });
          break;
        }

        const stepOk = Boolean(lastExec?.succeeded);
        stepResults.push({
          stepId: step.stepId,
          operationKey: ir.genericOperation.operationKey,
          succeeded: stepOk,
          attempts,
          executionId: lastExec?.executionId,
          irId: ir.irId,
          verified: Boolean(lastExec?.verification.verified),
          errorCode: lastExec?.error?.code,
          errorMessage: lastExec?.error?.message,
          output: lastExec?.output,
        });

        if (
          stepOk &&
          routine.stopConditions.stopOnOutputEquals &&
          lastExec?.output &&
          lastExec.output[routine.stopConditions.stopOnOutputEquals.field] ===
            routine.stopConditions.stopOnOutputEquals.value
        ) {
          stopOnOutputMatched = true;
        }

        if (!stepOk) {
          allSucceeded = false;
          if (!step.continueOnError) break;
        }
      }

      // 7. Reconcile post-run routine lifecycle state (may have mutated concurrently via revocation, disconnect, or suspend)
      const currentState = routine.state as RoutineLifecycleState;
      if (currentState === 'paused_device_disconnected') {
        return finalizeHistory(
          'blocked_revalidation',
          stepResults,
          'Routine paused mid-run due to bound device disconnection; full revalidation required on reconnect.'
        );
      }

      if (currentState === 'suspended') {
        return finalizeHistory(
          'blocked_revalidation',
          stepResults,
          'Routine interrupted mid-run because operator suspended it.'
        );
      }

      if (revokedMidRun || interruptedMidRun || currentState === 'revoked_terminated') {
        if (currentState !== 'revoked_terminated') {
          await this.revokeAndTerminateRoutine(
            routineId,
            'sosc-are-runtime',
            'Revoked during routine execution.'
          );
        }
        return finalizeHistory(
          'revoked_aborted',
          stepResults,
          'Routine aborted mid-run due to revocation interrupt.'
        );
      }

      if (deferredByContention) {
        routine.state = 'active';
        routine.statusNote = 'Last run deferred due to URAL resource contention; remains active.';
        return finalizeHistory(
          'deferred_contention',
          stepResults,
          'Execution deferred due to active URAL exclusive lease contention.'
        );
      }

      routine.totalRuns += 1;
      if (allSucceeded) {
        routine.successfulRuns += 1;
        routine.consecutiveFailures = 0;
        if (
          stopOnOutputMatched ||
          (routine.stopConditions.maxExecutions && routine.totalRuns >= routine.stopConditions.maxExecutions)
        ) {
          this.disarmTimer(routineId);
          routine.state = 'completed_stop_condition';
          routine.statusNote = stopOnOutputMatched
            ? `Completed: stopOnOutputEquals matched (${routine.stopConditions.stopOnOutputEquals?.field}).`
            : `Completed: reached maxExecutions (${routine.stopConditions.maxExecutions}).`;
        } else {
          routine.state = 'active';
          routine.statusNote = `Run #${routine.totalRuns} succeeded (${stepResults.length} step(s) verified).`;
        }
        return finalizeHistory(
          'succeeded',
          stepResults,
          `Run #${routine.totalRuns} completed cleanly across ${stepResults.length} verified step(s).`
        );
      }

      routine.failedRuns += 1;
      routine.consecutiveFailures += 1;
      if (routine.consecutiveFailures >= routine.stopConditions.maxConsecutiveFailures) {
        this.disarmTimer(routineId);
        routine.state = 'halted_failure_threshold';
        routine.statusNote = `Halted automatically after ${routine.consecutiveFailures} consecutive failure(s) (threshold=${routine.stopConditions.maxConsecutiveFailures}).`;
      } else {
        routine.state = 'active';
        routine.statusNote = `Run #${routine.totalRuns} failed (${routine.consecutiveFailures}/${routine.stopConditions.maxConsecutiveFailures} consecutive failures).`;
      }
      return finalizeHistory('failed', stepResults, routine.statusNote);
    } finally {
      this.inFlightRuns.delete(routineId);
      this.activeAbortControllers.delete(routineId);
    }
  }

  inspectBackgroundServiceCapabilities(): BackgroundServiceCapabilityReport {
    const platform = process.platform;
    let managedServiceAvailable = false;
    let serviceMechanism: BackgroundServiceCapabilityReport['serviceMechanism'] =
      'in_process_persistent_scheduler';
    let note =
      'Routines persist across restarts via SoSC StorageAdapter and execute via in-process scheduler.';

    if (platform === 'linux') {
      const hasSystemd = fs.existsSync('/run/systemd/system');
      managedServiceAvailable = hasSystemd;
      serviceMechanism = hasSystemd ? 'systemd_linux' : 'in_process_persistent_scheduler';
      note = hasSystemd
        ? 'Linux systemd service manager detected (/run/systemd/system) alongside persistent StorageAdapter recovery.'
        : 'Linux container/user-space runtime (no systemd PID 1); persistent StorageAdapter recovery and in-process scheduler active.';
    } else if (platform === 'darwin') {
      serviceMechanism = 'launchd_macos';
      managedServiceAvailable = true;
      note = 'macOS launchd service layer available alongside persistent StorageAdapter recovery.';
    } else if (platform === 'win32') {
      serviceMechanism = 'windows_service';
      managedServiceAvailable = true;
      note = 'Windows Service Control Manager available alongside persistent StorageAdapter recovery.';
    }

    return {
      inspectedAt: new Date().toISOString(),
      hostPlatform: platform,
      managedServiceAvailable,
      serviceMechanism,
      persistedAcrossProcessRestart: true,
      note,
    };
  }

  listRoutines(): AutonomousRoutineRecord[] {
    return Array.from(this.routines.values()).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  getRoutine(routineId: string): AutonomousRoutineRecord | undefined {
    return this.routines.get(routineId);
  }

  listHistory(routineId?: string, limit = 50): RoutineExecutionHistoryEntry[] {
    const filtered = routineId
      ? this.history.filter((h) => h.routineId === routineId)
      : this.history;
    return filtered.slice(0, Math.max(1, Math.min(200, limit)));
  }

  private evaluateCondition(rule: RoutineConditionRule): { matched: boolean; detail: string } {
    if (rule.metric === 'always_true') {
      return { matched: true, detail: 'always_true rule matched.' };
    }
    if (rule.metric === 'memory_utilization_gte') {
      const total = os.totalmem();
      const usedPct = Math.round(((total - os.freemem()) / Math.max(1, total)) * 1000) / 10;
      const threshold = rule.threshold ?? 80;
      return {
        matched: usedPct >= threshold,
        detail: `Host memory utilization ${usedPct}% vs threshold ${threshold}%.`,
      };
    }
    if (rule.metric === 'contended_resources_gte') {
      const waiters = this.deps.arbitrator.listWaitQueue(false).length;
      const threshold = rule.threshold ?? 1;
      return {
        matched: waiters >= threshold,
        detail: `URAL queued waiters ${waiters} vs threshold ${threshold}.`,
      };
    }
    if (rule.metric === 'device_stage_equals') {
      const dev = rule.targetDeviceId ? this.deps.udcr.getDevice(rule.targetDeviceId) : undefined;
      const actual = dev?.highestVerifiedStage ?? 'not_found';
      const expected = rule.expectedValue ?? 'operational';
      return {
        matched: actual === expected,
        detail: `UDCR device "${rule.targetDeviceId ?? 'unset'}" stage=${actual} (expected ${expected}).`,
      };
    }

    const saieSnap = this.deps.saie.getOverviewSnapshot();
    const preds = saieSnap.predictions ?? [];
    if (rule.metric === 'saie_degradation_risk_gte') {
      const maxRisk = preds.reduce((m, p) => Math.max(m, p.connectivityDegradationRisk), 0);
      const threshold = rule.threshold ?? 0.5;
      return {
        matched: maxRisk >= threshold,
        detail: `SAIE max connectivity degradation risk ${maxRisk} vs threshold ${threshold}.`,
      };
    }
    if (rule.metric === 'saie_shortage_risk_gte') {
      const maxRisk = preds.reduce((m, p) => Math.max(m, p.resourceShortageRisk), 0);
      const threshold = rule.threshold ?? 0.5;
      return {
        matched: maxRisk >= threshold,
        detail: `SAIE max resource shortage risk ${maxRisk} vs threshold ${threshold}.`,
      };
    }
    return { matched: false, detail: `Unsupported condition metric "${rule.metric}".` };
  }

  private armIntervalTimer(routine: AutonomousRoutineRecord): void {
    this.disarmTimer(routine.routineId);
    const intervalMs = Math.max(1000, (routine.trigger.intervalSeconds ?? 60) * 1000);
    const timer = setInterval(() => {
      void this.triggerRoutineRun(routine.routineId, 'scheduled_interval').catch(() => {});
    }, intervalMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
    this.timers.set(routine.routineId, timer);
  }

  private disarmTimer(routineId: string): void {
    const existing = this.timers.get(routineId);
    if (existing) {
      clearInterval(existing);
      this.timers.delete(routineId);
    }
  }

  private async persistRoutine(routine: AutonomousRoutineRecord): Promise<void> {
    await this.storage.set(ARE_ROUTINES_NS, routine.routineId, routine);
  }
}
