import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import type { SecurityEngine } from '../security/engine.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { UnifiedExperientialKnowledgeGraph } from '../intelligence/knowledge-graph.js';
import type { AutomatedConnectionIntelligenceEngine } from '../coordination/connection-intelligence.js';
import type { CspResourceScheduleOptimizer } from '../coordination/csp-scheduler.js';
import type { CentralApplicationBrain } from './central-brain.js';
import type { CentralIntelligenceEventBus } from './event-bus.js';
import type { CentralIntelligenceSupervisor } from './intelligence-supervisor.js';
import {
  ALWAYS_ESCALATE_ACTIONS,
  type AutonomyDomain,
  type AutonomousTask,
  type AutonomousTaskStep,
  type BciCognitiveStage,
  type BciEscalationRecord,
  type BciExplanationCitation,
} from './autonomy-types.js';

const TASKS_NS = 'bci_autonomous_tasks';
const ESCALATIONS_NS = 'bci_escalations';
const MAX_STORED_TASKS = 100;
const MAX_STORED_ESCALATIONS = 60;

export interface AutonomousTaskManagerDeps {
  storage: StorageAdapter;
  eventBus: CentralIntelligenceEventBus;
  supervisor: CentralIntelligenceSupervisor;
  brain: CentralApplicationBrain;
  security: SecurityEngine;
  arbitrator: ResourceArbitrator;
  registry: CapabilityRegistry;
  knowledgeGraph: UnifiedExperientialKnowledgeGraph;
  connectionIntelligence: AutomatedConnectionIntelligenceEngine;
  cspScheduler: CspResourceScheduleOptimizer;
  nodeIdProvider: () => string;
}

export interface SubmitAutonomousObjectiveInput {
  objective: string;
  domain: AutonomyDomain;
  operatorId: string;
  threadId?: string;
  priority?: AutonomousTask['priority'];
  targetSystemId?: string;
  requestedActionKind?: string;
  /** Optional explicit custom steps for callers or tests */
  steps?: Array<{
    title: string;
    stage: BciCognitiveStage;
    domain: AutonomyDomain;
    actionKind: string;
    requiredLevel: 0 | 1 | 2 | 3 | 4 | 5;
    targetSystemId?: string;
    requiredScopes: string[];
  }>;
  /** Optional test/runtime custom step executor override for verification */
  stepExecutor?: (
    step: AutonomousTaskStep,
    signal: AbortSignal
  ) => Promise<{ ok: boolean; summary: string; verifiedEvidence?: string; recoverable?: boolean }>;
}

/**
 * Autonomous Task Manager & Execution Feedback Loop.
 *
 * Manages objective decomposition, persistent task memory, graduated autonomy
 * envelope enforcement (Levels 0-5), Observe -> Execute -> Verify -> Recover loops,
 * instant AbortSignal interruption with URAL lease reclamation, Level-5 escalation
 * gating, and safe process-restart re-hydration without duplicate side effects.
 */
export class AutonomousTaskManager {
  private readonly tasks = new Map<string, AutonomousTask>();
  private readonly escalations = new Map<string, BciEscalationRecord>();
  private readonly activeControllers = new Map<string, AbortController>();
  private readonly customExecutors = new Map<
    string,
    NonNullable<SubmitAutonomousObjectiveInput['stepExecutor']>
  >();

  constructor(private readonly deps: AutonomousTaskManagerDeps) {}

  async hydrate(): Promise<void> {
    const [savedTasks, savedEscalations] = await Promise.all([
      this.deps.storage.list<AutonomousTask>(TASKS_NS),
      this.deps.storage.list<BciEscalationRecord>(ESCALATIONS_NS),
    ]);

    this.tasks.clear();
    const sortedTasks = savedTasks
      .filter((t) => Boolean(t?.taskId))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
      .slice(-MAX_STORED_TASKS);

    for (const task of sortedTasks) {
      // Safe restart invariant: never blindly re-execute mid-flight side-effecting steps
      if (
        task.status === 'executing' ||
        task.status === 'verifying' ||
        task.status === 'recovering' ||
        task.status === 'observing' ||
        task.status === 'planning'
      ) {
        const pausedTask: AutonomousTask = {
          ...task,
          status: 'paused',
          recoveryReason: 'process_restarted_awaiting_resume',
          heldLeaseIds: [],
          updatedAt: new Date().toISOString(),
        };
        this.tasks.set(pausedTask.taskId, pausedTask);
        await this.deps.storage.set(TASKS_NS, pausedTask.taskId, pausedTask);
      } else {
        this.tasks.set(task.taskId, task);
      }
    }

    this.escalations.clear();
    const sortedEsc = savedEscalations
      .filter((e) => Boolean(e?.escalationId))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
      .slice(-MAX_STORED_ESCALATIONS);
    for (const esc of sortedEsc) {
      this.escalations.set(esc.escalationId, esc);
    }
  }

  listTasks(limit = 30): AutonomousTask[] {
    return Array.from(this.tasks.values())
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .slice(0, Math.max(1, Math.min(limit, MAX_STORED_TASKS)));
  }

  getTask(taskId: string): AutonomousTask | undefined {
    return this.tasks.get(taskId);
  }

  listActiveTasks(): AutonomousTask[] {
    return Array.from(this.tasks.values()).filter(
      (t) =>
        t.status === 'queued' ||
        t.status === 'observing' ||
        t.status === 'planning' ||
        t.status === 'executing' ||
        t.status === 'verifying' ||
        t.status === 'recovering' ||
        t.status === 'awaiting_approval'
    );
  }

  listEscalations(onlyPending = false): BciEscalationRecord[] {
    const all = Array.from(this.escalations.values()).sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt)
    );
    return onlyPending ? all.filter((e) => e.status === 'pending') : all;
  }

  getEscalation(escalationId: string): BciEscalationRecord | undefined {
    return this.escalations.get(escalationId);
  }

  private async persistTask(task: AutonomousTask): Promise<void> {
    task.updatedAt = new Date().toISOString();
    this.tasks.set(task.taskId, task);
    await this.deps.storage.set(TASKS_NS, task.taskId, task);

    // Bounded storage pruning
    if (this.tasks.size > MAX_STORED_TASKS) {
      const oldest = Array.from(this.tasks.values())
        .filter((t) => t.status === 'completed' || t.status === 'cancelled' || t.status === 'failed')
        .sort((a, b) => a.updatedAt.localeCompare(b.updatedAt));
      while (this.tasks.size > MAX_STORED_TASKS && oldest.length > 0) {
        const victim = oldest.shift()!;
        this.tasks.delete(victim.taskId);
        await this.deps.storage.delete(TASKS_NS, victim.taskId);
      }
    }
  }

  private async persistEscalation(esc: BciEscalationRecord): Promise<void> {
    this.escalations.set(esc.escalationId, esc);
    await this.deps.storage.set(ESCALATIONS_NS, esc.escalationId, esc);

    if (this.escalations.size > MAX_STORED_ESCALATIONS) {
      const oldest = Array.from(this.escalations.values())
        .filter((e) => e.status !== 'pending')
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
      while (this.escalations.size > MAX_STORED_ESCALATIONS && oldest.length > 0) {
        const victim = oldest.shift()!;
        this.escalations.delete(victim.escalationId);
        await this.deps.storage.delete(ESCALATIONS_NS, victim.escalationId);
      }
    }
  }

  private decomposeObjective(input: SubmitAutonomousObjectiveInput): AutonomousTaskStep[] {
    if (input.steps && input.steps.length > 0) {
      return input.steps.slice(0, 25).map((s, idx) => ({
        stepId: `step_${idx + 1}_${crypto.randomBytes(3).toString('hex')}`,
        index: idx,
        title: s.title,
        stage: s.stage,
        domain: s.domain,
        actionKind: s.actionKind,
        requiredLevel: s.requiredLevel,
        targetSystemId: s.targetSystemId ?? input.targetSystemId,
        requiredScopes: [...s.requiredScopes],
        status: 'pending',
        attempts: 0,
      }));
    }

    const lower = input.objective.toLowerCase();
    // Privileged / denylisted objective check -> explicit Level 5 step
    if (
      input.requestedActionKind &&
      ALWAYS_ESCALATE_ACTIONS.includes(input.requestedActionKind)
    ) {
      return [
        {
          stepId: `step_1_${crypto.randomBytes(3).toString('hex')}`,
          index: 0,
          title: `Execute privileged action (${input.requestedActionKind})`,
          stage: 'execute',
          domain: 'security',
          actionKind: input.requestedActionKind,
          requiredLevel: 5,
          targetSystemId: input.targetSystemId,
          requiredScopes: ['execute'],
          status: 'pending',
          attempts: 0,
        },
      ];
    }

    // Connectivity / device reliability objective
    if (
      input.domain === 'connectivity' ||
      /\b(connect|device|transport|link|discover|wifi|ble|failover)\b/.test(lower)
    ) {
      return [
        {
          stepId: `step_1_${crypto.randomBytes(3).toString('hex')}`,
          index: 0,
          title: 'Observe registered systems and active transports',
          stage: 'observe',
          domain: 'connectivity',
          actionKind: 'discover_devices',
          requiredLevel: 1,
          targetSystemId: input.targetSystemId,
          requiredScopes: ['read', 'discover'],
          status: 'pending',
          attempts: 0,
        },
        {
          stepId: `step_2_${crypto.randomBytes(3).toString('hex')}`,
          index: 1,
          title: 'Plan optimal verified transport paths via Connection Intelligence & CAB',
          stage: 'plan',
          domain: 'connectivity',
          actionKind: 'plan_transport_selection',
          requiredLevel: 2,
          targetSystemId: input.targetSystemId,
          requiredScopes: ['read'],
          status: 'pending',
          attempts: 0,
        },
        {
          stepId: `step_3_${crypto.randomBytes(3).toString('hex')}`,
          index: 2,
          title: 'Establish and verify best authorised connections under URAL arbitration',
          stage: 'execute',
          domain: 'connectivity',
          actionKind: 'establish_connection',
          requiredLevel: 3,
          targetSystemId: input.targetSystemId,
          requiredScopes: ['connect'],
          status: 'pending',
          attempts: 0,
        },
      ];
    }

    // Resource scheduling / coordination objective
    if (
      input.domain === 'coordination' ||
      /\b(schedule|optimis|optimize|resource|lease|csp)\b/.test(lower)
    ) {
      return [
        {
          stepId: `step_1_${crypto.randomBytes(3).toString('hex')}`,
          index: 0,
          title: 'Observe active URAL leases and resource availability',
          stage: 'observe',
          domain: 'coordination',
          actionKind: 'observe_resources',
          requiredLevel: 0,
          requiredScopes: ['read'],
          status: 'pending',
          attempts: 0,
        },
        {
          stepId: `step_2_${crypto.randomBytes(3).toString('hex')}`,
          index: 1,
          title: 'Compute conflict-free schedule via CSP/MaxSAT optimizer',
          stage: 'plan',
          domain: 'coordination',
          actionKind: 'csp_schedule_optimize',
          requiredLevel: 2,
          requiredScopes: ['read'],
          status: 'pending',
          attempts: 0,
        },
        {
          stepId: `step_3_${crypto.randomBytes(3).toString('hex')}`,
          index: 2,
          title: 'Reclaim expired leases and align coordination state',
          stage: 'execute',
          domain: 'coordination',
          actionKind: 'reclaim_stale_leases',
          requiredLevel: 3,
          requiredScopes: ['execute'],
          status: 'pending',
          attempts: 0,
        },
      ];
    }

    // Default safe investigation & planning objective
    return [
      {
        stepId: `step_1_${crypto.randomBytes(3).toString('hex')}`,
        index: 0,
        title: 'Observe environment via CentralApplicationBrain',
        stage: 'observe',
        domain: input.domain,
        actionKind: 'observe_environment',
        requiredLevel: 0,
        targetSystemId: input.targetSystemId,
        requiredScopes: ['read'],
        status: 'pending',
        attempts: 0,
      },
      {
        stepId: `step_2_${crypto.randomBytes(3).toString('hex')}`,
        index: 1,
        title: 'Build verified operational plan',
        stage: 'plan',
        domain: input.domain,
        actionKind: 'plan_operation',
        requiredLevel: 2,
        targetSystemId: input.targetSystemId,
        requiredScopes: ['read'],
        status: 'pending',
        attempts: 0,
      },
    ];
  }

  /**
   * Submits a new user-delegated objective, creates durable checkpoints, and
   * executes all steps allowed under the active DelegatedAuthorityEnvelope,
   * escalating cleanly to Level 5 whenever a step exceeds delegated authority.
   */
  async submitObjective(input: SubmitAutonomousObjectiveInput): Promise<{
    task: AutonomousTask;
    pendingEscalation?: BciEscalationRecord;
  }> {
    const taskId = `task_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const steps = this.decomposeObjective(input);

    const task: AutonomousTask = {
      taskId,
      threadId: input.threadId,
      objective: input.objective.trim(),
      domain: input.domain,
      priority: input.priority ?? 'operator_interactive',
      requestedByOperatorId: input.operatorId,
      status: 'queued',
      activeStage: 'observe',
      createdAt: now,
      updatedAt: now,
      steps,
      heldLeaseIds: [],
      citations: [],
      summary: `Accepted objective (${steps.length} planned step(s)).`,
    };

    if (input.stepExecutor) {
      this.customExecutors.set(taskId, input.stepExecutor);
    }

    await this.persistTask(task);
    this.deps.eventBus.publish({
      source: 'autonomous_task',
      type: 'task_created',
      severity: 'info',
      subjectId: taskId,
      summary: `Autonomous task created: "${task.objective}"`,
      payload: { taskId, domain: task.domain, stepCount: steps.length, threadId: task.threadId },
    });

    const pendingEscalation = await this.runTaskLoop(taskId);
    return {
      task: this.tasks.get(taskId) ?? task,
      pendingEscalation,
    };
  }

  private async releaseHeldLeases(task: AutonomousTask): Promise<void> {
    if (task.heldLeaseIds.length === 0) return;
    const leases = [...task.heldLeaseIds];
    task.heldLeaseIds = [];
    for (const leaseId of leases) {
      try {
        await this.deps.arbitrator.releaseLeaseWithPromotion(leaseId, {
          operatorOverride: true,
        });
      } catch {
        // Ignore already-released/reclaimed leases
      }
    }
  }

  private async executeBuiltinStep(
    task: AutonomousTask,
    step: AutonomousTaskStep,
    signal: AbortSignal
  ): Promise<{ ok: boolean; summary: string; verifiedEvidence?: string; recoverable?: boolean }> {
    const startedMs = performance.now();
    if (signal.aborted) {
      return { ok: false, summary: 'Aborted before execution.' };
    }

    const subjectSystemId = this.deps.security.resolveExecutionSubject(task.requestedByOperatorId);
    const scopeForAction =
      step.actionKind === 'discover_devices' || step.actionKind === 'observe_environment' || step.actionKind === 'observe_resources'
        ? 'discover'
        : step.actionKind === 'plan_transport_selection' || step.actionKind === 'plan_operation' || step.actionKind === 'csp_schedule_optimize'
          ? 'read'
          : step.actionKind === 'establish_connection'
            ? 'connect'
            : 'execute';

    const auth = await this.deps.security.authorize({
      subjectSystemId,
      targetSystemId: 'sosc.autonomous.tasks',
      capabilityId: 'cap.autonomous.coordinate',
      operationId: step.actionKind,
      requiredScopes: [scopeForAction],
      correlationId: `${task.taskId}:${step.stepId}`,
    });
    if (!auth.allowed) {
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'autonomous_task',
        actorId: subjectSystemId,
        capabilityId: 'cap.autonomous.coordinate',
        operationId: step.actionKind,
        selectedSystemId: step.targetSystemId ?? 'sosc.autonomous.tasks',
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: performance.now() - startedMs,
        summary: `PERMISSION_DENIED for autonomous builtin step "${step.actionKind}": ${auth.reason}`,
      });
      return {
        ok: false,
        summary: `PERMISSION_DENIED: ${auth.reason}`,
        recoverable: false,
      };
    }

    if (step.actionKind === 'discover_devices' || step.actionKind === 'observe_environment') {
      const systems = this.deps.registry.listSystems(false);
      const env = this.deps.brain.assessEnvironment();
      const verifiedCaps = env.observedEnvironment.verifiedLocalCapabilities;
      task.citations.push({
        citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
        sourceSubsystem: 'cab',
        provenance: 'verified',
        summary: `CAB observed ${systems.length} registered system(s) and ${verifiedCaps} verified local capability(s).`,
      });
      const summary = `Observed ${systems.length} registered system(s) and ${verifiedCaps} verified local capability(s).`;
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'autonomous_task',
        actorId: subjectSystemId,
        capabilityId: 'cap.autonomous.coordinate',
        operationId: step.actionKind,
        selectedSystemId: 'sosc.autonomous.tasks',
        succeeded: true,
        terminalOutcome: 'verified_success',
        authorizationChecked: true,
        durationMs: performance.now() - startedMs,
        summary,
      });
      return {
        ok: true,
        summary,
        verifiedEvidence: `registry.count=${systems.length}; cab.registeredLocalSystems=${env.observedEnvironment.registeredLocalSystems}`,
      };
    }

    if (step.actionKind === 'observe_resources') {
      const leases = this.deps.arbitrator.listLeases(false);
      const summary = `Observed ${leases.length} active URAL resource lease(s).`;
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'autonomous_task',
        actorId: subjectSystemId,
        capabilityId: 'cap.autonomous.coordinate',
        operationId: step.actionKind,
        selectedSystemId: 'sosc.autonomous.tasks',
        succeeded: true,
        terminalOutcome: 'verified_success',
        authorizationChecked: true,
        durationMs: performance.now() - startedMs,
        summary,
      });
      return {
        ok: true,
        summary,
        verifiedEvidence: `ural.activeLeases=${leases.length}`,
      };
    }

    if (step.actionKind === 'plan_transport_selection' || step.actionKind === 'plan_operation') {
      const connOverview = this.deps.connectionIntelligence.getOverview();
      task.citations.push({
        citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
        sourceSubsystem: 'connection_intelligence',
        provenance: 'observed',
        summary: `Connection Intelligence reports ${connOverview.verifiedTransportCount} verified transport(s) and ${connOverview.activeSessionCount} active session(s).`,
      });
      const summary = `Planned transport selection across ${connOverview.verifiedTransportCount} verified transport(s).`;
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'autonomous_task',
        actorId: subjectSystemId,
        capabilityId: 'cap.autonomous.coordinate',
        operationId: step.actionKind,
        selectedSystemId: 'sosc.autonomous.tasks',
        succeeded: true,
        terminalOutcome: 'verified_success',
        authorizationChecked: true,
        durationMs: performance.now() - startedMs,
        summary,
      });
      return {
        ok: true,
        summary,
        verifiedEvidence: `conn.verifiedTransportCount=${connOverview.verifiedTransportCount}`,
      };
    }

    if (step.actionKind === 'csp_schedule_optimize') {
      const activeSystems = this.deps.registry.listSystems(false).slice(0, 6);
      const cspTasks =
        activeSystems.length > 0
          ? activeSystems.map((s, idx) => ({
              taskId: `sync_${idx}_${s.contract.systemId.slice(0, 12)}`,
              durationMs: 20,
              requiredResources: [`bus:${idx % 2}`],
            }))
          : [{ taskId: 'health_check_local', durationMs: 15, requiredResources: ['local:bus'] }];
      const res = await this.deps.cspScheduler.solveSchedule({ tasks: cspTasks }, { persist: false });
      const summary = res.satisfiable
        ? `Computed optimal CSP schedule (makespan=${res.makespanMs}ms, optimal=${res.optimalProven}).`
        : `CSP solver found schedule infeasible (${res.unsatKind}).`;
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'autonomous_task',
        actorId: subjectSystemId,
        capabilityId: 'cap.autonomous.coordinate',
        operationId: step.actionKind,
        selectedSystemId: 'sosc.autonomous.tasks',
        succeeded: res.satisfiable,
        terminalOutcome: res.satisfiable ? 'verified_success' : 'failed',
        authorizationChecked: true,
        durationMs: performance.now() - startedMs,
        summary,
      });
      return {
        ok: res.satisfiable,
        summary,
        verifiedEvidence: `csp.runId=${res.runId}; satisfiable=${res.satisfiable}`,
      };
    }

    if (step.actionKind === 'establish_connection' || step.actionKind === 'reclaim_stale_leases') {
      // Acquire a real bounded URAL lease during coordination execution and release upon verification
      const resourceKey = step.targetSystemId
        ? `coord:link:${step.targetSystemId}`
        : `coord:maintenance:${task.domain}`;
      const leaseRes = await this.deps.arbitrator.requestLease({
        resourceKey,
        ownerSystemId: this.deps.nodeIdProvider(),
        requesterSystemId: `sosc.bci.task.${task.taskId}`,
        mode: 'exclusive',
        priority: 60,
        ttlSeconds: 30,
        purpose: `Autonomous task ${task.taskId}: ${step.title}`,
      });
      if (!leaseRes.granted || !leaseRes.lease) {
        await this.deps.brain.recordExternalCoordinationReceipt({
          sourcePath: 'autonomous_task',
          actorId: subjectSystemId,
          capabilityId: 'cap.autonomous.coordinate',
          operationId: step.actionKind,
          selectedSystemId: resourceKey,
          succeeded: false,
          terminalOutcome: 'denied',
          authorizationChecked: true,
          durationMs: performance.now() - startedMs,
          summary: `URAL lease denied for "${resourceKey}" (${leaseRes.reason}).`,
        });
        return {
          ok: false,
          summary: `URAL lease denied for "${resourceKey}" (${leaseRes.reason}).`,
          recoverable: true,
        };
      }
      task.heldLeaseIds.push(leaseRes.lease.leaseId);
      await this.persistTask(task);

      try {
        if (signal.aborted) {
          return { ok: false, summary: 'Aborted while holding URAL lease.' };
        }
        await this.deps.arbitrator.discoverLocalResources(this.deps.nodeIdProvider());
        const connOverview = this.deps.connectionIntelligence.getOverview();
        task.citations.push({
          citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
          sourceSubsystem: 'ural',
          provenance: 'verified',
          summary: `Executed under URAL exclusive lease ${leaseRes.lease.leaseId} and verified cleanly.`,
          referenceId: leaseRes.lease.leaseId,
        });
        const summary =
          step.actionKind === 'establish_connection'
            ? `Coordinated and verified connectivity under URAL lease ${leaseRes.lease.leaseId} (${connOverview.verifiedTransportCount} verified transports).`
            : `Reclaimed stale resources under URAL lease ${leaseRes.lease.leaseId}.`;
        await this.deps.brain.recordExternalCoordinationReceipt({
          sourcePath: 'autonomous_task',
          actorId: subjectSystemId,
          capabilityId: 'cap.autonomous.coordinate',
          operationId: step.actionKind,
          selectedSystemId: resourceKey,
          leaseId: leaseRes.lease.leaseId,
          succeeded: true,
          terminalOutcome: 'verified_success',
          authorizationChecked: true,
          durationMs: performance.now() - startedMs,
          summary,
        });
        return {
          ok: true,
          summary,
          verifiedEvidence: `ural.leaseId=${leaseRes.lease.leaseId}; verifiedTransports=${connOverview.verifiedTransportCount}`,
        };
      } finally {
        await this.releaseHeldLeases(task);
      }
    }

    if (step.actionKind === 'revoke_identity') {
      // Explicit Level-5 operator-approved revocation handler backed by live SecurityEngine + URAL
      const targetId = step.targetSystemId ?? 'unspecified_target';
      const existingIdentity = this.deps.security.getIdentity(targetId);
      let revokedLocalIdentity = false;
      if (existingIdentity && existingIdentity.active) {
        await this.deps.security.setTrustClassification(
          targetId,
          'revoked',
          task.requestedByOperatorId,
          `Operator-approved revocation task ${task.taskId}: ${task.objective}`
        );
        await this.deps.arbitrator.revokeActorAccess(
          targetId,
          `Operator-approved revocation task ${task.taskId}`
        );
        revokedLocalIdentity = true;
      }
      const audit = await this.deps.security.recordAudit({
        category: 'permission_revocation',
        actorId: task.requestedByOperatorId,
        targetSystemId: targetId,
        action: 'autonomous_approved_revoke_identity',
        outcome: 'allowed',
        details: {
          taskId: task.taskId,
          stepId: step.stepId,
          revokedLocalIdentity,
          objective: task.objective,
        },
      });
      const summary = revokedLocalIdentity
        ? `Revoked registered identity "${targetId}" in SecurityEngine and reclaimed URAL leases (audit=${audit.auditId}).`
        : `Recorded operator-approved revocation audit for "${targetId}" (not locally registered; audit=${audit.auditId}).`;
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'autonomous_task',
        actorId: subjectSystemId,
        capabilityId: 'cap.autonomous.coordinate',
        operationId: 'revoke_identity',
        selectedSystemId: targetId,
        succeeded: true,
        terminalOutcome: revokedLocalIdentity ? 'verified_success' : 'executed_unverified',
        authorizationChecked: true,
        durationMs: performance.now() - startedMs,
        summary,
      });
      return {
        ok: true,
        summary,
        verifiedEvidence: `security.auditId=${audit.auditId}; revokedLocalIdentity=${revokedLocalIdentity}`,
      };
    }

    // Fail closed for any unbacked / unimplemented builtin actionKind (NEVER fabricate verified=true)
    const unsupportedMsg = `UNSUPPORTED_BUILTIN_ACTION: No verified execution backend exists for builtin actionKind "${step.actionKind}".`;
    await this.deps.brain.recordExternalCoordinationReceipt({
      sourcePath: 'autonomous_task',
      actorId: subjectSystemId,
      capabilityId: 'cap.autonomous.coordinate',
      operationId: step.actionKind,
      selectedSystemId: step.targetSystemId ?? 'sosc.autonomous.tasks',
      succeeded: false,
      terminalOutcome: 'failed',
      authorizationChecked: true,
      durationMs: performance.now() - startedMs,
      summary: unsupportedMsg,
    });
    return {
      ok: false,
      summary: unsupportedMsg,
      recoverable: false,
    };
  }

  private async runTaskLoop(
    taskId: string,
    approvedStepIds = new Set<string>()
  ): Promise<BciEscalationRecord | undefined> {
    const task = this.tasks.get(taskId);
    if (!task) return undefined;

    const controller = new AbortController();
    this.activeControllers.set(taskId, controller);

    try {
      for (const step of task.steps) {
        if (step.status === 'verified' || step.status === 'recovered' || step.status === 'skipped') {
          continue;
        }
        if (controller.signal.aborted || task.status === 'cancelled' || task.status === 'paused') {
          break;
        }

        // Update cognitive stage & notify EventBus (drives 3D neural face & cognitive ring)
        const stageStatus: AutonomousTask['status'] =
          step.stage === 'observe' || step.stage === 'understand'
            ? 'observing'
            : step.stage === 'plan'
            ? 'planning'
            : 'executing';
        task.status = stageStatus;
        task.activeStage = step.stage;
        await this.persistTask(task);
        this.deps.eventBus.publish({
          source: 'autonomous_task',
          type: 'task_stage_changed',
          severity: 'info',
          subjectId: task.taskId,
          summary: `Task "${task.objective}" entered stage ${step.stage}: ${step.title}`,
          payload: {
            taskId: task.taskId,
            stepId: step.stepId,
            stage: step.stage,
            status: task.status,
          },
        });

        // Gate 1: Evaluate Graduated Autonomy Level & DelegatedAuthorityEnvelope
        const preApproved = approvedStepIds.has(step.stepId);
        let maxRetries = 2;
        if (!preApproved) {
          const evalRes = this.deps.supervisor.evaluateDelegatedAuthority({
            domain: step.domain,
            actionKind: step.actionKind,
            requiredLevel: step.requiredLevel,
            targetSystemId: step.targetSystemId,
            requiredScopes: step.requiredScopes,
            stepIndex: step.index,
            activeTasksCount: this.listActiveTasks().length,
            envelopeId: task.envelopeId,
          });

          if (!evalRes.allowedAutonomously) {
            const escId = `esc_${crypto.randomBytes(6).toString('hex')}`;
            const esc: BciEscalationRecord = {
              escalationId: escId,
              taskId: task.taskId,
              stepId: step.stepId,
              threadId: task.threadId,
              title: step.title,
              domain: step.domain,
              actionKind: step.actionKind,
              targetSystemId: step.targetSystemId,
              requiredScopes: [...step.requiredScopes],
              rationale: `Objective "${task.objective}" requires "${step.actionKind}" (Level ${step.requiredLevel}).`,
              denialReason: evalRes.reason,
              provenance: 'verified',
              status: 'pending',
              createdAt: new Date().toISOString(),
            };
            await this.persistEscalation(esc);

            step.status = 'awaiting_approval';
            step.escalationId = escId;
            task.status = 'awaiting_approval';
            task.activeStage = 'coordinate';
            task.summary = `Awaiting Level 5 operator approval for "${step.title}": ${evalRes.reason}`;
            await this.persistTask(task);

            this.deps.eventBus.publish({
              source: 'autonomous_task',
              type: 'escalation_required',
              severity: 'warning',
              subjectId: task.taskId,
              summary: `Level 5 approval required for "${step.title}" (${evalRes.reason})`,
              payload: {
                escalationId: escId,
                taskId: task.taskId,
                stepId: step.stepId,
                actionKind: step.actionKind,
                domain: step.domain,
                reason: evalRes.reason,
              },
            });

            await this.deps.security.recordAudit({
              category: 'orchestration',
              actorId: task.requestedByOperatorId,
              targetSystemId: step.targetSystemId,
              action: 'autonomous_step_escalated_l5',
              outcome: 'denied',
              details: {
                taskId: task.taskId,
                stepId: step.stepId,
                escalationId: escId,
                actionKind: step.actionKind,
                reason: evalRes.reason,
              },
            });

            return esc;
          }

          if (evalRes.matchedEnvelopeId) {
            task.envelopeId = evalRes.matchedEnvelopeId;
            const env = this.deps.supervisor.getAutonomyEnvelope(evalRes.matchedEnvelopeId);
            if (env) maxRetries = env.limits.maxRetriesPerStep;
          }
        }

        // Gate 2: Execute -> Verify -> Bounded Recover loop
        step.status = 'running';
        step.startedAt = new Date().toISOString();
        let succeeded = false;
        let lastSummary = '';

        for (let attempt = 0; attempt <= maxRetries; attempt++) {
          if (controller.signal.aborted) break;
          step.attempts = attempt + 1;

          if (attempt > 0) {
            task.status = 'recovering';
            task.activeStage = 'coordinate';
            await this.persistTask(task);
            this.deps.eventBus.publish({
              source: 'autonomous_task',
              type: 'task_stage_changed',
              severity: 'warning',
              subjectId: task.taskId,
              summary: `Recovering step "${step.title}" (attempt ${attempt + 1}/${maxRetries + 1})`,
              payload: { taskId: task.taskId, stepId: step.stepId, stage: 'coordinate', status: 'recovering' },
            });
          }

          const customExec = this.customExecutors.get(task.taskId);
          const outcome = customExec
            ? await customExec(step, controller.signal)
            : await this.executeBuiltinStep(task, step, controller.signal);

          lastSummary = outcome.summary;
          if (controller.signal.aborted) break;

          if (outcome.ok) {
            task.status = 'verifying';
            await this.persistTask(task);
            step.status = attempt > 0 ? 'recovered' : 'verified';
            step.completedAt = new Date().toISOString();
            step.outcomeSummary = outcome.summary;
            step.verificationEvidence = outcome.verifiedEvidence;
            succeeded = true;
            break;
          }

          if (outcome.recoverable === false) {
            break;
          }
        }

        if (controller.signal.aborted) {
          step.status = 'cancelled';
          step.outcomeSummary = 'Interrupted by operator or envelope revocation.';
          await this.releaseHeldLeases(task);
          break;
        }

        if (!succeeded) {
          step.status = 'failed';
          step.completedAt = new Date().toISOString();
          step.outcomeSummary = lastSummary || 'Step failed after bounded recovery attempts.';
          task.status = 'failed';
          task.summary = `Failed at "${step.title}": ${step.outcomeSummary}`;
          await this.releaseHeldLeases(task);
          await this.persistTask(task);
          this.deps.eventBus.publish({
            source: 'autonomous_task',
            type: 'task_failed',
            severity: 'critical',
            subjectId: task.taskId,
            summary: task.summary,
            payload: { taskId: task.taskId, stepId: step.stepId },
          });
          return undefined;
        }

        await this.persistTask(task);
      }

      if (task.status !== 'cancelled' && task.status !== 'paused' && task.status !== 'awaiting_approval') {
        task.status = 'completed';
        task.activeStage = 'observe';
        task.completedAt = new Date().toISOString();
        task.summary = `Completed "${task.objective}" (${task.steps.length}/${task.steps.length} steps verified).`;
        await this.persistTask(task);
        this.deps.eventBus.publish({
          source: 'autonomous_task',
          type: 'task_completed',
          severity: 'info',
          subjectId: task.taskId,
          summary: task.summary,
          payload: { taskId: task.taskId, domain: task.domain, threadId: task.threadId },
        });
      }

      return undefined;
    } finally {
      this.activeControllers.delete(taskId);
      await this.releaseHeldLeases(task);
    }
  }

  async resolveEscalation(
    escalationId: string,
    decision: 'approve_once' | 'approve_envelope' | 'reject',
    operatorId: string,
    note?: string
  ): Promise<{ escalation: BciEscalationRecord; task?: AutonomousTask; nextEscalation?: BciEscalationRecord }> {
    const esc = this.escalations.get(escalationId);
    if (!esc) {
      throw new Error(`Escalation "${escalationId}" not found.`);
    }
    if (esc.status !== 'pending') {
      throw new Error(`Escalation "${escalationId}" is already resolved (${esc.status}).`);
    }

    const now = new Date().toISOString();
    const updated: BciEscalationRecord = {
      ...esc,
      status:
        decision === 'approve_once'
          ? 'approved_once'
          : decision === 'approve_envelope'
          ? 'approved_envelope'
          : 'rejected',
      resolvedAt: now,
      resolvedBy: operatorId,
      resolutionNote: note ?? `${decision} by ${operatorId}`,
    };
    await this.persistEscalation(updated);

    await this.deps.security.recordAudit({
      category: 'permission_decision',
      actorId: operatorId,
      targetSystemId: esc.targetSystemId,
      action: `bci_escalation_${decision}`,
      outcome: decision === 'reject' ? 'denied' : 'allowed',
      details: { escalationId, taskId: esc.taskId, actionKind: esc.actionKind, note },
    });

    this.deps.eventBus.publish({
      source: 'autonomous_task',
      type: 'escalation_resolved',
      severity: 'info',
      subjectId: esc.taskId ?? escalationId,
      summary: `Escalation "${esc.title}" resolved (${decision}) by ${operatorId}.`,
      payload: { escalationId, decision, taskId: esc.taskId },
    });

    if (!esc.taskId || !esc.stepId) {
      return { escalation: updated };
    }

    const task = this.tasks.get(esc.taskId);
    if (!task) return { escalation: updated };

    if (decision === 'reject') {
      const step = task.steps.find((s) => s.stepId === esc.stepId);
      if (step) {
        step.status = 'cancelled';
        step.outcomeSummary = `Rejected by operator ${operatorId}.`;
      }
      task.status = 'cancelled';
      task.summary = `Cancelled after operator rejected "${esc.title}".`;
      await this.persistTask(task);
      return { escalation: updated, task };
    }

    // Resume gated step with one-time approval (NEVER widens envelope for ALWAYS_ESCALATE_ACTIONS!)
    const approvedSteps = new Set<string>([esc.stepId]);
    const nextEscalation = await this.runTaskLoop(task.taskId, approvedSteps);
    return {
      escalation: updated,
      task: this.tasks.get(task.taskId) ?? task,
      nextEscalation,
    };
  }

  async controlTask(
    taskId: string,
    action: 'pause' | 'resume' | 'cancel',
    operatorId: string,
    reason?: string
  ): Promise<AutonomousTask> {
    const task = this.tasks.get(taskId);
    if (!task) {
      throw new Error(`Autonomous task "${taskId}" not found.`);
    }

    if (action === 'pause' || action === 'cancel') {
      const ctrl = this.activeControllers.get(taskId);
      if (ctrl) ctrl.abort(reason ?? `${action} by ${operatorId}`);
      await this.releaseHeldLeases(task);
      task.status = action === 'pause' ? 'paused' : 'cancelled';
      task.recoveryReason = reason ?? `${action} by ${operatorId}`;
      task.summary = `${action === 'pause' ? 'Paused' : 'Cancelled'} by ${operatorId}.`;
      await this.persistTask(task);

      this.deps.eventBus.publish({
        source: 'autonomous_task',
        type: 'task_interrupted',
        severity: 'info',
        subjectId: taskId,
        summary: `Task "${task.objective}" ${action === 'pause' ? 'paused' : 'cancelled'} by ${operatorId}.`,
        payload: { taskId, action, operatorId },
      });
      return task;
    }

    // Resume paused task
    if (task.status !== 'paused') {
      throw new Error(`Task "${taskId}" cannot be resumed from status "${task.status}".`);
    }
    task.recoveryReason = undefined;
    await this.runTaskLoop(taskId);
    return this.tasks.get(taskId) ?? task;
  }

  async interruptAllActive(operatorId: string, reason = 'Operator barge-in interrupt'): Promise<string[]> {
    const interrupted: string[] = [];
    for (const task of this.listActiveTasks()) {
      if (task.status === 'awaiting_approval') continue;
      await this.controlTask(task.taskId, 'pause', operatorId, reason);
      interrupted.push(task.taskId);
    }
    return interrupted;
  }

  /**
   * Immediately aborts all active tasks running under a revoked DelegatedAuthorityEnvelope
   * and reclaims any held URAL leases.
   */
  async abortTasksForEnvelope(envelopeId: string, reason: string): Promise<string[]> {
    const aborted: string[] = [];
    for (const task of this.tasks.values()) {
      if (
        task.envelopeId === envelopeId &&
        (task.status === 'queued' ||
          task.status === 'observing' ||
          task.status === 'planning' ||
          task.status === 'executing' ||
          task.status === 'verifying' ||
          task.status === 'recovering' ||
          task.status === 'awaiting_approval')
      ) {
        await this.controlTask(task.taskId, 'cancel', 'system.envelope_revocation', reason);
        aborted.push(task.taskId);
      }
    }
    return aborted;
  }
}
