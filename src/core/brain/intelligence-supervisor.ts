import crypto from 'node:crypto';
import os from 'node:os';
import { GeneralIntelligenceLayer } from '../intelligence/index.js';
import { OperationalIntelligenceCoordinator } from '../operations/index.js';
import { CapabilityRegistry } from '../registry/registry.js';
import { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import { SdimSecurityKernel } from '../sdim/engine.js';
import { SecurityEngine } from '../security/engine.js';
import { StorageAdapter } from '../storage/storage.js';
import { ResourceArbitrator } from '../udca/arbitrator.js';
import { DistributedCoordinator } from '../udca/coordination.js';
import { PeerFederationManager } from '../udca/federation.js';
import { UniversalNodeIdentityManager } from '../udca/identity.js';
import {
  AdaptivePathSelector,
  OperationContinuityManager,
  TopologyRelationshipGraph,
} from '../coordination/index.js';
import type { ConnectorManager } from '../connectors/manager.js';
import { CentralApplicationBrain } from './central-brain.js';
import { CentralIntelligenceEventBus, CentralOperationalEvent } from './event-bus.js';

const SUPERVISOR_PROPOSALS_NS = 'supervisor_proposals';
const SUPERVISOR_POLICIES_NS = 'supervisor_policies';
const SUPERVISOR_TRACES_NS = 'supervisor_traces';
const SUPERVISOR_TRACES_KEY = 'recent_traces';

export type SupervisorCadence = 'normal' | 'elevated' | 'power_saving';

export type SupervisorActionKind =
  | 'reconcile_hybrid_mutations'
  | 'refresh_topology'
  | 'reclaim_stale_leases'
  | 'reconnect_device_session'
  | 'failover_workload'
  | 'revoke_untrusted_peer';

export interface SupervisorAutonomyPolicy {
  policyId: string;
  actionKind: SupervisorActionKind;
  autonomousAllowed: boolean;
  requireOperatorApproval: boolean;
  maxPriorityAutoExecute: number;
  description: string;
}

export interface SupervisorDecisionProposal {
  proposalId: string;
  title: string;
  triggerSummary: string;
  situationKind: string;
  priorityScore: number;
  reasoningMode: 'deterministic_rule' | 'correlative_heuristic' | 'security_policy';
  recommendedAction: SupervisorActionKind;
  targetRef: string;
  rationale: string;
  status: 'pending_operator_approval' | 'approved' | 'rejected' | 'executed';
  createdAt: string;
  resolvedAt?: string;
  resolvedBy?: string;
  resolutionNote?: string;
}

export interface SupervisorResourceTelemetry {
  sourceNodeId: string;
  memoryUtilizationPct: number;
  loadAverage1m: number;
  batteryPct: number | null;
  isCharging: boolean | null;
  thermalStatus: 'nominal' | 'moderate' | 'severe' | 'critical' | 'unknown';
  updatedAt: string;
}

export interface SupervisorCycleTrace {
  cycleId: string;
  triggerReason: string;
  startedAt: string;
  completedAt: string;
  cadence: SupervisorCadence;
  stagesExecuted: string[];
  correlatedEventsCount: number;
  autonomousActionsExecuted: string[];
  proposalsCreated: string[];
  summary: string;
}

export interface CentralIntelligenceSupervisorDeps {
  eventBus: CentralIntelligenceEventBus;
  storage: StorageAdapter;
  brain: CentralApplicationBrain;
  saie: AdaptiveIntelligenceEngine;
  gil: GeneralIntelligenceLayer;
  are: OperationalIntelligenceCoordinator['are'];
  registry: CapabilityRegistry;
  arbitrator: ResourceArbitrator;
  security: SecurityEngine;
  sdim: SdimSecurityKernel;
  federation: PeerFederationManager;
  coordinator: DistributedCoordinator;
  nodeIdentity: UniversalNodeIdentityManager;
  topology: TopologyRelationshipGraph;
  pathSelector: AdaptivePathSelector;
  continuity: OperationContinuityManager;
  connectors?: ConnectorManager;
  reconcileHybridMutations: () => Promise<unknown>;
}

const DEFAULT_POLICIES: SupervisorAutonomyPolicy[] = [
  {
    policyId: 'pol.refresh_topology',
    actionKind: 'refresh_topology',
    autonomousAllowed: true,
    requireOperatorApproval: false,
    maxPriorityAutoExecute: 100,
    description: 'Automatically refresh local topology and capability graph when devices connect or disconnect.',
  },
  {
    policyId: 'pol.reconcile_hybrid_mutations',
    actionKind: 'reconcile_hybrid_mutations',
    autonomousAllowed: true,
    requireOperatorApproval: false,
    maxPriorityAutoExecute: 80,
    description: 'Automatically reconcile queued hybrid mutations when connectivity is restored.',
  },
  {
    policyId: 'pol.reclaim_stale_leases',
    actionKind: 'reclaim_stale_leases',
    autonomousAllowed: true,
    requireOperatorApproval: false,
    maxPriorityAutoExecute: 90,
    description: 'Automatically clean up expired URAL resource leases during contention.',
  },
  {
    policyId: 'pol.reconnect_device_session',
    actionKind: 'reconnect_device_session',
    autonomousAllowed: false,
    requireOperatorApproval: true,
    maxPriorityAutoExecute: 40,
    description: 'Propose operator-approved recovery when a connected device becomes unavailable.',
  },
  {
    policyId: 'pol.failover_workload',
    actionKind: 'failover_workload',
    autonomousAllowed: false,
    requireOperatorApproval: true,
    maxPriorityAutoExecute: 30,
    description: 'Propose operator-approved failover when an active device or peer drops mid-operation.',
  },
  {
    policyId: 'pol.revoke_untrusted_peer',
    actionKind: 'revoke_untrusted_peer',
    autonomousAllowed: false,
    requireOperatorApproval: true,
    maxPriorityAutoExecute: 0,
    description: 'Always require explicit operator confirmation before revoking a peer identity.',
  },
];

const ELEVEN_STAGES = [
  '1.OBSERVE',
  '2.CORRELATE',
  '3.ASSESS_ENVIRONMENT',
  '4.CHECK_RESOURCES',
  '5.EVALUATE_PRIORITY',
  '6.SELECT_REASONING_MODE',
  '7.CHECK_AUTONOMY_POLICY',
  '8.VERIFY_SECURITY_AND_ARBITRATION',
  '9.EXECUTE_OR_PROPOSE',
  '10.RECORD_AUDIT_AND_MEMORY',
  '11.ADAPT_CADENCE',
];

/**
 * Active Central Intelligence Supervisor.
 * Runs an event-driven and adaptive-cadence 11-stage OBSERVE -> ADAPT coordination loop.
 * Enforces explicit policy boundaries: safe low-risk hygiene runs autonomously through
 * existing subsystems, while higher-impact actions produce operator-approval proposals.
 */
export class CentralIntelligenceSupervisor {
  private readonly policies = new Map<SupervisorActionKind, SupervisorAutonomyPolicy>();
  private readonly proposals = new Map<string, SupervisorDecisionProposal>();
  private readonly recentTraces: SupervisorCycleTrace[] = [];
  private readonly pendingEvents: CentralOperationalEvent[] = [];

  private active = false;
  private cadence: SupervisorCadence = 'normal';
  private baseIntervalMs = 15_000;
  private timer: NodeJS.Timeout | null = null;
  private unsubscribeBus: (() => void) | null = null;
  private cyclesCompleted = 0;
  private autonomousActionsTotal = 0;
  private activeCyclePromise: Promise<SupervisorCycleTrace> | null = null;
  private resourceTelemetry: SupervisorResourceTelemetry;

  constructor(private readonly deps: CentralIntelligenceSupervisorDeps) {
    for (const pol of DEFAULT_POLICIES) {
      this.policies.set(pol.actionKind, { ...pol });
    }
    this.resourceTelemetry = this.sampleHostTelemetry('local');
  }

  private sampleHostTelemetry(sourceNodeId: string): SupervisorResourceTelemetry {
    const total = os.totalmem();
    const free = os.freemem();
    const memPct = total > 0 ? Math.round(((total - free) / total) * 1000) / 10 : 0;
    return {
      sourceNodeId,
      memoryUtilizationPct: memPct,
      loadAverage1m: Math.round((os.loadavg()[0] ?? 0) * 100) / 100,
      batteryPct: this.resourceTelemetry?.batteryPct ?? null,
      isCharging: this.resourceTelemetry?.isCharging ?? null,
      thermalStatus: this.resourceTelemetry?.thermalStatus ?? 'unknown',
      updatedAt: new Date().toISOString(),
    };
  }

  async hydrate(): Promise<void> {
    const [savedPolicies, savedProposals, savedTraces] = await Promise.all([
      this.deps.storage.list<SupervisorAutonomyPolicy>(SUPERVISOR_POLICIES_NS),
      this.deps.storage.list<SupervisorDecisionProposal>(SUPERVISOR_PROPOSALS_NS),
      this.deps.storage.get<SupervisorCycleTrace[]>(SUPERVISOR_TRACES_NS, SUPERVISOR_TRACES_KEY),
    ]);
    for (const pol of savedPolicies) {
      this.policies.set(pol.actionKind, pol);
    }
    for (const prop of savedProposals) {
      this.proposals.set(prop.proposalId, prop);
    }
    if (Array.isArray(savedTraces) && savedTraces.length > 0) {
      this.recentTraces.length = 0;
      this.recentTraces.push(...savedTraces.slice(0, 40));
      if (this.cyclesCompleted < this.recentTraces.length) {
        this.cyclesCompleted = this.recentTraces.length;
      }
    }
  }

  start(intervalMs = 15_000): void {
    this.baseIntervalMs = Math.max(3000, intervalMs);
    if (this.active) return;
    this.active = true;

    this.unsubscribeBus = this.deps.eventBus.subscribe((evt) => {
      if (evt.source === 'supervisor') return;
      this.pendingEvents.push(evt);
      if (this.pendingEvents.length > 100) {
        this.pendingEvents.splice(0, this.pendingEvents.length - 100);
      }
      if (
        evt.type === 'device_unavailable' ||
        evt.type === 'device_disconnected' ||
        evt.type === 'security_revocation' ||
        evt.type === 'resource_contended' ||
        evt.type === 'device_discovered'
      ) {
        void this.runCycle(`event:${evt.type}`);
      }
    });

    this.scheduleNextTick();
  }

  stop(): void {
    this.active = false;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
      this.unsubscribeBus = null;
    }
  }

  async stopAndDrain(): Promise<void> {
    this.stop();
    if (this.activeCyclePromise) {
      try {
        await this.activeCyclePromise;
      } catch {
        // Ignore errors while draining during shutdown
      }
    }
  }

  private scheduleNextTick(): void {
    if (!this.active) return;
    if (this.timer) clearTimeout(this.timer);
    const delayMs =
      this.cadence === 'power_saving'
        ? this.baseIntervalMs * 3
        : this.cadence === 'elevated'
        ? Math.max(4000, Math.round(this.baseIntervalMs / 2))
        : this.baseIntervalMs;
    this.timer = setTimeout(() => {
      void this.runCycle('scheduled_heartbeat').finally(() => {
        this.scheduleNextTick();
      });
    }, delayMs);
    if (typeof this.timer.unref === 'function') this.timer.unref();
  }

  ingestDeviceTelemetry(input: {
    sourceNodeId: string;
    batteryPct?: number;
    isCharging?: boolean;
    thermalStatus?: 'nominal' | 'moderate' | 'severe' | 'critical' | 'unknown';
  }): SupervisorResourceTelemetry {
    const base = this.sampleHostTelemetry(input.sourceNodeId);
    this.resourceTelemetry = {
      ...base,
      sourceNodeId: input.sourceNodeId,
      batteryPct: typeof input.batteryPct === 'number' ? Math.max(0, Math.min(100, input.batteryPct)) : base.batteryPct,
      isCharging: typeof input.isCharging === 'boolean' ? input.isCharging : base.isCharging,
      thermalStatus: input.thermalStatus ?? base.thermalStatus,
      updatedAt: new Date().toISOString(),
    };

    this.recomputeCadence();

    this.deps.eventBus.publish({
      source: 'supervisor',
      type: 'telemetry_updated',
      severity: this.cadence === 'power_saving' ? 'warning' : 'info',
      subjectId: input.sourceNodeId,
      summary: `Adaptive supervisor telemetry updated (cadence=${this.cadence}, battery=${this.resourceTelemetry.batteryPct ?? 'n/a'}%, thermal=${this.resourceTelemetry.thermalStatus}).`,
      payload: { ...this.resourceTelemetry, cadence: this.cadence },
    });

    return { ...this.resourceTelemetry };
  }

  private recomputeCadence(): SupervisorCadence {
    const lowBattery =
      this.resourceTelemetry.batteryPct !== null &&
      this.resourceTelemetry.batteryPct <= 20 &&
      this.resourceTelemetry.isCharging !== true;
    const hotThermal =
      this.resourceTelemetry.thermalStatus === 'severe' || this.resourceTelemetry.thermalStatus === 'critical';
    const highMem = this.resourceTelemetry.memoryUtilizationPct >= 90;

    if (lowBattery || hotThermal || highMem) {
      this.cadence = 'power_saving';
    } else if (this.pendingEvents.some((e) => e.severity === 'critical' || e.severity === 'warning')) {
      this.cadence = 'elevated';
    } else {
      this.cadence = 'normal';
    }
    return this.cadence;
  }

  async runCycle(triggerReason = 'manual_trigger'): Promise<SupervisorCycleTrace> {
    if (this.activeCyclePromise) {
      const prev = await this.activeCyclePromise;
      if (this.pendingEvents.length === 0) {
        return prev;
      }
    }

    const cyclePromise = this.executeCycleInternal(triggerReason);
    this.activeCyclePromise = cyclePromise;
    try {
      return await cyclePromise;
    } finally {
      if (this.activeCyclePromise === cyclePromise) {
        this.activeCyclePromise = null;
      }
    }
  }

  private async executeCycleInternal(triggerReason: string): Promise<SupervisorCycleTrace> {
    const startedAt = new Date().toISOString();
    const cycleId = `sup_${crypto.randomBytes(5).toString('hex')}`;
    const autonomousActionsExecuted: string[] = [];
    const proposalsCreated: string[] = [];

    {
      // 1-2. Observe & Correlate buffered events
      const events = this.pendingEvents.splice(0, this.pendingEvents.length);
      this.resourceTelemetry = this.sampleHostTelemetry(this.deps.nodeIdentity.getNodeId() || 'local');
      this.recomputeCadence();

      // 3-4. Assess live environment and resource conditions
      const env = this.deps.brain.assessEnvironment();
      const contendedKeys = this.deps.arbitrator.getContendedResourceKeys();

      // 5-9. Evaluate situations against autonomy policy boundaries
      // Situation A: Device discovered or connector state changed -> safe autonomous topology refresh
      const discoveryOrConnChange = events.find(
        (e) => e.type === 'device_discovered' || e.type === 'connector_state_changed'
      );
      if (discoveryOrConnChange) {
        const pol = this.policies.get('refresh_topology');
        if (pol?.autonomousAllowed && !pol.requireOperatorApproval) {
          await this.deps.topology.discoverLocalTopology();
          autonomousActionsExecuted.push('refresh_topology');
          this.autonomousActionsTotal += 1;
          this.deps.eventBus.publish({
            source: 'supervisor',
            type: 'autonomous_action_executed',
            severity: 'info',
            subjectId: discoveryOrConnChange.subjectId,
            summary: `Autonomously refreshed local topology after ${discoveryOrConnChange.type}.`,
            payload: { actionKind: 'refresh_topology', cycleId },
          });
        }
      }

      // Situation B: Contended resources or resource_contended event -> safe expired lease cleanup
      if (contendedKeys.length > 0 || events.some((e) => e.type === 'resource_contended')) {
        const pol = this.policies.get('reclaim_stale_leases');
        if (pol?.autonomousAllowed && !pol.requireOperatorApproval) {
          await this.deps.arbitrator.discoverLocalResources(this.deps.nodeIdentity.getNodeId());
          autonomousActionsExecuted.push('reclaim_stale_leases');
          this.autonomousActionsTotal += 1;
        }
      }

      // Situation C: Device unavailable / disconnected -> operator-approval proposal (unless policy permits autonomous)
      const unavailableEvt = events.find(
        (e) => e.type === 'device_unavailable' || e.type === 'device_disconnected'
      );
      if (unavailableEvt) {
        const target = unavailableEvt.subjectId || 'unknown-device';
        const alreadyPending = Array.from(this.proposals.values()).some(
          (p) => p.status === 'pending_operator_approval' && p.targetRef === target && p.recommendedAction === 'reconnect_device_session'
        );
        if (!alreadyPending) {
          const proposal = await this.createProposal({
            title: `Reconnect ${target}`,
            triggerSummary: unavailableEvt.summary,
            situationKind: 'device_availability_loss',
            priorityScore: 78,
            reasoningMode: 'correlative_heuristic',
            recommendedAction: 'reconnect_device_session',
            targetRef: target,
            rationale: `Central Intelligence detected that "${target}" became unavailable. Approving will attempt safe connector recovery and failover evaluation.`,
          });
          proposalsCreated.push(proposal.proposalId);
        }
      }

      // Situation D: Security revocation event -> propose peer/workload review (never silently overrides security)
      const revocationEvt = events.find(
        (e) => e.type === 'security_revocation' || e.type === 'permission_revoked'
      );
      if (revocationEvt) {
        const target = revocationEvt.subjectId || 'revoked-subject';
        const alreadyPending = Array.from(this.proposals.values()).some(
          (p) => p.status === 'pending_operator_approval' && p.targetRef === target && p.recommendedAction === 'failover_workload'
        );
        if (!alreadyPending) {
          const proposal = await this.createProposal({
            title: `Review failover after revocation (${target})`,
            triggerSummary: revocationEvt.summary,
            situationKind: 'security_revocation_impact',
            priorityScore: 88,
            reasoningMode: 'security_policy',
            recommendedAction: 'failover_workload',
            targetRef: target,
            rationale: `Credentials or permissions were revoked for "${target}". Review affected tasks before re-routing workloads.`,
          });
          proposalsCreated.push(proposal.proposalId);
        }
      }

      // 10-11. Record cycle trace & adapt cadence
      this.cyclesCompleted += 1;
      const completedAt = new Date().toISOString();
      const trace: SupervisorCycleTrace = {
        cycleId,
        triggerReason,
        startedAt,
        completedAt,
        cadence: this.cadence,
        stagesExecuted: ELEVEN_STAGES,
        correlatedEventsCount: events.length,
        autonomousActionsExecuted,
        proposalsCreated,
        summary: `Cycle #${this.cyclesCompleted} (${triggerReason}): ${events.length} event(s), ${env.observedEnvironment.registeredLocalSystems} connected system(s), ${autonomousActionsExecuted.length} autonomous action(s), ${proposalsCreated.length} proposal(s).`,
      };

      this.recentTraces.unshift(trace);
      if (this.recentTraces.length > 40) this.recentTraces.length = 40;
      await this.deps.storage.set(
        SUPERVISOR_TRACES_NS,
        SUPERVISOR_TRACES_KEY,
        this.recentTraces.slice(0, 20)
      );

      if (autonomousActionsExecuted.length > 0 || proposalsCreated.length > 0) {
        await this.deps.security.recordAudit({
          category: 'orchestration',
          actorId: 'sosc.central_supervisor',
          action: 'supervisor_cycle_coordinated',
          outcome: 'recorded',
          details: {
            cycleId,
            triggerReason,
            cadence: this.cadence,
            autonomousActionsExecuted,
            proposalsCreated,
          },
        });
      }

      return trace;
    }
  }

  private async createProposal(input: {
    title: string;
    triggerSummary: string;
    situationKind: string;
    priorityScore: number;
    reasoningMode: SupervisorDecisionProposal['reasoningMode'];
    recommendedAction: SupervisorActionKind;
    targetRef: string;
    rationale: string;
  }): Promise<SupervisorDecisionProposal> {
    const proposal: SupervisorDecisionProposal = {
      proposalId: `prop_${crypto.randomBytes(6).toString('hex')}`,
      title: input.title,
      triggerSummary: input.triggerSummary,
      situationKind: input.situationKind,
      priorityScore: input.priorityScore,
      reasoningMode: input.reasoningMode,
      recommendedAction: input.recommendedAction,
      targetRef: input.targetRef,
      rationale: input.rationale,
      status: 'pending_operator_approval',
      createdAt: new Date().toISOString(),
    };

    this.proposals.set(proposal.proposalId, proposal);
    await this.deps.storage.set(SUPERVISOR_PROPOSALS_NS, proposal.proposalId, proposal);

    this.deps.eventBus.publish({
      source: 'supervisor',
      type: 'proposal_created',
      severity: 'warning',
      subjectId: proposal.targetRef,
      summary: proposal.triggerSummary,
      payload: {
        proposalId: proposal.proposalId,
        recommendedAction: proposal.recommendedAction,
        priorityScore: proposal.priorityScore,
      },
    });

    return proposal;
  }

  async resolveProposal(
    proposalId: string,
    decision: 'approve' | 'reject',
    actorId: string,
    note?: string
  ): Promise<SupervisorDecisionProposal> {
    const existing = this.proposals.get(proposalId);
    if (!existing) {
      throw new Error(`Supervisor proposal "${proposalId}" not found.`);
    }
    if (existing.status !== 'pending_operator_approval') {
      throw new Error(`Supervisor proposal "${proposalId}" is already "${existing.status}".`);
    }

    const updated: SupervisorDecisionProposal = {
      ...existing,
      status: decision === 'approve' ? 'executed' : 'rejected',
      resolvedAt: new Date().toISOString(),
      resolvedBy: actorId,
      resolutionNote: note ?? (decision === 'approve' ? 'Approved by operator' : 'Rejected by operator'),
    };

    if (decision === 'approve') {
      const baseNote = note ?? 'Approved by operator';
      if (existing.recommendedAction === 'reconcile_hybrid_mutations') {
        await this.deps.reconcileHybridMutations();
      } else if (existing.recommendedAction === 'refresh_topology') {
        await this.deps.topology.discoverLocalTopology();
      } else if (existing.recommendedAction === 'reclaim_stale_leases') {
        await this.deps.arbitrator.discoverLocalResources(this.deps.nodeIdentity.getNodeId());
      } else if (existing.recommendedAction === 'reconnect_device_session') {
        const connector =
          this.deps.connectors?.getConnectorBySystemId(existing.targetRef) ??
          this.deps.connectors?.getConnector(existing.targetRef);
        if (connector && this.deps.connectors) {
          const rec = await this.deps.connectors.recoverConnector(connector.connectorId);
          updated.status = rec.recovered ? 'executed' : 'approved';
          updated.resolutionNote = `${baseNote} — connector recovery (${connector.connectorId}): ${rec.recovered ? 'recovered' : 'failed'} (${rec.detail})`;
        } else {
          updated.status = 'approved';
          updated.resolutionNote = `${baseNote} — no active connector registered for "${existing.targetRef}"; recovery could not run.`;
        }
      } else if (existing.recommendedAction === 'failover_workload') {
        const targetSys = this.deps.registry.getSystem(existing.targetRef);
        const capIds = targetSys
          ? targetSys.contract.capabilities.map((c) => c.capabilityId)
          : [];
        const evaluatedPlans: string[] = [];
        for (const capId of capIds) {
          const plan = await this.deps.coordinator.evaluateCapabilityFailover(
            capId,
            this.deps.nodeIdentity.getNodeId()
          );
          evaluatedPlans.push(`${capId}:${plan.status}`);
        }
        updated.status = evaluatedPlans.length > 0 ? 'executed' : 'approved';
        updated.resolutionNote =
          evaluatedPlans.length > 0
            ? `${baseNote} — evaluated failover plans [${evaluatedPlans.join(', ')}]`
            : `${baseNote} — reviewed revocation impact for "${existing.targetRef}" (no local capabilities required failover).`;
      } else if (existing.recommendedAction === 'revoke_untrusted_peer') {
        const peer = this.deps.federation.listPeers().find((p) => p.nodeId === existing.targetRef);
        if (peer && !peer.revoked) {
          await this.deps.federation.revokePeer(
            existing.targetRef,
            `Supervisor operator-approved revocation by ${actorId}: ${baseNote}`
          );
          updated.status = 'executed';
          updated.resolutionNote = `${baseNote} — peer "${existing.targetRef}" revoked.`;
        } else {
          updated.status = 'approved';
          updated.resolutionNote = `${baseNote} — peer "${existing.targetRef}" is not enrolled or already revoked.`;
        }
      }
      this.autonomousActionsTotal += 1;
    }

    this.proposals.set(proposalId, updated);
    await this.deps.storage.set(SUPERVISOR_PROPOSALS_NS, proposalId, updated);

    await this.deps.security.recordAudit({
      category: 'orchestration',
      actorId,
      targetSystemId: updated.targetRef,
      action: decision === 'approve' ? 'supervisor_proposal_approved' : 'supervisor_proposal_rejected',
      outcome: decision === 'approve' ? 'allowed' : 'denied',
      details: {
        proposalId,
        recommendedAction: updated.recommendedAction,
        resolutionNote: updated.resolutionNote,
      },
    });

    this.deps.eventBus.publish({
      source: 'supervisor',
      type: 'proposal_resolved',
      severity: 'info',
      subjectId: updated.targetRef,
      summary: `Proposal "${updated.title}" ${decision === 'approve' ? 'approved' : 'rejected'} by ${actorId}.`,
      payload: { proposalId, decision, status: updated.status },
    });

    return updated;
  }

  async updatePolicy(
    actionKind: SupervisorActionKind,
    patch: Partial<Pick<SupervisorAutonomyPolicy, 'autonomousAllowed' | 'requireOperatorApproval' | 'maxPriorityAutoExecute'>>,
    actorId: string
  ): Promise<SupervisorAutonomyPolicy> {
    const existing = this.policies.get(actionKind);
    if (!existing) {
      throw new Error(`Unknown supervisor policy actionKind "${actionKind}".`);
    }
    const updated: SupervisorAutonomyPolicy = {
      ...existing,
      autonomousAllowed:
        typeof patch.autonomousAllowed === 'boolean' ? patch.autonomousAllowed : existing.autonomousAllowed,
      requireOperatorApproval:
        typeof patch.requireOperatorApproval === 'boolean'
          ? patch.requireOperatorApproval
          : existing.requireOperatorApproval,
      maxPriorityAutoExecute:
        typeof patch.maxPriorityAutoExecute === 'number'
          ? Math.max(0, Math.min(100, Math.round(patch.maxPriorityAutoExecute)))
          : existing.maxPriorityAutoExecute,
    };
    this.policies.set(actionKind, updated);
    await this.deps.storage.set(SUPERVISOR_POLICIES_NS, updated.policyId, updated);

    await this.deps.security.recordAudit({
      category: 'permission_decision',
      actorId,
      action: 'supervisor_policy_updated',
      outcome: 'allowed',
      details: { ...updated },
    });

    return updated;
  }

  getStatusSnapshot() {
    const proposals = Array.from(this.proposals.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return {
      active: this.active,
      cadence: this.cadence,
      baseIntervalMs: this.baseIntervalMs,
      cyclesCompleted: this.cyclesCompleted,
      autonomousActionsTotal: this.autonomousActionsTotal,
      pendingProposalsCount: proposals.filter((p) => p.status === 'pending_operator_approval').length,
      proposals: proposals.slice(0, 40),
      policies: Array.from(this.policies.values()),
      resourceTelemetry: { ...this.resourceTelemetry },
      recentTraces: this.recentTraces.slice(0, 15),
      eventBusStats: this.deps.eventBus.getStats(),
    };
  }
}
