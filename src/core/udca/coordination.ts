import crypto from 'node:crypto';
import os from 'node:os';
import { HybridCoordinator } from '../hybrid/coordinator.js';
import { CapabilityRegistry } from '../registry/registry.js';
import { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import { SaieCandidateInput } from '../saie/types.js';
import { SdimSecurityKernel, verifyDomainSignedEnvelope } from '../sdim/engine.js';
import { SdimAssuranceTier } from '../sdim/types.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { ResourceArbitrator } from './arbitrator.js';
import { fetchPeerEndpoint, PeerFederationManager } from './federation.js';
import { UniversalNodeIdentityManager, verifySignedNodeStateSnapshot } from './identity.js';
import {
  AutonomousCoordinationEvent,
  CapabilityFailoverPlan,
  NodeCapabilityStateSummary,
  NodeHealthState,
  NodeLeaseSummary,
  RemoteStepExecutionPayload,
  RemoteStepExecutionResult,
  SignedNodeStateSnapshot,
  SignedRemoteStepExecutionEnvelope,
} from './types.js';

const COORD_EVENTS_NS = 'udca_coordination_events';
const FAILOVER_NS = 'udca_failover_plans';

export interface DistributedCoordinatorOptions {
  stalePeerTimeoutMs?: number;
}

export interface PeerSyncOutcome {
  peerNodeId: string;
  endpointUrl: string | null;
  synced: boolean;
  rttMs: number | null;
  peerStatus: string;
  autonomousActionsTriggered: number;
  error?: string;
}

/**
 * Deterministic cross-node conflict winner comparison.
 * Both nodes independently compute the EXACT same winner with zero central coordinator:
 * 1. Higher priority wins.
 * 2. Earlier acquiredAt timestamp wins.
 * 3. Lexicographically smaller holderNodeId wins.
 */
export function compareLeasePrecedence(
  a: { priority: number; acquiredAt: string; holderNodeId: string },
  b: { priority: number; acquiredAt: string; holderNodeId: string }
): number {
  if (a.priority !== b.priority) return a.priority - b.priority;
  const tA = Date.parse(a.acquiredAt);
  const tB = Date.parse(b.acquiredAt);
  if (!Number.isNaN(tA) && !Number.isNaN(tB) && tA !== tB) {
    return tB - tA; // Earlier timestamp wins (positive means a wins)
  }
  if (a.holderNodeId !== b.holderNodeId) {
    return a.holderNodeId < b.holderNodeId ? 1 : -1;
  }
  return 0;
}

/**
 * UDCA v1.1 Distributed Intelligence & Autonomous Coordination Engine.
 *
 * Connects Universal Identity, Peer Federation, Capability Registry, Resource Arbitration,
 * and Hybrid Autonomy into one reactive coordination loop:
 * - Produces cryptographically signed live node state snapshots (workload, capabilities, active leases).
 * - Ingests verified peer snapshots and detects capability, workload, health, and lease deltas.
 * - Autonomously resolves cross-node exclusive lease conflicts deterministically.
 * - Autonomously reclaims stale/orphaned leases when a peer becomes unreachable or stale.
 * - Dynamically computes capability failover plans across remaining verified peers.
 * - Propagates signed state updates to live HTTP peers over genuine network connections.
 */
export class DistributedCoordinator {
  private readonly identity: UniversalNodeIdentityManager;
  private readonly registry: CapabilityRegistry;
  private readonly arbitrator: ResourceArbitrator;
  private readonly federation: PeerFederationManager;
  private readonly hybrid: HybridCoordinator;
  private readonly storage: StorageAdapter;
  private readonly sdim?: SdimSecurityKernel;
  private readonly saie?: AdaptiveIntelligenceEngine;
  private readonly stalePeerTimeoutMs: number;

  private sequenceNumber = 0;
  private lastCapturedAtMs = 0;
  private events: AutonomousCoordinationEvent[] = [];
  private failoverPlans = new Map<string, CapabilityFailoverPlan>();
  private seenRemoteExecutionNonces = new Map<string, number>();
  private autonomousTimer?: ReturnType<typeof setInterval>;

  constructor(deps: {
    identity: UniversalNodeIdentityManager;
    registry: CapabilityRegistry;
    arbitrator: ResourceArbitrator;
    federation: PeerFederationManager;
    hybrid: HybridCoordinator;
    storage?: StorageAdapter;
    sdim?: SdimSecurityKernel;
    saie?: AdaptiveIntelligenceEngine;
    options?: DistributedCoordinatorOptions;
  }) {
    this.identity = deps.identity;
    this.registry = deps.registry;
    this.arbitrator = deps.arbitrator;
    this.federation = deps.federation;
    this.hybrid = deps.hybrid;
    this.storage = deps.storage ?? new MemoryStorageAdapter();
    this.sdim = deps.sdim;
    this.saie = deps.saie;
    this.stalePeerTimeoutMs = deps.options?.stalePeerTimeoutMs ?? 120_000;
  }

  async hydrate(): Promise<void> {
    const savedEvents = await this.storage.list<AutonomousCoordinationEvent>(COORD_EVENTS_NS);
    this.events = savedEvents.sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, 150);

    const savedFailovers = await this.storage.list<CapabilityFailoverPlan>(FAILOVER_NS);
    this.failoverPlans.clear();
    for (const plan of savedFailovers) {
      this.failoverPlans.set(`${plan.unavailableNodeId}::${plan.capabilityId}`, plan);
    }
  }

  listCoordinationEvents(limit = 60): AutonomousCoordinationEvent[] {
    return this.events.slice(0, limit);
  }

  listFailoverPlans(): CapabilityFailoverPlan[] {
    return Array.from(this.failoverPlans.values()).sort((a, b) =>
      b.evaluatedAt.localeCompare(a.evaluatedAt)
    );
  }

  private async recordEvent(
    event: Omit<AutonomousCoordinationEvent, 'eventId' | 'timestamp'>
  ): Promise<AutonomousCoordinationEvent> {
    const full: AutonomousCoordinationEvent = {
      eventId: `coord_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      ...event,
    };
    this.events.unshift(full);
    if (this.events.length > 150) {
      this.events = this.events.slice(0, 150);
    }
    await this.storage.set(COORD_EVENTS_NS, full.eventId, full);
    return full;
  }

  /**
   * Builds a live, cryptographically Ed25519-signed node state snapshot reflecting real OS load,
   * real registered capabilities & verification statuses, active resource leases, and verified peers.
   */
  captureSignedLocalState(): SignedNodeStateSnapshot {
    this.sequenceNumber += 1;
    const localNodeId = this.identity.getNodeId();
    const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));
    const freeMemMb = Math.round(os.freemem() / (1024 * 1024));
    const memoryUtilizationPct =
      totalMemMb > 0 ? Math.round(((totalMemMb - freeMemMb) / totalMemMb) * 1000) / 10 : 0;
    const cpuLoad1m = Math.round((os.loadavg()[0] ?? 0) * 100) / 100;
    const cpuCount = os.cpus().length;
    const uptimeSeconds = Math.round(os.uptime());

    const hybridState = this.hybrid.getState();
    const activeLeases = this.arbitrator.listLeases(false);
    const contendedResources = this.arbitrator.getContendedResourceKeys();
    const peers = this.federation.listPeers();
    const verifiedPeerIds = peers
      .filter((p) => (p.status === 'verified_online' || p.status === 'degraded') && p.signatureVerified)
      .map((p) => p.nodeId);

    const capabilities: NodeCapabilityStateSummary[] = this.registry.listCapabilities().map((c) => ({
      capabilityId: c.capability.capabilityId,
      systemId: c.systemId,
      category: c.capability.category,
      verificationStatus: c.verificationStatus,
    }));

    const leaseSummaries: NodeLeaseSummary[] = activeLeases.map((l) => ({
      leaseId: l.leaseId,
      resourceKey: l.resourceKey,
      ownerSystemId: l.ownerSystemId,
      holderSystemId: l.holderSystemId,
      holderNodeId: l.holderNodeId ?? localNodeId,
      mode: l.mode,
      priority: l.priority,
      acquiredAt: l.acquiredAt,
      expiresAt: l.expiresAt,
    }));

    let health: NodeHealthState = 'healthy';
    if (hybridState.mode === 'local_fallback') {
      health = 'isolated';
    } else if (memoryUtilizationPct >= 95) {
      health = 'overloaded';
    } else if (
      contendedResources.length > 0 ||
      peers.some((p) => p.status === 'unreachable')
    ) {
      health = 'degraded';
    }

    const nowMs = Date.now();
    this.lastCapturedAtMs = nowMs > this.lastCapturedAtMs ? nowMs : this.lastCapturedAtMs + 1;

    return this.identity.signNodeState({
      displayName: `SoSC Node (${os.hostname()})`,
      sequenceNumber: this.sequenceNumber,
      capturedAt: new Date(this.lastCapturedAtMs).toISOString(),
      operatingMode: hybridState.mode,
      health,
      workload: {
        cpuLoad1m,
        cpuCount,
        freeMemoryMb: freeMemMb,
        totalMemoryMb: totalMemMb,
        memoryUtilizationPct,
        uptimeSeconds,
      },
      capabilities,
      activeLeases: leaseSummaries,
      contendedResources,
      verifiedPeerIds,
    });
  }

  /**
   * Evaluates live verified peers to find a healthy alternate provider for a capability
   * that went unavailable or belonged to a faulted peer. Never fabricates candidates.
   */
  async evaluateCapabilityFailover(
    capabilityId: string,
    unavailableNodeId: string
  ): Promise<CapabilityFailoverPlan> {
    const nowIso = new Date().toISOString();
    const localNodeId = this.identity.getNodeId();

    const candidates: Array<{
      nodeId: string;
      systemId: string;
      verificationStatus: NodeCapabilityStateSummary['verificationStatus'];
      memoryUtilizationPct: number;
      cpuLoadNorm: number;
      rttMs: number | null;
      consecutiveFailures: number;
      activeLeaseCount: number;
      contendedResourceCount: number;
      assuranceTier?: SdimAssuranceTier;
      hardwareBacked?: boolean;
      challengeLivenessVerified?: boolean;
      saieCompositeScore?: number;
    }> = [];

    const localAttestation = this.sdim?.getAttestation();
    const localMemPct =
      os.totalmem() > 0 ? Math.round(((os.totalmem() - os.freemem()) / os.totalmem()) * 1000) / 10 : 0;

    // Check local node if unavailableNodeId is a remote peer
    if (unavailableNodeId !== localNodeId && this.sdim?.getLifecycleState() !== 'REVOKED') {
      for (const cap of this.registry.listCapabilities()) {
        if (
          cap.capability.capabilityId === capabilityId &&
          cap.verificationStatus !== 'UNAVAILABLE'
        ) {
          candidates.push({
            nodeId: localNodeId,
            systemId: cap.systemId,
            verificationStatus: cap.verificationStatus,
            memoryUtilizationPct: localMemPct,
            cpuLoadNorm: (os.loadavg()[0] ?? 0) / Math.max(1, os.cpus().length),
            rttMs: 1,
            consecutiveFailures: 0,
            activeLeaseCount: this.arbitrator.listLeases(false).length,
            contendedResourceCount: this.arbitrator.getContendedResourceKeys().length,
            assuranceTier: localAttestation?.assuranceTier,
            hardwareBacked: localAttestation?.hardwareBacked,
            challengeLivenessVerified: true,
          });
        }
      }
    }

    // Check all healthy, non-revoked verified remote peers with live signed snapshots
    for (const peer of this.federation.listPeers()) {
      if (peer.nodeId === unavailableNodeId) continue;
      if (peer.revoked || peer.status === 'revoked') continue;
      if (this.sdim?.isNodeRevoked(peer.nodeId, peer.keyVersion)) continue;
      if (peer.status !== 'verified_online' && peer.status !== 'degraded') continue;
      const snap = peer.lastStateSnapshot;
      if (!snap) continue;

      const liveness = this.sdim?.getPeerChallengeLiveness(peer.nodeId);
      const assuranceTier = peer.assuranceTier ?? peer.manifest.payload.sdim?.assuranceTier;
      const hardwareBacked = peer.hardwareBacked ?? peer.manifest.payload.sdim?.hardwareBacked ?? false;
      const cpuCount = Math.max(1, snap.payload.workload.cpuCount || 1);

      for (const cap of snap.payload.capabilities) {
        if (cap.capabilityId === capabilityId && cap.verificationStatus !== 'UNAVAILABLE') {
          candidates.push({
            nodeId: peer.nodeId,
            systemId: cap.systemId,
            verificationStatus: cap.verificationStatus,
            memoryUtilizationPct: snap.payload.workload.memoryUtilizationPct,
            cpuLoadNorm: snap.payload.workload.cpuLoad1m / cpuCount,
            rttMs: peer.rttMs,
            consecutiveFailures: peer.consecutiveFailures ?? 0,
            activeLeaseCount: snap.payload.activeLeases.length,
            contendedResourceCount: snap.payload.contendedResources.length,
            assuranceTier,
            hardwareBacked,
            challengeLivenessVerified: Boolean(peer.lastChallengeVerifiedAt || liveness),
          });
        }
      }
    }

    if (this.saie && candidates.length > 0) {
      const saieInputs: SaieCandidateInput[] = candidates.map((c) => ({
        nodeId: c.nodeId,
        systemId: c.systemId,
        capabilityId,
        verificationStatus: c.verificationStatus,
        authorized: true,
        revoked: false,
        suspended: false,
        memoryUtilizationPct: c.memoryUtilizationPct,
        cpuLoadNorm: c.cpuLoadNorm,
        rttMs: c.rttMs,
        consecutiveFailures: c.consecutiveFailures,
        activeLeaseCount: c.activeLeaseCount,
        contendedResourceCount: c.contendedResourceCount,
        assuranceTier: c.assuranceTier,
        hardwareBacked: c.hardwareBacked,
        challengeLivenessVerified: c.challengeLivenessVerified,
      }));
      const ranking = this.saie.rankCandidates(saieInputs);
      const scoreByKey = new Map(
        ranking.ranked.map((r) => [`${r.nodeId}::${r.systemId}`, r.compositeScore])
      );
      for (const c of candidates) {
        c.saieCompositeScore = scoreByKey.get(`${c.nodeId}::${c.systemId}`);
      }
      candidates.sort((a, b) => {
        const aVer = a.verificationStatus === 'VERIFIED' ? 0 : 1;
        const bVer = b.verificationStatus === 'VERIFIED' ? 0 : 1;
        if (aVer !== bVer) return aVer - bVer;
        const aScore = a.saieCompositeScore ?? 0;
        const bScore = b.saieCompositeScore ?? 0;
        if (aScore !== bScore) return bScore - aScore;
        return a.memoryUtilizationPct - b.memoryUtilizationPct;
      });
    } else {
      // Prefer VERIFIED capabilities first, then lowest memory utilization
      candidates.sort((a, b) => {
        const aVer = a.verificationStatus === 'VERIFIED' ? 0 : 1;
        const bVer = b.verificationStatus === 'VERIFIED' ? 0 : 1;
        if (aVer !== bVer) return aVer - bVer;
        return a.memoryUtilizationPct - b.memoryUtilizationPct;
      });
    }

    const best = candidates[0];
    let plan: CapabilityFailoverPlan;
    if (best && best.verificationStatus === 'VERIFIED') {
      plan = {
        capabilityId,
        unavailableNodeId,
        evaluatedAt: nowIso,
        status: 'alternate_verified_found',
        candidateNodeId: best.nodeId,
        candidateSystemId: best.systemId,
        reason: `Alternate VERIFIED provider located on node ${best.nodeId} (system ${best.systemId}${best.saieCompositeScore !== undefined ? `, SAIE score=${best.saieCompositeScore}` : ''}).`,
        saieCompositeScore: best.saieCompositeScore,
        sdimAssuranceTier: best.assuranceTier,
      };
    } else if (best) {
      plan = {
        capabilityId,
        unavailableNodeId,
        evaluatedAt: nowIso,
        status: 'alternate_provisional_only',
        candidateNodeId: best.nodeId,
        candidateSystemId: best.systemId,
        reason: `Only provisional (${best.verificationStatus}) alternate found on node ${best.nodeId}; live execution verification required before strict failover.`,
        saieCompositeScore: best.saieCompositeScore,
        sdimAssuranceTier: best.assuranceTier,
      };
    } else {
      plan = {
        capabilityId,
        unavailableNodeId,
        evaluatedAt: nowIso,
        status: 'no_alternate_peer_available',
        candidateNodeId: null,
        candidateSystemId: null,
        reason: `No alternate verified peer currently advertises "${capabilityId}".`,
      };
    }

    const key = `${unavailableNodeId}::${capabilityId}`;
    this.failoverPlans.set(key, plan);
    await this.storage.set(FAILOVER_NS, key, plan);

    await this.recordEvent({
      kind: 'capability_failover_evaluated',
      severity: plan.status === 'alternate_verified_found' ? 'action_taken' : 'warning',
      sourceNodeId: unavailableNodeId,
      summary: plan.reason,
      affectedResources: [],
      affectedCapabilities: [capabilityId],
      autonomousActionTaken:
        plan.status === 'alternate_verified_found'
          ? `Prepared automatic failover route to ${plan.candidateNodeId} (${plan.candidateSystemId})`
          : plan.status === 'alternate_provisional_only'
            ? `Flagged provisional candidate ${plan.candidateNodeId} pending execution verification`
            : 'No alternate peer available; preserved graceful degradation posture',
      details: { ...plan },
    });

    return plan;
  }

  /**
   * Ingests a cryptographically signed state snapshot from an enrolled peer node,
   * detects state changes, resolves cross-node lease conflicts deterministically,
   * and triggers autonomous capability failover evaluation when peer capabilities drop.
   */
  async ingestPeerStateSnapshot(
    snapshot: SignedNodeStateSnapshot,
    rttMs?: number | null
  ): Promise<{
    accepted: boolean;
    peerNodeId: string;
    eventsTriggered: AutonomousCoordinationEvent[];
    localLeasesYielded: string[];
    failoverPlans: CapabilityFailoverPlan[];
  }> {
    const peerNodeId = snapshot?.payload?.nodeId;
    if (!peerNodeId) {
      throw new Error('State snapshot is missing payload.nodeId.');
    }
    const localNodeId = this.identity.getNodeId();
    if (peerNodeId === localNodeId) {
      throw new Error('Cannot ingest local node state snapshot as a remote peer.');
    }

    const registeredPeer = this.federation.getPeer(peerNodeId);
    if (!registeredPeer) {
      throw new Error(
        `Peer "${peerNodeId}" is not registered in federation. Enroll its signed manifest before syncing state.`
      );
    }

    // Fail-closed SDIM revocation check BEFORE accepting any state from a revoked peer
    if (
      registeredPeer.revoked ||
      registeredPeer.status === 'revoked' ||
      this.sdim?.isNodeRevoked(peerNodeId, snapshot.payload.sdimKeyVersion)
    ) {
      throw new Error(
        `Peer "${peerNodeId}" is revoked under SDIM policy and denied federation state participation.`
      );
    }

    // Strict Ed25519 verification pinned to the enrolled peer's public key
    const sig = verifySignedNodeStateSnapshot(snapshot, registeredPeer.manifest.payload.publicKeyPem);
    if (!sig.valid) {
      throw new Error(`Peer state snapshot verification failed: ${sig.reason}`);
    }

    // Strict anti-replay & monotonic sequence/timestamp watermark enforcement:
    // Both sequenceNumber and capturedAt MUST be valid, positive, and strictly advancing on every snapshot.
    const seq = snapshot.payload.sequenceNumber;
    if (typeof seq !== 'number' || !Number.isInteger(seq) || seq <= 0) {
      throw new Error(`Invalid state snapshot sequenceNumber (${String(seq)}); must be a positive integer.`);
    }
    const nextTs = Date.parse(snapshot.payload.capturedAt);
    if (Number.isNaN(nextTs) || nextTs <= 0) {
      throw new Error('Invalid state snapshot capturedAt timestamp; must be valid ISO-8601.');
    }
    const prevSnap = registeredPeer.lastStateSnapshot;
    if (prevSnap) {
      const prevTs = Date.parse(prevSnap.payload.capturedAt);
      if (seq <= prevSnap.payload.sequenceNumber || nextTs <= prevTs) {
        throw new Error(
          `Stale or replayed state snapshot rejected (seq=${seq} vs last=${prevSnap.payload.sequenceNumber}, capturedAt=${snapshot.payload.capturedAt} vs last=${prevSnap.payload.capturedAt}).`
        );
      }
    }

    const { previousStatus, previousSnapshot } = await this.federation.recordPeerStateSnapshot(
      peerNodeId,
      snapshot,
      rttMs
    );

    const eventsTriggered: AutonomousCoordinationEvent[] = [];
    const localLeasesYielded: string[] = [];
    const failoverPlans: CapabilityFailoverPlan[] = [];

    // 1. Detect Peer Recovery from Unreachable / Degraded
    if (previousStatus === 'unreachable') {
      const ev = await this.recordEvent({
        kind: 'peer_recovered',
        severity: 'action_taken',
        sourceNodeId: peerNodeId,
        summary: `Peer ${peerNodeId} reconnected and delivered verified state snapshot #${snapshot.payload.sequenceNumber}.`,
        affectedResources: [],
        affectedCapabilities: snapshot.payload.capabilities.map((c) => c.capabilityId),
        autonomousActionTaken:
          'Restored peer status to verified_online and reconciled capabilities & active leases.',
        details: {
          previousStatus,
          sequenceNumber: snapshot.payload.sequenceNumber,
          rttMs: rttMs ?? null,
        },
      });
      eventsTriggered.push(ev);
    }

    // 2. Detect Capability Changes & Trigger Dynamic Failover Evaluation
    const prevCaps = new Map(
      (previousSnapshot?.payload.capabilities ?? []).map((c) => [c.capabilityId, c])
    );
    const nextCaps = new Map(
      snapshot.payload.capabilities.map((c) => [c.capabilityId, c])
    );

    const addedCaps: string[] = [];
    const removedOrUnavailableCaps: string[] = [];
    const newlyVerifiedCaps: string[] = [];

    for (const [capId, cap] of nextCaps) {
      const old = prevCaps.get(capId);
      if (!old) {
        addedCaps.push(capId);
      } else {
        if (old.verificationStatus !== 'VERIFIED' && cap.verificationStatus === 'VERIFIED') {
          newlyVerifiedCaps.push(capId);
        }
        if (old.verificationStatus !== 'UNAVAILABLE' && cap.verificationStatus === 'UNAVAILABLE') {
          removedOrUnavailableCaps.push(capId);
        }
      }
    }
    for (const [capId, old] of prevCaps) {
      if (!nextCaps.has(capId) && old.verificationStatus !== 'UNAVAILABLE') {
        removedOrUnavailableCaps.push(capId);
      }
    }

    if (addedCaps.length > 0 || newlyVerifiedCaps.length > 0 || removedOrUnavailableCaps.length > 0) {
      const ev = await this.recordEvent({
        kind: 'capability_change_detected',
        severity: removedOrUnavailableCaps.length > 0 ? 'warning' : 'info',
        sourceNodeId: peerNodeId,
        summary: `Peer ${peerNodeId} capability delta: +${addedCaps.length} added, ${newlyVerifiedCaps.length} newly verified, ${removedOrUnavailableCaps.length} unavailable/removed.`,
        affectedResources: [],
        affectedCapabilities: [...addedCaps, ...newlyVerifiedCaps, ...removedOrUnavailableCaps],
        autonomousActionTaken:
          removedOrUnavailableCaps.length > 0
            ? 'Triggered automatic capability failover evaluation across remaining verified peers.'
            : 'Updated federation capability awareness map.',
        details: { addedCaps, newlyVerifiedCaps, removedOrUnavailableCaps },
      });
      eventsTriggered.push(ev);

      for (const droppedCapId of removedOrUnavailableCaps) {
        const plan = await this.evaluateCapabilityFailover(droppedCapId, peerNodeId);
        failoverPlans.push(plan);
      }
    }

    // 3. Detect Workload Pressure on Remote Peer
    if (
      snapshot.payload.health === 'overloaded' ||
      snapshot.payload.workload.memoryUtilizationPct >= 90
    ) {
      const ev = await this.recordEvent({
        kind: 'workload_pressure_detected',
        severity: 'warning',
        sourceNodeId: peerNodeId,
        summary: `Peer ${peerNodeId} reports high memory utilization (${snapshot.payload.workload.memoryUtilizationPct}%, health=${snapshot.payload.health}).`,
        affectedResources: [],
        affectedCapabilities: snapshot.payload.capabilities.map((c) => c.capabilityId),
        autonomousActionTaken:
          'Deprioritized overloaded peer in capability failover candidate ranking.',
        details: { workload: snapshot.payload.workload, health: snapshot.payload.health },
      });
      eventsTriggered.push(ev);
    }

    // 4. Cross-Node Resource Lease Contention Arbitration (Federation + Arbitration Integration!)
    const localActiveLeases = this.arbitrator.listLeases(false);
    const nowMs = Date.now();
    for (const remoteLease of snapshot.payload.activeLeases) {
      // Rule 5: Expired remote leases cannot retain or claim authoritative ownership
      const remoteExpMs = Date.parse(remoteLease.expiresAt);
      if (!Number.isNaN(remoteExpMs) && remoteExpMs <= nowMs) {
        continue;
      }

      const conflictingLocals = localActiveLeases.filter(
        (localLease) =>
          localLease.status === 'active' &&
          localLease.resourceKey === remoteLease.resourceKey &&
          localLease.leaseId !== remoteLease.leaseId &&
          (localLease.mode === 'exclusive' || remoteLease.mode === 'exclusive')
      );

      for (const localLease of conflictingLocals) {
        const cmp = compareLeasePrecedence(
          {
            priority: localLease.priority,
            acquiredAt: localLease.acquiredAt,
            holderNodeId: localLease.holderNodeId ?? localNodeId,
          },
          {
            priority: remoteLease.priority,
            acquiredAt: remoteLease.acquiredAt,
            holderNodeId: remoteLease.holderNodeId || peerNodeId,
          }
        );

        if (cmp < 0) {
          // Remote peer wins deterministically -> yield local lease autonomously & engage split-brain fence
          const yielded = await this.arbitrator.yieldConflictingLocalLease(
            localLease.leaseId,
            remoteLease.leaseId,
            peerNodeId,
            `Cross-node arbitration awarded "${remoteLease.resourceKey}" to higher-precedence remote lease (p=${remoteLease.priority} vs local p=${localLease.priority})`,
            {
              priority: remoteLease.priority,
              acquiredAt: remoteLease.acquiredAt,
              expiresAt: remoteLease.expiresAt,
            }
          );
          if (yielded) {
            localLeasesYielded.push(yielded.leaseId);
            const ev = await this.recordEvent({
              kind: 'lease_conflict_arbitrated',
              severity: 'action_taken',
              sourceNodeId: peerNodeId,
              summary: `Split-brain conflict on "${remoteLease.resourceKey}": yielded local lease ${localLease.leaseId} (p=${localLease.priority}) to peer ${peerNodeId} lease ${remoteLease.leaseId} (p=${remoteLease.priority}).`,
              affectedResources: [remoteLease.resourceKey],
              affectedCapabilities: [],
              autonomousActionTaken: `Autonomously preempted local lease ${localLease.leaseId} so federation converges on ${peerNodeId}.`,
              details: {
                splitBrainDetected: true,
                resourceKey: remoteLease.resourceKey,
                winnerNodeId: peerNodeId,
                winnerLeaseId: remoteLease.leaseId,
                yieldedLocalLeaseId: localLease.leaseId,
                localPriority: localLease.priority,
                remotePriority: remoteLease.priority,
              },
            });
            eventsTriggered.push(ev);
          }
        } else {
          // Local node wins deterministically -> retain local lease & log convergence directive
          const ev = await this.recordEvent({
            kind: 'lease_conflict_arbitrated',
            severity: 'info',
            sourceNodeId: peerNodeId,
            summary: `Cross-node conflict on "${remoteLease.resourceKey}": retained higher-precedence local lease ${localLease.leaseId} (p=${localLease.priority}) over peer ${peerNodeId} (p=${remoteLease.priority}).`,
            affectedResources: [remoteLease.resourceKey],
            affectedCapabilities: [],
            autonomousActionTaken:
              'Retained local exclusive ownership; peer will converge on next signed state sync.',
            details: {
              resourceKey: remoteLease.resourceKey,
              winnerNodeId: localNodeId,
              winnerLeaseId: localLease.leaseId,
              remoteLeaseId: remoteLease.leaseId,
              localPriority: localLease.priority,
              remotePriority: remoteLease.priority,
            },
          });
          eventsTriggered.push(ev);
        }
      }
    }

    // 4b. Auto-register discovered remote peer resources in local URAL catalog
    for (const remoteLease of snapshot.payload.activeLeases) {
      if (!this.arbitrator.getResource(remoteLease.resourceKey)) {
        await this.arbitrator.registerResource({
          resourceKey: remoteLease.resourceKey,
          ownerNodeId: peerNodeId,
          ownerSystemId: remoteLease.ownerSystemId,
          resourceClass: 'custom',
          displayName: `Peer Resource (${remoteLease.resourceKey})`,
          accessPolicy: remoteLease.mode === 'shared' ? 'shared' : 'serialized',
          discoveredBy: 'peer_snapshot',
        });
      }
    }

    if (eventsTriggered.length === 0) {
      const ev = await this.recordEvent({
        kind: 'state_snapshot_ingested',
        severity: 'info',
        sourceNodeId: peerNodeId,
        summary: `Verified state snapshot #${snapshot.payload.sequenceNumber} from ${peerNodeId} (${snapshot.payload.capabilities.length} capabilities, ${snapshot.payload.activeLeases.length} active leases, health=${snapshot.payload.health}).`,
        affectedResources: snapshot.payload.activeLeases.map((l) => l.resourceKey),
        affectedCapabilities: snapshot.payload.capabilities.map((c) => c.capabilityId),
        autonomousActionTaken: 'Updated peer telemetry and verified zero conflicts.',
        details: {
          sequenceNumber: snapshot.payload.sequenceNumber,
          health: snapshot.payload.health,
          rttMs: rttMs ?? null,
        },
      });
      eventsTriggered.push(ev);
    }

    // Feed verified, authenticated peer telemetry into SAIE continuous learning loop
    if (this.saie) {
      const cpuNorm =
        snapshot.payload.workload.cpuLoad1m / Math.max(1, snapshot.payload.workload.cpuCount || 1);
      await this.saie.observeTelemetry({
        sourceNodeId: peerNodeId,
        sourceAuthenticated: true,
        rttMs: rttMs ?? undefined,
        cpuLoadNorm: cpuNorm,
        memoryUtilizationPct: snapshot.payload.workload.memoryUtilizationPct,
        consecutiveFailures: 0,
        activeLeaseCount: snapshot.payload.activeLeases.length,
        contended: snapshot.payload.contendedResources.length > 0,
        connectivityDegraded: snapshot.payload.health === 'isolated' || snapshot.payload.health === 'degraded',
        resourceShortage:
          snapshot.payload.health === 'overloaded' || snapshot.payload.workload.memoryUtilizationPct >= 90,
        eventKind: 'peer_state_synced',
      });
    }

    return {
      accepted: true,
      peerNodeId,
      eventsTriggered,
      localLeasesYielded,
      failoverPlans,
    };
  }

  /**
   * Handles a peer connectivity fault or heartbeat timeout:
   * - Marks peer degraded/unreachable in PeerFederationManager.
   * - If unreachable, autonomously reclaims all active leases held by that peer so local/healthy peers are unblocked.
   * - Evaluates capability failover plans for all capabilities previously provided by the faulted peer.
   */
  async handlePeerFault(
    peerNodeId: string,
    reason: string,
    forceUnreachable = false
  ): Promise<{
    peerStatus: string;
    reclaimedLeaseIds: string[];
    failoverPlans: CapabilityFailoverPlan[];
  }> {
    const result = await this.federation.recordPeerFailure(peerNodeId, reason, forceUnreachable);
    if (!result) {
      return { peerStatus: 'not_found', reclaimedLeaseIds: [], failoverPlans: [] };
    }

    const { peer } = result;
    const reclaimedLeaseIds: string[] = [];
    const failoverPlans: CapabilityFailoverPlan[] = [];

    if (peer.status === 'unreachable') {
      const reclaimed = await this.arbitrator.reclaimLeasesForNode(
        peerNodeId,
        `Autonomous fault recovery: peer ${peerNodeId} unreachable (${reason})`
      );
      for (const r of reclaimed) {
        reclaimedLeaseIds.push(r.leaseId);
      }

      if (reclaimed.length > 0) {
        await this.recordEvent({
          kind: 'stale_lease_reclaimed',
          severity: 'action_taken',
          sourceNodeId: peerNodeId,
          summary: `Reclaimed ${reclaimed.length} stale lease(s) held by unreachable peer ${peerNodeId}.`,
          affectedResources: reclaimed.map((r) => r.resourceKey),
          affectedCapabilities: [],
          autonomousActionTaken: `Expired lease(s) [${reclaimed.map((r) => r.leaseId).join(', ')}] immediately to prevent deadlock.`,
          details: { reclaimedLeaseIds, reason },
        });
      }

      const lostCaps = Array.from(
        new Set([
          ...(peer.lastStateSnapshot?.payload.capabilities.map((c) => c.capabilityId) ?? []),
          ...peer.manifest.payload.registeredCapabilityIds,
        ])
      );

      await this.recordEvent({
        kind: 'peer_unreachable_fault',
        severity: 'critical',
        sourceNodeId: peerNodeId,
        summary: `Peer ${peerNodeId} marked unreachable: ${reason}`,
        affectedResources: reclaimed.map((r) => r.resourceKey),
        affectedCapabilities: lostCaps,
        autonomousActionTaken:
          reclaimed.length > 0
            ? `Reclaimed ${reclaimed.length} lease(s) and evaluated failover for ${lostCaps.length} capability(ies).`
            : `Evaluated failover for ${lostCaps.length} capability(ies) and preserved local node autonomy.`,
        details: { consecutiveFailures: peer.consecutiveFailures, reason },
      });

      for (const capId of lostCaps) {
        const plan = await this.evaluateCapabilityFailover(capId, peerNodeId);
        failoverPlans.push(plan);
      }
    } else {
      await this.recordEvent({
        kind: 'peer_health_degraded',
        severity: 'warning',
        sourceNodeId: peerNodeId,
        summary: `Peer ${peerNodeId} health degraded after failed probe: ${reason}`,
        affectedResources: [],
        affectedCapabilities: [],
        autonomousActionTaken:
          'Marked peer degraded; will auto-reclaim leases on next consecutive failure.',
        details: { consecutiveFailures: peer.consecutiveFailures, reason },
      });
    }

    if (this.saie) {
      await this.saie.observeTelemetry({
        sourceNodeId: peerNodeId,
        sourceAuthenticated: true,
        consecutiveFailures: peer.consecutiveFailures,
        connectivityDegraded: true,
        eventKind: peer.status === 'unreachable' ? 'peer_unreachable_fault' : 'peer_health_degraded',
      });
      await this.saie.recordOutcomeFeedback({
        actorId: 'udca.coordinator',
        sourceNodeId: peerNodeId,
        systemId: peerNodeId,
        capabilityId: 'cap.udca.federation',
        actionType: 'peer_sync',
        succeeded: false,
        latencyMs: 6000,
        contextFeatures: {
          assuranceTier: peer.assuranceTier ?? peer.manifest.payload.sdim?.assuranceTier,
        },
        note: reason,
      });
    }

    return { peerStatus: peer.status, reclaimedLeaseIds, failoverPlans };
  }

  /**
   * Sweeps all registered peers for stale heartbeats exceeding `stalePeerTimeoutMs`
   * and triggers autonomous fault recovery for any timed-out peer.
   */
  async sweepStalePeers(nowMs = Date.now()): Promise<string[]> {
    const timedOutPeerIds: string[] = [];
    for (const peer of this.federation.listPeers()) {
      if (peer.status === 'unreachable') continue;
      const lastBeat = Date.parse(peer.lastHeartbeatAt ?? peer.lastVerifiedAt);
      if (!Number.isNaN(lastBeat) && nowMs - lastBeat > this.stalePeerTimeoutMs) {
        await this.handlePeerFault(
          peer.nodeId,
          `Heartbeat timeout exceeded (${Math.round((nowMs - lastBeat) / 1000)}s > ${Math.round(this.stalePeerTimeoutMs / 1000)}s)`,
          true
        );
        timedOutPeerIds.push(peer.nodeId);
      }
    }
    return timedOutPeerIds;
  }

  /**
   * Executes a real bi-directional HTTP signed state exchange with a single peer node:
   * 1. POSTs our Ed25519-signed local state snapshot to `<peer>/api/v1/udca/federation/sync-state`.
   * 2. Ingests the peer's returned Ed25519-signed state snapshot (or falls back to GET `/api/v1/udca/state` for v1.0/read-only peers).
   * 3. On network error/disconnect, invokes `handlePeerFault` automatically.
   */
  async syncWithPeer(peerNodeId: string): Promise<PeerSyncOutcome> {
    const peer = this.federation.getPeer(peerNodeId);
    if (!peer) {
      throw new Error(`Peer "${peerNodeId}" is not registered.`);
    }
    if (!peer.endpointUrl) {
      return {
        peerNodeId,
        endpointUrl: null,
        synced: false,
        rttMs: null,
        peerStatus: peer.status,
        autonomousActionsTriggered: 0,
        error: 'Peer was enrolled via offline manifest without an HTTP endpointUrl.',
      };
    }

    const baseUrl = PeerFederationManager.normalizePeerBaseUrl(peer.endpointUrl)!;
    const syncUrl = `${baseUrl}/api/v1/udca/federation/sync-state`;
    const localSnapshot = this.captureSignedLocalState();
    const started = Date.now();

    try {
      const response = await fetchPeerEndpoint(syncUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ snapshot: localSnapshot }),
        timeoutMs: 6000,
        allowPrivateLanFederation: this.federation.allowPrivateLanFederation,
      });
      const rttMs = Date.now() - started;

      if (!response.ok) {
        const errText = await response.text().catch(() => '');
        const fault = await this.handlePeerFault(
          peerNodeId,
          `Sync endpoint returned HTTP ${response.status}${errText ? `: ${errText.slice(0, 120)}` : ''}`
        );
        return {
          peerNodeId,
          endpointUrl: baseUrl,
          synced: false,
          rttMs,
          peerStatus: fault.peerStatus,
          autonomousActionsTriggered: fault.reclaimedLeaseIds.length + fault.failoverPlans.length,
          error: `HTTP ${response.status}`,
        };
      }

      const body = (await response.json()) as {
        peerStateSnapshot?: SignedNodeStateSnapshot;
      };

      let actions = 0;
      if (body?.peerStateSnapshot) {
        const ingested = await this.ingestPeerStateSnapshot(body.peerStateSnapshot, rttMs);
        actions = ingested.eventsTriggered.length;
      }

      return {
        peerNodeId,
        endpointUrl: baseUrl,
        synced: true,
        rttMs,
        peerStatus: this.federation.getPeer(peerNodeId)?.status ?? 'verified_online',
        autonomousActionsTriggered: actions,
      };
    } catch (err) {
      const rttMs = Date.now() - started;
      const message = (err as Error).message || 'Peer unreachable';
      const fault = await this.handlePeerFault(peerNodeId, message);
      return {
        peerNodeId,
        endpointUrl: baseUrl,
        synced: false,
        rttMs,
        peerStatus: fault.peerStatus,
        autonomousActionsTriggered: fault.reclaimedLeaseIds.length + fault.failoverPlans.length,
        error: message,
      };
    }
  }

  /**
   * Synchronizes signed state with all registered HTTP peers and sweeps any stale leases/peers.
   */
  async syncAllPeers(): Promise<{
    localSnapshot: SignedNodeStateSnapshot;
    outcomes: PeerSyncOutcome[];
    expiredLocalLeases: number;
  }> {
    const expiredLocalLeases = this.arbitrator.sweepExpired();
    const localSnapshot = this.captureSignedLocalState();
    const outcomes: PeerSyncOutcome[] = [];

    for (const peer of this.federation.listPeers()) {
      if (peer.endpointUrl) {
        outcomes.push(await this.syncWithPeer(peer.nodeId));
      }
    }

    if (outcomes.length > 0) {
      const okCount = outcomes.filter((o) => o.synced).length;
      await this.recordEvent({
        kind: 'federation_sync_dispatched',
        severity: okCount === outcomes.length ? 'info' : 'warning',
        sourceNodeId: this.identity.getNodeId(),
        summary: `Federation sync cycle completed: ${okCount}/${outcomes.length} HTTP peer(s) synchronized.`,
        affectedResources: [],
        affectedCapabilities: [],
        autonomousActionTaken:
          okCount < outcomes.length
            ? 'Applied fault-handling transitions to unreachable peer(s).'
            : 'All reachable peers converged on latest signed state.',
        details: { outcomes },
      });
    }

    return { localSnapshot, outcomes, expiredLocalLeases };
  }

  /**
   * Starts a background autonomous maintenance loop (unref'd so it never blocks shutdown/tests)
   * that sweeps expired URAL leases/reservations and detects stale peers proactively.
   */
  startAutonomousLoop(intervalMs = 15_000): void {
    this.stopAutonomousLoop();
    const clamped = Math.max(500, Math.min(300_000, Math.round(intervalMs)));
    this.autonomousTimer = setInterval(() => {
      this.arbitrator.sweepExpired();
      void this.sweepStalePeers();
    }, clamped);
    if (typeof this.autonomousTimer.unref === 'function') {
      this.autonomousTimer.unref();
    }
  }

  stopAutonomousLoop(): void {
    if (this.autonomousTimer) {
      clearInterval(this.autonomousTimer);
      this.autonomousTimer = undefined;
    }
  }

  /**
   * Updates and persists real failover execution results on a CapabilityFailoverPlan.
   */
  async recordFailoverExecution(params: {
    unavailableNodeId: string;
    capabilityId: string;
    succeeded: boolean;
    durationMs: number;
    summary: string;
  }): Promise<CapabilityFailoverPlan> {
    const key = `${params.unavailableNodeId}::${params.capabilityId}`;
    const existing = this.failoverPlans.get(key);
    const nowIso = new Date().toISOString();
    const updated: CapabilityFailoverPlan = existing
      ? {
          ...existing,
          executed: true,
          executedAt: nowIso,
          executionSucceeded: params.succeeded,
          executionDurationMs: params.durationMs,
          executionSummary: params.summary,
        }
      : {
          capabilityId: params.capabilityId,
          unavailableNodeId: params.unavailableNodeId,
          evaluatedAt: nowIso,
          status: 'no_alternate_peer_available',
          candidateNodeId: null,
          candidateSystemId: null,
          reason: params.summary,
          executed: true,
          executedAt: nowIso,
          executionSucceeded: params.succeeded,
          executionDurationMs: params.durationMs,
          executionSummary: params.summary,
        };
    this.failoverPlans.set(key, updated);
    await this.storage.set(FAILOVER_NS, key, updated);

    await this.recordEvent({
      kind: 'capability_failover_executed',
      severity: params.succeeded ? 'action_taken' : 'warning',
      sourceNodeId: updated.candidateNodeId ?? this.identity.getNodeId(),
      summary: params.summary,
      affectedResources: [],
      affectedCapabilities: [params.capabilityId],
      autonomousActionTaken: params.succeeded
        ? `Executed failover operation on ${updated.candidateNodeId}/${updated.candidateSystemId} (${params.durationMs}ms).`
        : `Failover execution attempt failed: ${params.summary}`,
      details: { ...updated },
    });

    return updated;
  }

  /**
   * Dispatches a cryptographically signed (Ed25519 sdim.fed.v1) remote operation
   * to an enrolled, non-revoked peer's `/api/v1/udca/federation/execute-step` endpoint.
   */
  async executeRemoteOperation(
    peerNodeId: string,
    params: {
      targetSystemId?: string;
      capabilityId: string;
      operationId: string;
      input: Record<string, unknown>;
      plane?: 'control' | 'data';
      priority?: number;
      correlationId?: string;
      resourceKey?: string;
    }
  ): Promise<RemoteStepExecutionResult> {
    const startedMs = Date.now();
    const requestId = `rem_${crypto.randomBytes(6).toString('hex')}`;
    const peer = this.federation.getPeer(peerNodeId);
    if (!peer) {
      return {
        requestId,
        executedOnNodeId: peerNodeId,
        targetSystemId: params.targetSystemId ?? 'unknown',
        capabilityId: params.capabilityId,
        operationId: params.operationId,
        succeeded: false,
        durationMs: Math.max(1, Date.now() - startedMs),
        error: { code: 'PEER_NOT_ENROLLED', message: `Peer "${peerNodeId}" is not enrolled.` },
      };
    }
    if (peer.revoked || peer.status === 'revoked' || this.sdim?.isNodeRevoked(peerNodeId, peer.keyVersion)) {
      return {
        requestId,
        executedOnNodeId: peerNodeId,
        targetSystemId: params.targetSystemId ?? 'unknown',
        capabilityId: params.capabilityId,
        operationId: params.operationId,
        succeeded: false,
        durationMs: Math.max(1, Date.now() - startedMs),
        error: { code: 'PEER_REVOKED', message: `Peer "${peerNodeId}" is revoked under SDIM policy.` },
      };
    }
    if (!peer.endpointUrl) {
      return {
        requestId,
        executedOnNodeId: peerNodeId,
        targetSystemId: params.targetSystemId ?? 'unknown',
        capabilityId: params.capabilityId,
        operationId: params.operationId,
        succeeded: false,
        durationMs: Math.max(1, Date.now() - startedMs),
        error: { code: 'PEER_NO_ENDPOINT', message: `Peer "${peerNodeId}" has no HTTP endpointUrl.` },
      };
    }
    if (!this.sdim) {
      return {
        requestId,
        executedOnNodeId: peerNodeId,
        targetSystemId: params.targetSystemId ?? 'unknown',
        capabilityId: params.capabilityId,
        operationId: params.operationId,
        succeeded: false,
        durationMs: Math.max(1, Date.now() - startedMs),
        error: { code: 'SDIM_UNAVAILABLE', message: 'SDIM signing kernel is required for remote execution.' },
      };
    }

    const nowMs = Date.now();
    const payload: RemoteStepExecutionPayload = {
      requestId,
      nonce: crypto.randomBytes(16).toString('hex'),
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + 60_000).toISOString(),
      initiatorNodeId: this.identity.getNodeId(),
      targetNodeId: peerNodeId,
      targetSystemId: params.targetSystemId,
      capabilityId: params.capabilityId,
      operationId: params.operationId,
      input: params.input,
      plane: params.plane ?? 'control',
      priority: Math.max(0, Math.min(100, Math.round(params.priority ?? 50))),
      correlationId: params.correlationId ?? `corr_${crypto.randomBytes(6).toString('hex')}`,
      resourceKey: params.resourceKey,
    };

    const signed = this.sdim.signDomainPayload('sdim.fed.v1', payload as unknown as Record<string, unknown>);
    const envelope: SignedRemoteStepExecutionEnvelope = {
      domain: 'sdim.fed.v1',
      nodeId: signed.nodeId,
      keyVersion: signed.keyVersion,
      publicKeyPem: signed.publicKeyPem,
      payload,
      payloadSha256: signed.payloadSha256,
      signatureBase64: signed.signatureBase64,
      hwBindingSignatureBase64: signed.hwBindingSignatureBase64,
    };

    const baseUrl = PeerFederationManager.normalizePeerBaseUrl(peer.endpointUrl)!;
    const execUrl = `${baseUrl}/api/v1/udca/federation/execute-step`;

    try {
      const response = await fetchPeerEndpoint(execUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ envelope }),
        timeoutMs: 10_000,
        allowPrivateLanFederation: this.federation.allowPrivateLanFederation,
      });
      const rttMs = Math.max(1, Date.now() - startedMs);

      if (!response.ok) {
        const errBody = (await response.json().catch(() => ({}))) as {
          error?: { code?: string; message?: string };
        };
        if (response.status >= 500) {
          await this.handlePeerFault(peerNodeId, `Remote execution HTTP ${response.status}`);
        }
        return {
          requestId,
          executedOnNodeId: peerNodeId,
          targetSystemId: params.targetSystemId ?? 'unknown',
          capabilityId: params.capabilityId,
          operationId: params.operationId,
          succeeded: false,
          durationMs: rttMs,
          error: {
            code: errBody.error?.code ?? `HTTP_${response.status}`,
            message: errBody.error?.message ?? `Remote peer rejected execution with HTTP ${response.status}.`,
          },
        };
      }

      const result = (await response.json()) as RemoteStepExecutionResult;
      await this.recordEvent({
        kind: 'remote_step_dispatched',
        severity: result.succeeded ? 'action_taken' : 'warning',
        sourceNodeId: peerNodeId,
        summary: `Remote step ${params.operationId} (${params.capabilityId}) on ${peerNodeId}: ${result.succeeded ? 'succeeded' : 'failed'} (${rttMs}ms).`,
        affectedResources: params.resourceKey ? [params.resourceKey] : [],
        affectedCapabilities: [params.capabilityId],
        autonomousActionTaken: result.succeeded
          ? `Dispatched signed Ed25519 operation to peer ${peerNodeId} and verified result.`
          : `Peer ${peerNodeId} reported execution failure: ${result.error?.message ?? 'unknown'}`,
        details: { requestId, rttMs, succeeded: result.succeeded },
      });

      return { ...result, durationMs: rttMs };
    } catch (err) {
      const message = (err as Error).message || 'Remote peer unreachable';
      await this.handlePeerFault(peerNodeId, message);
      return {
        requestId,
        executedOnNodeId: peerNodeId,
        targetSystemId: params.targetSystemId ?? 'unknown',
        capabilityId: params.capabilityId,
        operationId: params.operationId,
        succeeded: false,
        durationMs: Math.max(1, Date.now() - startedMs),
        error: { code: 'REMOTE_PEER_UNREACHABLE', message },
      };
    }
  }

  /**
   * Fail-closed handler for incoming signed peer execution requests.
   * Verifies: enrolled peer membership, SDIM non-revoked status, Ed25519 sdim.fed.v1 signature,
   * targetNodeId match, expiry window, and single-use nonce anti-replay BEFORE delegating to CAB.
   */
  async handleIncomingRemoteExecution(
    envelope: SignedRemoteStepExecutionEnvelope,
    executor: (payload: RemoteStepExecutionPayload) => Promise<RemoteStepExecutionResult>
  ): Promise<RemoteStepExecutionResult> {
    if (!envelope?.payload?.initiatorNodeId || !envelope.payload.nonce || !envelope.payload.operationId) {
      throw new Error('Malformed signed remote execution envelope.');
    }
    const { payload } = envelope;
    const localNodeId = this.identity.getNodeId();

    if (payload.targetNodeId !== localNodeId) {
      throw new Error(
        `Remote execution target mismatch: expected "${localNodeId}", got "${payload.targetNodeId}".`
      );
    }
    if (payload.initiatorNodeId === localNodeId) {
      throw new Error('Self-targeted remote execution rejected.');
    }

    const peer = this.federation.getPeer(payload.initiatorNodeId);
    if (!peer) {
      throw new Error(
        `Initiator peer "${payload.initiatorNodeId}" is not enrolled in local federation trust store.`
      );
    }
    if (
      peer.revoked ||
      peer.status === 'revoked' ||
      this.sdim?.isNodeRevoked(peer.nodeId, envelope.keyVersion)
    ) {
      throw new Error(
        `Initiator peer "${peer.nodeId}" is revoked under SDIM policy and denied remote execution.`
      );
    }

    const sig = verifyDomainSignedEnvelope(
      envelope as unknown as Parameters<typeof verifyDomainSignedEnvelope>[0],
      'sdim.fed.v1',
      peer.manifest.payload.publicKeyPem
    );
    if (!sig.valid) {
      throw new Error(`Remote execution cryptographic signature rejected: ${sig.reason}`);
    }

    // Strict expiry + single-use nonce anti-replay guard
    const nowMs = Date.now();
    const expMs = Date.parse(payload.expiresAt);
    if (Number.isNaN(expMs) || expMs <= nowMs) {
      throw new Error('Remote execution envelope has expired.');
    }
    for (const [seenNonce, seenExp] of this.seenRemoteExecutionNonces.entries()) {
      if (seenExp <= nowMs) {
        this.seenRemoteExecutionNonces.delete(seenNonce);
      }
    }
    if (this.seenRemoteExecutionNonces.has(payload.nonce)) {
      throw new Error(`Replayed remote execution nonce "${payload.nonce}" rejected.`);
    }
    this.seenRemoteExecutionNonces.set(payload.nonce, expMs);
    if (this.seenRemoteExecutionNonces.size > 500) {
      const oldest = this.seenRemoteExecutionNonces.keys().next().value;
      if (oldest) this.seenRemoteExecutionNonces.delete(oldest);
    }

    const result = await executor(payload);

    await this.recordEvent({
      kind: 'remote_step_executed',
      severity: result.succeeded ? 'action_taken' : 'warning',
      sourceNodeId: payload.initiatorNodeId,
      summary: `Executed authenticated remote request ${payload.operationId} from ${payload.initiatorNodeId}: ${result.succeeded ? 'succeeded' : 'failed'}.`,
      affectedResources: payload.resourceKey ? [payload.resourceKey] : [],
      affectedCapabilities: [payload.capabilityId],
      autonomousActionTaken: `Verified Ed25519 peer signature + anti-replay nonce and executed via CAB/URAL/Bus.`,
      details: {
        requestId: payload.requestId,
        initiatorNodeId: payload.initiatorNodeId,
        targetSystemId: result.targetSystemId,
        leaseId: result.leaseId,
        deliveryReceiptId: result.deliveryReceiptId,
        succeeded: result.succeeded,
      },
    });

    return result;
  }
}
