import crypto from 'node:crypto';
import { formatAtlasRelayResourceKey } from '../atlas/types.js';
import type { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, type StorageAdapter } from '../storage/storage.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { TopologyCandidatePath, TopologyRelationshipGraph } from './topology-graph.js';

const PATH_STATS_NS = 'sosc_adaptive_path_stats';

export interface OperationPriorityCandidate {
  intentId: string;
  title: string;
  basePriority: number; // 1..100
  urgency: 'low' | 'normal' | 'high' | 'critical';
  deadlineMsRemaining?: number;
  dependentTaskCount?: number;
  resourceImpact?: number; // 0..1 (higher = heavier resource demand)
  safetyConstraint: 'nominal' | 'caution' | 'blocked_safety';
  authorized: boolean;
  missingPermissions?: string[];
}

export interface RankedOperationPriority {
  intentId: string;
  title: string;
  eligible: boolean;
  effectivePriorityScore: number;
  blockedReason?: string;
  factors: {
    basePriorityContribution: number;
    urgencyContribution: number;
    deadlineContribution: number;
    dependencyContribution: number;
    resourceImpactAdjustment: number;
    safetyAdjustment: number;
  };
  rationale: string;
}

/**
 * Stage 4: Dynamic multi-factor intent priority ranking.
 * Considers user priority, urgency, dependencies, deadlines, resource contention impact,
 * and safety constraints — NEVER overriding permissions or safety blocks.
 */
export function rankOperationPriorities(
  candidates: OperationPriorityCandidate[]
): {
  rankedEligible: RankedOperationPriority[];
  blocked: RankedOperationPriority[];
} {
  const urgencyWeights: Record<OperationPriorityCandidate['urgency'], number> = {
    low: 0,
    normal: 10,
    high: 22,
    critical: 35,
  };

  const results: RankedOperationPriority[] = candidates.map((c) => {
    if (!c.authorized) {
      return {
        intentId: c.intentId,
        title: c.title,
        eligible: false,
        effectivePriorityScore: -1,
        blockedReason: `Authorization failed (missing: ${(c.missingPermissions ?? ['required_scope']).join(', ')}). Priority never overrides permissions.`,
        factors: {
          basePriorityContribution: 0,
          urgencyContribution: 0,
          deadlineContribution: 0,
          dependencyContribution: 0,
          resourceImpactAdjustment: 0,
          safetyAdjustment: 0,
        },
        rationale: 'Excluded: unauthorized operation cannot be scheduled regardless of priority or urgency.',
      };
    }

    if (c.safetyConstraint === 'blocked_safety') {
      return {
        intentId: c.intentId,
        title: c.title,
        eligible: false,
        effectivePriorityScore: -1,
        blockedReason: 'Blocked by safety constraint. Priority never overrides safety.',
        factors: {
          basePriorityContribution: 0,
          urgencyContribution: 0,
          deadlineContribution: 0,
          dependencyContribution: 0,
          resourceImpactAdjustment: 0,
          safetyAdjustment: -100,
        },
        rationale: 'Excluded: active safety constraint blocks execution.',
      };
    }

    const basePriorityContribution = Math.max(1, Math.min(100, c.basePriority)) * 0.45;
    const urgencyContribution = urgencyWeights[c.urgency];
    const deadlineContribution =
      c.deadlineMsRemaining !== undefined
        ? c.deadlineMsRemaining <= 5_000
          ? 20
          : c.deadlineMsRemaining <= 30_000
            ? 12
            : c.deadlineMsRemaining <= 120_000
              ? 5
              : 0
        : 0;
    const dependencyContribution = Math.min(15, (c.dependentTaskCount ?? 0) * 4);
    const resourceImpactAdjustment = -Math.max(0, Math.min(1, c.resourceImpact ?? 0)) * 10;
    const safetyAdjustment = c.safetyConstraint === 'caution' ? -8 : 0;

    const score =
      Math.round(
        (basePriorityContribution +
          urgencyContribution +
          deadlineContribution +
          dependencyContribution +
          resourceImpactAdjustment +
          safetyAdjustment) *
          100
      ) / 100;

    return {
      intentId: c.intentId,
      title: c.title,
      eligible: true,
      effectivePriorityScore: score,
      factors: {
        basePriorityContribution: Math.round(basePriorityContribution * 100) / 100,
        urgencyContribution,
        deadlineContribution,
        dependencyContribution,
        resourceImpactAdjustment: Math.round(resourceImpactAdjustment * 100) / 100,
        safetyAdjustment,
      },
      rationale: `Dynamic score ${score} (base=${basePriorityContribution.toFixed(1)}, urgency=${urgencyContribution}, deadline=${deadlineContribution}, deps=${dependencyContribution}, resourceAdj=${resourceImpactAdjustment.toFixed(1)}, safetyAdj=${safetyAdjustment}).`,
    };
  });

  const rankedEligible = results
    .filter((r) => r.eligible)
    .sort((a, b) => b.effectivePriorityScore - a.effectivePriorityScore);
  const blocked = results.filter((r) => !r.eligible);

  return { rankedEligible, blocked };
}

export interface PathLearnedPerformance {
  pathKey: string;
  /** Strictly tagged as a learned operational estimate — never treated as verified capability or authorization */
  epistemicTag: 'learned_estimate';
  executions: number;
  successes: number;
  failures: number;
  contentionEvents: number;
  failoverEvents: number;
  emaLatencyMs: number;
  learnedReliability: number; // 0.05..0.99
  lastOutcomeAt: string;
  lastErrorCode?: string;
}

export interface PathSelectionRequest {
  actorId: string;
  sourceNodeId: string;
  targetNodeId: string;
  targetSystemId?: string;
  capabilityId?: string;
  operationId?: string;
  requiredPermissions?: string[];
  requireVerifiedCapability?: boolean;
  priority?: number;
  urgency?: 'low' | 'normal' | 'high' | 'critical';
  preferLowPower?: boolean;
  preferHighBandwidth?: boolean;
  maxHops?: number;
  resourceKey?: string;
  excludePathIds?: string[];
  excludeNodeIds?: string[];
}

export interface EvaluatedPathCandidate {
  path: TopologyCandidatePath;
  eligible: boolean;
  authorized: boolean;
  capabilityCompatible: boolean;
  resourceAvailable: boolean;
  compositeScore: number;
  rawMetricScore: number;
  rejectedReason?: string;
  learnedPerformance?: PathLearnedPerformance;
  scoreBreakdown: {
    latencyScore: number;
    bandwidthScore: number;
    reliabilityScore: number;
    powerScore: number;
    contentionScore: number;
    confidenceScore: number;
    hopPenalty: number;
    learnedAdjustment: number;
  };
  explanation: string;
}

export interface AdaptivePathSelectionResult {
  selectionId: string;
  evaluatedAt: string;
  found: boolean;
  selectedPath: EvaluatedPathCandidate | null;
  rankedEligiblePaths: EvaluatedPathCandidate[];
  rejectedPaths: EvaluatedPathCandidate[];
  failoverApplied: boolean;
  errorCode?:
    | 'MISSING_ACTOR_IDENTITY'
    | 'ACTOR_IDENTITY_DENIED'
    | 'LOCAL_SDIM_REVOKED'
    | 'NO_TOPOLOGY_PATH';
  rationale: string;
}

/**
 * Stage 5 & Stage 9: Adaptive Path Selection with Hard Authorization Boundaries & Execution Feedback Learning.
 *
 * Ranks direct and multi-hop candidate paths across latency, bandwidth, reliability, power cost,
 * URAL resource contention, topology confidence, and learned operational history — while
 * strictly rejecting unauthorized or capability-incompatible paths even when their raw metrics are highest.
 */
export class AdaptivePathSelector {
  private readonly learnedStats = new Map<string, PathLearnedPerformance>();
  private readonly storage: StorageAdapter;
  private readonly cachedSelections = new Map<string, AdaptivePathSelectionResult>();

  constructor(
    private readonly deps: {
      topology: TopologyRelationshipGraph;
      arbitrator: ResourceArbitrator;
      security: SecurityEngine;
      sdim: SdimSecurityKernel;
      saie: AdaptiveIntelligenceEngine;
      storage?: StorageAdapter;
    }
  ) {
    this.storage = deps.storage ?? new MemoryStorageAdapter();
    // Automatically invalidate cached path selections whenever topology changes or devices disappear
    this.deps.topology.onTopologyInvalidated(() => {
      this.cachedSelections.clear();
    });
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<PathLearnedPerformance>(PATH_STATS_NS);
    for (const s of saved) {
      if (s?.pathKey) {
        this.learnedStats.set(s.pathKey, { ...s, epistemicTag: 'learned_estimate' });
      }
    }
  }

  static computePathKey(nodeIds: string[]): string {
    return nodeIds.join('->');
  }

  getLearnedPerformance(nodeIds: string[]): PathLearnedPerformance | undefined {
    return this.learnedStats.get(AdaptivePathSelector.computePathKey(nodeIds));
  }

  listLearnedPerformance(): PathLearnedPerformance[] {
    return Array.from(this.learnedStats.values()).sort((a, b) => b.executions - a.executions);
  }

  /**
   * Stage 9: Feeds actual execution outcomes back into adaptive path ranking & SAIE.
   * Learned performance is explicitly separated from verified capabilities and never overrides permissions.
   */
  async recordPathOutcome(params: {
    actorId: string;
    nodeIds: string[];
    capabilityId?: string;
    resourceKey?: string;
    succeeded: boolean;
    durationMs: number;
    contentionOccurred?: boolean;
    failoverOccurred?: boolean;
    errorCode?: string;
  }): Promise<PathLearnedPerformance> {
    const pathKey = AdaptivePathSelector.computePathKey(params.nodeIds);
    const prev = this.learnedStats.get(pathKey);
    const executions = (prev?.executions ?? 0) + 1;
    const successes = (prev?.successes ?? 0) + (params.succeeded ? 1 : 0);
    const failures = (prev?.failures ?? 0) + (params.succeeded ? 0 : 1);
    const contentionEvents = (prev?.contentionEvents ?? 0) + (params.contentionOccurred ? 1 : 0);
    const failoverEvents = (prev?.failoverEvents ?? 0) + (params.failoverOccurred ? 1 : 0);

    // Bayesian-smoothed reliability + EMA latency so learning is measurable, bounded, and explainable
    const alpha = 0.35;
    const prevRel = prev?.learnedReliability ?? 0.85;
    const targetRel = params.succeeded ? 1.0 : 0.0;
    const learnedReliability = Math.max(
      0.05,
      Math.min(0.99, Math.round((prevRel * (1 - alpha) + targetRel * alpha) * 10000) / 10000)
    );
    const emaLatencyMs = prev
      ? Math.round((prev.emaLatencyMs * (1 - alpha) + Math.max(1, params.durationMs) * alpha) * 100) / 100
      : Math.max(1, params.durationMs);

    const record: PathLearnedPerformance = {
      pathKey,
      epistemicTag: 'learned_estimate',
      executions,
      successes,
      failures,
      contentionEvents,
      failoverEvents,
      emaLatencyMs,
      learnedReliability,
      lastOutcomeAt: new Date().toISOString(),
      lastErrorCode: params.succeeded ? undefined : params.errorCode,
    };

    this.learnedStats.set(pathKey, record);
    this.cachedSelections.clear();
    await this.storage.set(PATH_STATS_NS, pathKey, record);

    const targetNodeId = params.nodeIds[params.nodeIds.length - 1] ?? 'unknown';
    await this.deps.saie.recordOutcomeFeedback({
      actorId: params.actorId,
      sourceNodeId: targetNodeId,
      systemId: targetNodeId,
      capabilityId: params.capabilityId ?? 'cap.coordination.path',
      resourceKey: params.resourceKey,
      actionType: params.failoverOccurred ? 'capability_failover' : 'orchestration_step',
      succeeded: params.succeeded,
      latencyMs: Math.max(1, params.durationMs),
      contentionOccurred: params.contentionOccurred,
      errorCode: params.errorCode,
      note: `AdaptivePathSelector recorded ${params.succeeded ? 'success' : 'failure'} on path ${pathKey} (learnedReliability=${learnedReliability}).`,
    });

    return record;
  }

  /**
   * Evaluates and ranks all candidate paths between sourceNodeId and targetNodeId.
   * Enforces fail-closed authorization, capability compatibility, and explicit intermediate relay checks.
   */
  async selectBestPath(req: PathSelectionRequest): Promise<AdaptivePathSelectionResult> {
    const selectionId = `psel_${crypto.randomBytes(6).toString('hex')}`;
    const evaluatedAt = new Date().toISOString();

    // 0. Fail-closed explicit caller identity requirement (never silently default empty actorId to ORCHESTRATOR_SYSTEM_ID)
    const trimmedActorId = typeof req.actorId === 'string' ? req.actorId.trim() : '';
    if (!trimmedActorId) {
      return {
        selectionId,
        evaluatedAt,
        found: false,
        selectedPath: null,
        rankedEligiblePaths: [],
        rejectedPaths: [],
        failoverApplied: false,
        errorCode: 'MISSING_ACTOR_IDENTITY',
        rationale: 'MISSING_ACTOR_IDENTITY: AdaptivePathSelector requires an explicit non-empty actorId.',
      };
    }

    // 1. Fail-closed local SDIM check
    if (this.deps.sdim.getLifecycleState() === 'REVOKED') {
      return {
        selectionId,
        evaluatedAt,
        found: false,
        selectedPath: null,
        rankedEligiblePaths: [],
        rejectedPaths: [],
        failoverApplied: false,
        errorCode: 'LOCAL_SDIM_REVOKED',
        rationale: 'Local SDIM identity is REVOKED; all execution paths denied fail-closed.',
      };
    }

    // 1b. Resolve actual execution subject and verify active, non-revoked SecurityEngine + SDIM identity
    const resolvedSubject = this.deps.security.resolveExecutionSubject(trimmedActorId);
    const callerIdentity = this.deps.security.getIdentity(resolvedSubject);
    if (
      !callerIdentity ||
      !callerIdentity.active ||
      callerIdentity.trustLevel === 'revoked' ||
      callerIdentity.trustLevel === 'untrusted' ||
      this.deps.sdim.isNodeRevoked(trimmedActorId) ||
      this.deps.sdim.isNodeRevoked(resolvedSubject)
    ) {
      return {
        selectionId,
        evaluatedAt,
        found: false,
        selectedPath: null,
        rankedEligiblePaths: [],
        rejectedPaths: [],
        failoverApplied: false,
        errorCode: 'ACTOR_IDENTITY_DENIED',
        rationale: `ACTOR_IDENTITY_DENIED: Caller "${trimmedActorId}" (resolved subject "${resolvedSubject}") lacks an active, non-revoked security identity.`,
      };
    }

    const excludedPathSet = new Set(req.excludePathIds ?? []);
    const candidatePaths = this.deps.topology
      .findPaths(req.sourceNodeId, req.targetNodeId, {
        maxHops: req.maxHops ?? 4,
        excludeNodeIds: req.excludeNodeIds,
      })
      .filter((p) => !excludedPathSet.has(p.pathId));

    if (candidatePaths.length === 0) {
      return {
        selectionId,
        evaluatedAt,
        found: false,
        selectedPath: null,
        rankedEligiblePaths: [],
        rejectedPaths: [],
        failoverApplied: false,
        errorCode: 'NO_TOPOLOGY_PATH',
        rationale: `No active loop-free topology path exists between "${req.sourceNodeId}" and "${req.targetNodeId}".`,
      };
    }

    // 2. Check target capability compatibility & SecurityEngine authorization for the actual resolved caller
    const targetNode = this.deps.topology.getNode(req.targetNodeId);
    let capabilityCompatible = true;
    let capabilityFailureReason: string | undefined;

    if (req.capabilityId) {
      const cap = targetNode?.capabilities.find((c) => c.capabilityId === req.capabilityId);
      if (!cap || cap.state === 'unavailable') {
        capabilityCompatible = false;
        capabilityFailureReason = `Target "${req.targetNodeId}" does not offer available capability "${req.capabilityId}".`;
      } else if (req.requireVerifiedCapability && cap.state !== 'verified') {
        capabilityCompatible = false;
        capabilityFailureReason = `Target "${req.targetNodeId}" capability "${req.capabilityId}" is only "${cap.state}" (verified required).`;
      }
    }

    let endpointAuthorized = true;
    let endpointAuthReason: string | undefined;
    if (req.requiredPermissions && req.requiredPermissions.length > 0 && req.targetSystemId) {
      const auth = await this.deps.security.authorize({
        subjectSystemId: resolvedSubject,
        targetSystemId: req.targetSystemId,
        capabilityId: req.capabilityId ?? 'cap.coordination',
        operationId: req.operationId ?? 'op.coordination.route',
        requiredScopes: req.requiredPermissions,
        correlationId: selectionId,
      });
      if (!auth.allowed) {
        endpointAuthorized = false;
        endpointAuthReason = `Missing required permissions for subject "${resolvedSubject}" on "${req.targetSystemId}": ${auth.missingScopes.join(', ') || auth.reason}`;
      }
    }

    // 3. Check URAL resource fencing/contention on requested resourceKey & canonical atlas:relay:<nodeId> keys
    const contendedSet = new Set(this.deps.arbitrator.getContendedResourceKeys());
    const fencedSet = new Set(
      this.deps.arbitrator
        .listFederationOwnership()
        .filter((f) => Boolean(f.fencedLocalLeaseId && !f.fenceCleared))
        .map((f) => f.resourceKey)
    );

    // Cache live per-relay authorization checks within this single selectBestPath evaluation
    const relayLiveAuthCache = new Map<string, { allowed: boolean; reason?: string }>();
    const verifyIntermediateRelayLive = async (
      interId: string,
      relaySubjectId: string
    ): Promise<{ allowed: boolean; reason?: string }> => {
      const cacheKey = `${interId}|${relaySubjectId}`;
      const cached = relayLiveAuthCache.get(cacheKey);
      if (cached) return cached;

      if (this.deps.sdim.isNodeRevoked(interId) || this.deps.sdim.isNodeRevoked(relaySubjectId)) {
        const res = {
          allowed: false,
          reason: `Intermediate relay "${interId}" (subject="${relaySubjectId}") is revoked in SDIM.`,
        };
        relayLiveAuthCache.set(cacheKey, res);
        return res;
      }

      const relayIdentity = this.deps.security.getIdentity(relaySubjectId);
      if (!relayIdentity || !relayIdentity.active || relayIdentity.trustLevel !== 'verified') {
        const res = {
          allowed: false,
          reason: `Intermediate relay "${interId}" (subject="${relaySubjectId}") lacks an active verified SecurityEngine identity.`,
        };
        relayLiveAuthCache.set(cacheKey, res);
        return res;
      }

      const relayAuth = await this.deps.security.authorize({
        subjectSystemId: relaySubjectId,
        targetSystemId: 'sosc.atlas.relay',
        capabilityId: 'cap.atlas.relay',
        operationId: 'relay_forward',
        requiredScopes: ['relay:forward'],
        correlationId: selectionId,
      });
      const res = relayAuth.allowed
        ? { allowed: true }
        : {
            allowed: false,
            reason: `Intermediate relay "${interId}" (subject="${relaySubjectId}") lacks active live SecurityEngine grant for relay:forward (${relayAuth.reason}).`,
          };
      relayLiveAuthCache.set(cacheKey, res);
      return res;
    };

    const evaluated: EvaluatedPathCandidate[] = [];

    for (const path of candidatePaths) {
      const pathKey = AdaptivePathSelector.computePathKey(path.nodeIds);
      const learned = this.learnedStats.get(pathKey);

      // Weight adjustments by intent preferences
      const latencyWeight = req.urgency === 'critical' || req.urgency === 'high' ? 0.34 : 0.24;
      const bandwidthWeight = req.preferHighBandwidth ? 0.24 : 0.14;
      const reliabilityWeight = 0.28;
      const powerWeight = req.preferLowPower ? 0.22 : 0.10;
      const contentionWeight = 0.12;
      const confidenceWeight = 0.12;

      const effectiveLatency = learned ? (path.estimatedLatencyMs + learned.emaLatencyMs) / 2 : path.estimatedLatencyMs;
      const latencyScore = Math.max(0, Math.min(1, 1 / (1 + effectiveLatency / 60)));
      const bandwidthScore = Math.max(0, Math.min(1, Math.log10(Math.max(1, path.bottleneckBandwidthMbps) + 1) / 3.2));
      const baseReliability = path.combinedBaselineReliability;
      const effectiveReliability = learned
        ? baseReliability * 0.4 + learned.learnedReliability * 0.6
        : baseReliability;
      const reliabilityScore = Math.max(0, Math.min(1, effectiveReliability));
      const powerScore = Math.max(0, Math.min(1, 1 - path.combinedPowerCost));

      // Contention across target resourceKey and any intermediate relay resource keys
      let contentionPenalty = path.edges.reduce((sum, e) => sum + e.metrics.contentionPenalty, 0) / path.edges.length;
      let fenced = false;
      if (req.resourceKey) {
        if (fencedSet.has(req.resourceKey) || this.deps.arbitrator.isResourceFenced(req.resourceKey)) fenced = true;
        if (contendedSet.has(req.resourceKey)) contentionPenalty = Math.min(1, contentionPenalty + 0.45);
      }
      for (const interId of path.intermediateNodeIds) {
        const relayRk = formatAtlasRelayResourceKey(interId);
        if (fencedSet.has(relayRk) || this.deps.arbitrator.isResourceFenced(relayRk)) fenced = true;
        if (contendedSet.has(relayRk)) contentionPenalty = Math.min(1, contentionPenalty + 0.35);
      }
      const contentionScore = Math.max(0, Math.min(1, 1 - contentionPenalty));
      const confidenceScore = path.allEdgesDirectlyObserved ? path.minConfidence : path.minConfidence * 0.75;
      const hopPenalty = Math.max(0, (path.hopCount - 1) * 0.06);
      const learnedAdjustment = learned
        ? Math.round((learned.learnedReliability - 0.85) * 0.35 * 1000) / 1000
        : 0;

      const totalWeight =
        latencyWeight + bandwidthWeight + reliabilityWeight + powerWeight + contentionWeight + confidenceWeight;
      const rawMetricScore =
        Math.round(
          ((latencyScore * latencyWeight +
            bandwidthScore * bandwidthWeight +
            reliabilityScore * reliabilityWeight +
            powerScore * powerWeight +
            contentionScore * contentionWeight +
            confidenceScore * confidenceWeight) /
            totalWeight -
            hopPenalty) *
            10000
        ) / 10000;

      const compositeScore = Math.round((rawMetricScore + learnedAdjustment) * 10000) / 10000;

      // Hard authorization & intermediate relay permission verification
      let authorized = endpointAuthorized;
      let rejectedReason: string | undefined = endpointAuthReason;

      if (authorized && !capabilityCompatible) {
        rejectedReason = capabilityFailureReason;
      }

      if (authorized && path.intermediateNodeIds.length > 0) {
        for (const interId of path.intermediateNodeIds) {
          const interNode = this.deps.topology.getNode(interId);
          if (!interNode || interNode.discovery.status !== 'online') {
            authorized = false;
            rejectedReason = `Intermediate relay "${interId}" is unavailable (${interNode?.discovery.status ?? 'missing'}).`;
            break;
          }
          if (!interNode.intentRelay.supportsRelay) {
            authorized = false;
            rejectedReason = `Intermediate node "${interId}" does not support intent relaying.`;
            break;
          }
          if (!interNode.intentRelay.relayAuthorized) {
            authorized = false;
            rejectedReason = `Intermediate node "${interId}" lacks explicit relay authorization (connectivity never grants relay authority).`;
            break;
          }
          // Live authority check: topology relayAuthorized boolean alone is NEVER sufficient authority
          const relaySubjectId = interNode.identity.systemId?.trim() || interId;
          const liveRelayCheck = await verifyIntermediateRelayLive(interId, relaySubjectId);
          if (!liveRelayCheck.allowed) {
            authorized = false;
            rejectedReason = liveRelayCheck.reason;
            break;
          }
        }
        if (authorized) {
          const blockedEdge = path.edges.find((e) => !e.relayPermitted);
          if (blockedEdge) {
            authorized = false;
            rejectedReason = `Multi-hop edge "${blockedEdge.edgeId}" is not explicitly authorized for relay forwarding.`;
          }
        }
      }

      const resourceAvailable = !fenced;
      if (authorized && capabilityCompatible && !resourceAvailable) {
        rejectedReason = `Required resource on path "${pathKey}" is currently quarantined by a URAL hardware fence.`;
      }

      const eligible = authorized && capabilityCompatible && resourceAvailable;
      evaluated.push({
        path,
        eligible,
        authorized,
        capabilityCompatible,
        resourceAvailable,
        compositeScore,
        rawMetricScore,
        rejectedReason,
        learnedPerformance: learned,
        scoreBreakdown: {
          latencyScore: Math.round(latencyScore * 1000) / 1000,
          bandwidthScore: Math.round(bandwidthScore * 1000) / 1000,
          reliabilityScore: Math.round(reliabilityScore * 1000) / 1000,
          powerScore: Math.round(powerScore * 1000) / 1000,
          contentionScore: Math.round(contentionScore * 1000) / 1000,
          confidenceScore: Math.round(confidenceScore * 1000) / 1000,
          hopPenalty: Math.round(hopPenalty * 1000) / 1000,
          learnedAdjustment,
        },
        explanation: eligible
          ? `Path ${pathKey} (${path.hopCount} hop(s)) scored ${compositeScore} [latency=${effectiveLatency}ms, bw=${path.bottleneckBandwidthMbps}Mbps, rel=${reliabilityScore.toFixed(2)}, power=${powerScore.toFixed(2)}${learned ? `, learnedRuns=${learned.executions}` : ''}].`
          : `Rejected path ${pathKey} (rawMetricScore=${rawMetricScore}): ${rejectedReason}`,
      });
    }

    const rankedEligiblePaths = evaluated
      .filter((e) => e.eligible)
      .sort((a, b) => b.compositeScore - a.compositeScore);
    const rejectedPaths = evaluated
      .filter((e) => !e.eligible)
      .sort((a, b) => b.rawMetricScore - a.rawMetricScore);

    const selectedPath = rankedEligiblePaths[0] ?? null;
    const result: AdaptivePathSelectionResult = {
      selectionId,
      evaluatedAt,
      found: Boolean(selectedPath),
      selectedPath,
      rankedEligiblePaths,
      rejectedPaths,
      failoverApplied: Boolean(req.excludePathIds && req.excludePathIds.length > 0 && selectedPath),
      rationale: selectedPath
        ? `Selected authorized path ${selectedPath.path.nodeIds.join('->')} (score=${selectedPath.compositeScore}; ${rankedEligiblePaths.length} eligible, ${rejectedPaths.length} rejected).`
        : `No eligible authorized path found (${rejectedPaths.length} candidate path(s) rejected: ${rejectedPaths[0]?.rejectedReason ?? 'none'}).`,
    };

    const cacheKey = `${resolvedSubject}|${req.sourceNodeId}|${req.targetNodeId}|${req.capabilityId ?? ''}`;
    this.cachedSelections.set(cacheKey, result);
    return result;
  }

  /**
   * Stage 5: Controlled failover / reassessment when an active path degrades or fails.
   */
  async reassessOnPathFailure(
    req: PathSelectionRequest,
    failedPathId: string,
    failureReason: string
  ): Promise<AdaptivePathSelectionResult> {
    const nextExclude = Array.from(new Set([...(req.excludePathIds ?? []), failedPathId]));
    const next = await this.selectBestPath({
      ...req,
      excludePathIds: nextExclude,
    });
    return {
      ...next,
      failoverApplied: next.found,
      rationale: next.found
        ? `Controlled failover after "${failedPathId}" failed (${failureReason}) -> selected ${next.selectedPath!.path.nodeIds.join('->')} (score=${next.selectedPath!.compositeScore}).`
        : `Failover reassessment after "${failedPathId}" failed (${failureReason}) found no remaining authorized path: ${next.rationale}`,
    };
  }
}
