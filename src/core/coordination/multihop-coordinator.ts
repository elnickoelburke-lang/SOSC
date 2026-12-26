import crypto from 'node:crypto';
import { formatAtlasRelayResourceKey } from '../atlas/types.js';
import type { CentralApplicationBrain } from '../brain/central-brain.js';
import type { UiaTerminalOutcome } from '../brain/uia-contracts.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { DtnStoreAndForwardQueue, LindaTupleSpace } from '../udca/distributed-extensions.js';
import type { AdaptivePathSelector, EvaluatedPathCandidate } from './path-selector.js';
import type { TopologyRelationshipGraph } from './topology-graph.js';

export type MultiHopHopExecutionMode =
  | 'verified_transport'
  | 'injected_test_executor'
  | 'unavailable';

export interface MultiHopDeliveryRequest {
  operationId?: string;
  correlationId?: string;
  actorId: string;
  sourceNodeId: string;
  targetNodeId: string;
  targetSystemId?: string;
  capabilityId?: string;
  operationKey?: string;
  requiredPermissions?: string[];
  requireVerifiedCapability?: boolean;
  payload: Record<string, unknown>;
  priority?: number;
  urgency?: 'low' | 'normal' | 'high' | 'critical';
  maxHops?: number;
  allowStoreAndForward?: boolean;
  /** Explicit test-only hop executor hook (tagged executionMode='injected_test_executor'). Omitting it fails closed (no implicit simulated delivery). */
  hopExecutor?: (ctx: {
    hopIndex: number;
    fromNodeId: string;
    toNodeId: string;
    transportKind: string;
    operationId: string;
    correlationId: string;
    payload: Record<string, unknown>;
  }) => Promise<{ delivered: boolean; ackId?: string; transformedPayload?: Record<string, unknown>; error?: string }>;
}

export interface MultiHopStepRecord {
  hopIndex: number;
  fromNodeId: string;
  toNodeId: string;
  transportKind: string;
  intermediateAuthorized: boolean;
  relayLeaseId?: string;
  executionMode: MultiHopHopExecutionMode;
  status: 'acknowledged' | 'failed' | 'queued_dtn' | 'blocked_unauthorized';
  ackId?: string;
  errorCode?: string;
  durationMs: number;
  detail: string;
}

export interface MultiHopCoordinationResult {
  operationId: string;
  correlationId: string;
  succeeded: boolean;
  status: 'delivered' | 'queued_store_and_forward' | 'failed_no_authorized_path' | 'failed_hop_delivery';
  errorCode?: string;
  selectedPathNodeIds: string[];
  hopRecords: MultiHopStepRecord[];
  replanAttempts: number;
  replanHistory: Array<{
    failedPathId: string;
    reason: string;
    nextPathNodeIds: string[] | null;
  }>;
  dtnBundleId?: string;
  deliveryAckSha256?: string;
  finalPayload?: Record<string, unknown>;
  rejectedCandidateReasons: string[];
  summary: string;
}

/**
 * Stage 8 + Phase 2 Authority Unification: Multi-Hop Pit-Stop Coordinator.
 *
 * Coordinates authorised end-to-end operations across one or more intermediate relay nodes:
 * - Explicit non-empty actorId required fail-closed (resolved via SecurityEngine.resolveExecutionSubject)
 * - Strict loop prevention and hop limits (via TopologyRelationshipGraph.findPaths)
 * - Live caller grant, relay:forward grant, SDIM non-revoked, and canonical URAL `atlas:relay:<nodeId>`
 *   active non-fenced lease verification immediately before EVERY hop (TOCTOU defense)
 * - Fail-closed when no explicit transport executor is provided (zero implicit simulated delivery)
 * - Correlated CAB `multihop_relay` authority receipts on terminal outcomes
 * - Automatic safe replanning onto alternate authorized routes if an intermediate fails
 * - Optional DTN store-and-forward fallback when explicitly permitted and caller identity is valid
 */
export class MultiHopPitStopCoordinator {
  constructor(
    private readonly deps: {
      topology: TopologyRelationshipGraph;
      pathSelector: AdaptivePathSelector;
      arbitrator: ResourceArbitrator;
      security: SecurityEngine;
      sdim: SdimSecurityKernel;
      brain?: CentralApplicationBrain;
      tupleSpace?: LindaTupleSpace;
      dtnQueue?: DtnStoreAndForwardQueue;
    }
  ) {}

  private async recordCabAuthorityReceipt(params: {
    actorId: string;
    capabilityId?: string;
    operationId: string;
    correlationId: string;
    targetSystemId: string;
    priority: number;
    leaseId?: string;
    succeeded: boolean;
    terminalOutcome: UiaTerminalOutcome;
    durationMs: number;
    summary: string;
  }): Promise<void> {
    if (!this.deps.brain) return;
    await this.deps.brain.recordExternalCoordinationReceipt({
      sourcePath: 'multihop_relay',
      actorId: params.actorId,
      capabilityId: params.capabilityId ?? 'cap.coordination.multihop',
      operationId: params.operationId,
      selectedSystemId: params.targetSystemId,
      priority: params.priority,
      correlationId: params.correlationId,
      leaseId: params.leaseId,
      succeeded: params.succeeded,
      terminalOutcome: params.terminalOutcome,
      authorizationChecked: true,
      durationMs: params.durationMs,
      summary: params.summary,
    });
  }

  private async verifyLiveCallerAuthorization(params: {
    actorId: string;
    resolvedSubject: string;
    targetSystemId?: string;
    capabilityId?: string;
    operationKey?: string;
    requiredPermissions?: string[];
    correlationId: string;
  }): Promise<{ allowed: boolean; errorCode?: string; reason?: string }> {
    if (this.deps.sdim.getLifecycleState() === 'REVOKED') {
      return {
        allowed: false,
        errorCode: 'LOCAL_SDIM_REVOKED',
        reason: 'Local SDIM identity is REVOKED; multi-hop forwarding aborted fail-closed.',
      };
    }

    const identity = this.deps.security.getIdentity(params.resolvedSubject);
    if (
      !identity ||
      !identity.active ||
      identity.trustLevel === 'revoked' ||
      identity.trustLevel === 'untrusted' ||
      this.deps.sdim.isNodeRevoked(params.actorId) ||
      this.deps.sdim.isNodeRevoked(params.resolvedSubject)
    ) {
      return {
        allowed: false,
        errorCode: 'ACTOR_IDENTITY_DENIED',
        reason: `Caller "${params.actorId}" (subject="${params.resolvedSubject}") is no longer active or has been revoked.`,
      };
    }

    if (params.requiredPermissions && params.requiredPermissions.length > 0 && params.targetSystemId) {
      const auth = await this.deps.security.authorize({
        subjectSystemId: params.resolvedSubject,
        targetSystemId: params.targetSystemId,
        capabilityId: params.capabilityId ?? 'cap.coordination',
        operationId: params.operationKey ?? 'op.coordination.route',
        requiredScopes: params.requiredPermissions,
        correlationId: params.correlationId,
      });
      if (!auth.allowed) {
        return {
          allowed: false,
          errorCode: 'CALLER_PERMISSION_DENIED',
          reason: `Caller "${params.resolvedSubject}" failed live authorization on "${params.targetSystemId}": ${auth.reason}`,
        };
      }
    }

    return { allowed: true };
  }

  private async verifyLiveRelayAuthorization(params: {
    relayNodeId: string;
    correlationId: string;
  }): Promise<{ allowed: boolean; relaySubjectId: string; errorCode?: string; reason?: string }> {
    const interNode = this.deps.topology.getNode(params.relayNodeId);
    const relaySubjectId = interNode?.identity.systemId?.trim() || params.relayNodeId;
    if (!interNode || interNode.discovery.status !== 'online') {
      return {
        allowed: false,
        relaySubjectId,
        errorCode: 'HOP_NODE_UNAVAILABLE',
        reason: `Intermediate relay "${params.relayNodeId}" is unavailable (${interNode?.discovery.status ?? 'missing'}).`,
      };
    }
    if (!interNode.intentRelay.supportsRelay || !interNode.intentRelay.relayAuthorized) {
      return {
        allowed: false,
        relaySubjectId,
        errorCode: 'RELAY_NOT_AUTHORIZED',
        reason: `Intermediate relay "${params.relayNodeId}" lacks topology relay eligibility.`,
      };
    }
    if (this.deps.sdim.isNodeRevoked(params.relayNodeId) || this.deps.sdim.isNodeRevoked(relaySubjectId)) {
      return {
        allowed: false,
        relaySubjectId,
        errorCode: 'RELAY_REVOKED',
        reason: `Intermediate relay "${params.relayNodeId}" (subject="${relaySubjectId}") is revoked in SDIM.`,
      };
    }
    const relayIdentity = this.deps.security.getIdentity(relaySubjectId);
    if (!relayIdentity || !relayIdentity.active || relayIdentity.trustLevel !== 'verified') {
      return {
        allowed: false,
        relaySubjectId,
        errorCode: 'RELAY_NOT_AUTHORIZED',
        reason: `Intermediate relay "${params.relayNodeId}" (subject="${relaySubjectId}") lacks an active verified SecurityEngine identity.`,
      };
    }
    const relayAuth = await this.deps.security.authorize({
      subjectSystemId: relaySubjectId,
      targetSystemId: 'sosc.atlas.relay',
      capabilityId: 'cap.atlas.relay',
      operationId: 'relay_forward',
      requiredScopes: ['relay:forward'],
      correlationId: params.correlationId,
    });
    if (!relayAuth.allowed) {
      return {
        allowed: false,
        relaySubjectId,
        errorCode: 'RELAY_NOT_AUTHORIZED',
        reason: `Intermediate relay "${params.relayNodeId}" (subject="${relaySubjectId}") failed live SecurityEngine relay:forward authorization (${relayAuth.reason}).`,
      };
    }
    return { allowed: true, relaySubjectId };
  }

  async coordinateMultiHopOperation(
    req: MultiHopDeliveryRequest
  ): Promise<MultiHopCoordinationResult> {
    const startedMs = Date.now();
    const operationId = req.operationId ?? `mhop_${crypto.randomBytes(6).toString('hex')}`;
    const correlationId = req.correlationId ?? `corr_${crypto.randomBytes(6).toString('hex')}`;
    const priority = Math.max(1, Math.min(100, Math.round(req.priority ?? 60)));
    const maxHops = Math.max(1, Math.min(6, req.maxHops ?? 4));
    const maxReplanAttempts = 3;

    // 0. Fail-closed explicit caller identity check BEFORE path selection or DTN queuing
    const trimmedActorId = typeof req.actorId === 'string' ? req.actorId.trim() : '';
    if (!trimmedActorId) {
      const summary = 'MISSING_ACTOR_IDENTITY: Multi-hop coordination requires an explicit non-empty actorId.';
      await this.deps.security.recordAudit({
        category: 'orchestration',
        actorId: 'missing_actor_identity',
        targetSystemId: req.targetSystemId ?? req.targetNodeId,
        action: 'multihop_missing_actor_identity',
        outcome: 'denied',
        correlationId,
        details: { operationId, sourceNodeId: req.sourceNodeId, targetNodeId: req.targetNodeId },
      });
      await this.recordCabAuthorityReceipt({
        actorId: 'missing_actor_identity',
        capabilityId: req.capabilityId,
        operationId,
        correlationId,
        targetSystemId: req.targetSystemId ?? req.targetNodeId,
        priority,
        succeeded: false,
        terminalOutcome: 'denied',
        durationMs: Math.max(0, Date.now() - startedMs),
        summary,
      });
      return {
        operationId,
        correlationId,
        succeeded: false,
        status: 'failed_no_authorized_path',
        errorCode: 'MISSING_ACTOR_IDENTITY',
        selectedPathNodeIds: [],
        hopRecords: [],
        replanAttempts: 0,
        replanHistory: [],
        rejectedCandidateReasons: [summary],
        summary,
      };
    }

    const resolvedCallerSubject = this.deps.security.resolveExecutionSubject(trimmedActorId);
    const callerCheck = await this.verifyLiveCallerAuthorization({
      actorId: trimmedActorId,
      resolvedSubject: resolvedCallerSubject,
      targetSystemId: req.targetSystemId,
      capabilityId: req.capabilityId,
      operationKey: req.operationKey,
      requiredPermissions: req.requiredPermissions,
      correlationId,
    });
    if (!callerCheck.allowed) {
      const summary = callerCheck.reason ?? 'Caller failed live security identity or permission verification.';
      await this.deps.security.recordAudit({
        category: 'orchestration',
        actorId: resolvedCallerSubject,
        targetSystemId: req.targetSystemId ?? req.targetNodeId,
        action: 'multihop_caller_denied',
        outcome: 'denied',
        correlationId,
        details: {
          operationId,
          rawActorId: trimmedActorId,
          errorCode: callerCheck.errorCode,
          reason: summary,
        },
      });
      await this.recordCabAuthorityReceipt({
        actorId: resolvedCallerSubject,
        capabilityId: req.capabilityId,
        operationId,
        correlationId,
        targetSystemId: req.targetSystemId ?? req.targetNodeId,
        priority,
        succeeded: false,
        terminalOutcome: 'denied',
        durationMs: Math.max(0, Date.now() - startedMs),
        summary,
      });
      return {
        operationId,
        correlationId,
        succeeded: false,
        status: 'failed_no_authorized_path',
        errorCode: callerCheck.errorCode ?? 'ACTOR_IDENTITY_DENIED',
        selectedPathNodeIds: [],
        hopRecords: [],
        replanAttempts: 0,
        replanHistory: [],
        rejectedCandidateReasons: [summary],
        summary,
      };
    }

    const excludePathIds: string[] = [];
    const replanHistory: MultiHopCoordinationResult['replanHistory'] = [];
    const allRejectedReasons = new Set<string>();

    let attempt = 0;
    let currentSelection = await this.deps.pathSelector.selectBestPath({
      actorId: trimmedActorId,
      sourceNodeId: req.sourceNodeId,
      targetNodeId: req.targetNodeId,
      targetSystemId: req.targetSystemId,
      capabilityId: req.capabilityId,
      operationId: req.operationKey,
      requiredPermissions: req.requiredPermissions,
      requireVerifiedCapability: req.requireVerifiedCapability,
      priority,
      urgency: req.urgency,
      maxHops,
    });

    for (const rej of currentSelection.rejectedPaths) {
      if (rej.rejectedReason) allRejectedReasons.add(rej.rejectedReason);
    }

    while (attempt <= maxReplanAttempts) {
      if (!currentSelection.found || !currentSelection.selectedPath) {
        // Optional DTN Store-and-Forward fallback when explicitly allowed and caller is authorized
        if (req.allowStoreAndForward && this.deps.dtnQueue) {
          const sourceNode = this.deps.topology.getNode(req.sourceNodeId);
          if (sourceNode?.intentRelay.supportsStoreAndForward) {
            const bundle = await this.deps.dtnQueue.enqueue({
              sourceEid: `sosc://${req.sourceNodeId}`,
              destinationEid: `sosc://${req.targetNodeId}`,
              payload: Buffer.from(
                JSON.stringify({
                  operationId,
                  correlationId,
                  actorId: trimmedActorId,
                  resolvedSubject: resolvedCallerSubject,
                  capabilityId: req.capabilityId,
                  operationKey: req.operationKey,
                  payload: req.payload,
                }),
                'utf8'
              ),
              ttlSeconds: 3600,
            });
            const summary = `No live authorized path available; queued DTN store-and-forward bundle "${bundle.bundleId}" for "${req.targetNodeId}".`;
            await this.recordCabAuthorityReceipt({
              actorId: resolvedCallerSubject,
              capabilityId: req.capabilityId,
              operationId,
              correlationId,
              targetSystemId: req.targetSystemId ?? req.targetNodeId,
              priority,
              succeeded: false,
              terminalOutcome: 'executed_unverified',
              durationMs: Math.max(0, Date.now() - startedMs),
              summary,
            });
            return {
              operationId,
              correlationId,
              succeeded: false,
              status: 'queued_store_and_forward',
              selectedPathNodeIds: [],
              hopRecords: [],
              replanAttempts: replanHistory.length,
              replanHistory,
              dtnBundleId: bundle.bundleId,
              rejectedCandidateReasons: Array.from(allRejectedReasons),
              summary,
            };
          }
        }

        await this.deps.security.recordAudit({
          category: 'orchestration',
          actorId: resolvedCallerSubject,
          targetSystemId: req.targetSystemId ?? req.targetNodeId,
          action: 'multihop_no_authorized_path',
          outcome: 'denied',
          correlationId,
          details: {
            operationId,
            correlationId,
            sourceNodeId: req.sourceNodeId,
            targetNodeId: req.targetNodeId,
            rejectedReasons: Array.from(allRejectedReasons),
          },
        });
        await this.recordCabAuthorityReceipt({
          actorId: resolvedCallerSubject,
          capabilityId: req.capabilityId,
          operationId,
          correlationId,
          targetSystemId: req.targetSystemId ?? req.targetNodeId,
          priority,
          succeeded: false,
          terminalOutcome: 'denied',
          durationMs: Math.max(0, Date.now() - startedMs),
          summary: currentSelection.rationale,
        });

        return {
          operationId,
          correlationId,
          succeeded: false,
          status: 'failed_no_authorized_path',
          errorCode: currentSelection.errorCode ?? 'NO_AUTHORIZED_PATH',
          selectedPathNodeIds: [],
          hopRecords: [],
          replanAttempts: replanHistory.length,
          replanHistory,
          rejectedCandidateReasons: Array.from(allRejectedReasons),
          summary: currentSelection.rationale,
        };
      }

      const candidate: EvaluatedPathCandidate = currentSelection.selectedPath;
      const attemptOutcome = await this.executeSingleCandidatePath({
        operationId,
        correlationId,
        req,
        trimmedActorId,
        resolvedCallerSubject,
        candidate,
        priority,
      });

      await this.deps.pathSelector.recordPathOutcome({
        actorId: req.actorId,
        nodeIds: candidate.path.nodeIds,
        capabilityId: req.capabilityId,
        succeeded: attemptOutcome.succeeded,
        durationMs: attemptOutcome.totalDurationMs,
        contentionOccurred: attemptOutcome.contentionOccurred,
        failoverOccurred: replanHistory.length > 0,
        errorCode: attemptOutcome.errorCode,
      });

      if (attemptOutcome.succeeded) {
        const deliveryAckSha256 = crypto
          .createHash('sha256')
          .update(
            JSON.stringify({
              operationId,
              correlationId,
              path: candidate.path.nodeIds,
              acks: attemptOutcome.hopRecords.map((h) => h.ackId),
            })
          )
          .digest('hex');

        if (this.deps.tupleSpace) {
          await this.deps.tupleSpace.out(
            'completion_events',
            {
              operationId,
              status: 'delivered',
              path: candidate.path.nodeIds.join('->'),
              hopCount: candidate.path.hopCount,
              deliveryAckSha256,
            },
            req.actorId,
            300,
            {
              ownerId: req.actorId,
              correlationId,
              idempotencyKey: `mhop_done:${operationId}`,
            }
          );
        }

        await this.deps.security.recordAudit({
          category: 'orchestration',
          actorId: resolvedCallerSubject,
          targetSystemId: req.targetSystemId ?? req.targetNodeId,
          action: 'multihop_operation_delivered',
          outcome: 'allowed',
          correlationId,
          details: {
            operationId,
            correlationId,
            path: candidate.path.nodeIds,
            hopCount: candidate.path.hopCount,
            replanAttempts: replanHistory.length,
            deliveryAckSha256,
            executionModes: Array.from(new Set(attemptOutcome.hopRecords.map((h) => h.executionMode))),
          },
        });

        const summary = `Delivered operation "${operationId}" end-to-end across ${candidate.path.hopCount} hop(s): ${candidate.path.nodeIds.join(' -> ')}${replanHistory.length > 0 ? ` (after ${replanHistory.length} safe replan(s))` : ''}.`;
        await this.recordCabAuthorityReceipt({
          actorId: resolvedCallerSubject,
          capabilityId: req.capabilityId,
          operationId,
          correlationId,
          targetSystemId: req.targetSystemId ?? req.targetNodeId,
          priority,
          leaseId: attemptOutcome.hopRecords.find((h) => h.relayLeaseId)?.relayLeaseId,
          succeeded: true,
          terminalOutcome: 'verified_success',
          durationMs: Math.max(0, Date.now() - startedMs),
          summary,
        });

        return {
          operationId,
          correlationId,
          succeeded: true,
          status: 'delivered',
          selectedPathNodeIds: [...candidate.path.nodeIds],
          hopRecords: attemptOutcome.hopRecords,
          replanAttempts: replanHistory.length,
          replanHistory,
          deliveryAckSha256,
          finalPayload: attemptOutcome.currentPayload,
          rejectedCandidateReasons: Array.from(allRejectedReasons),
          summary,
        };
      }

      // Attempt failed mid-path: safely replan around the failed path
      excludePathIds.push(candidate.path.pathId);
      const failureReason = attemptOutcome.failureReason ?? 'Intermediate hop delivery failed.';
      const nextSelection = await this.deps.pathSelector.reassessOnPathFailure(
        {
          actorId: req.actorId,
          sourceNodeId: req.sourceNodeId,
          targetNodeId: req.targetNodeId,
          targetSystemId: req.targetSystemId,
          capabilityId: req.capabilityId,
          operationId: req.operationKey,
          requiredPermissions: req.requiredPermissions,
          requireVerifiedCapability: req.requireVerifiedCapability,
          priority,
          urgency: req.urgency,
          maxHops,
          excludePathIds,
        },
        candidate.path.pathId,
        failureReason
      );

      for (const rej of nextSelection.rejectedPaths) {
        if (rej.rejectedReason) allRejectedReasons.add(rej.rejectedReason);
      }

      replanHistory.push({
        failedPathId: candidate.path.pathId,
        reason: failureReason,
        nextPathNodeIds: nextSelection.selectedPath ? [...nextSelection.selectedPath.path.nodeIds] : null,
      });

      currentSelection = nextSelection;
      attempt++;
      if (!currentSelection.found || attempt > maxReplanAttempts) {
        const summary = `Multi-hop delivery failed on "${candidate.path.nodeIds.join('->')}" (${failureReason}) and no remaining authorized alternate path succeeded.`;
        await this.recordCabAuthorityReceipt({
          actorId: resolvedCallerSubject,
          capabilityId: req.capabilityId,
          operationId,
          correlationId,
          targetSystemId: req.targetSystemId ?? req.targetNodeId,
          priority,
          succeeded: false,
          terminalOutcome: attemptOutcome.errorCode?.includes('AUTHORIZED') || attemptOutcome.errorCode?.includes('REVOKED') || attemptOutcome.errorCode?.includes('DENIED') ? 'denied' : 'failed',
          durationMs: Math.max(0, Date.now() - startedMs),
          summary,
        });
        return {
          operationId,
          correlationId,
          succeeded: false,
          status: 'failed_hop_delivery',
          errorCode: attemptOutcome.errorCode,
          selectedPathNodeIds: [...candidate.path.nodeIds],
          hopRecords: attemptOutcome.hopRecords,
          replanAttempts: replanHistory.length,
          replanHistory,
          rejectedCandidateReasons: Array.from(allRejectedReasons),
          summary,
        };
      }
    }

    return {
      operationId,
      correlationId,
      succeeded: false,
      status: 'failed_hop_delivery',
      errorCode: 'REPLAN_LIMIT_EXCEEDED',
      selectedPathNodeIds: [],
      hopRecords: [],
      replanAttempts: replanHistory.length,
      replanHistory,
      rejectedCandidateReasons: Array.from(allRejectedReasons),
      summary: 'Multi-hop delivery exhausted replanning limit.',
    };
  }

  private async executeSingleCandidatePath(params: {
    operationId: string;
    correlationId: string;
    req: MultiHopDeliveryRequest;
    trimmedActorId: string;
    resolvedCallerSubject: string;
    candidate: EvaluatedPathCandidate;
    priority: number;
  }): Promise<{
    succeeded: boolean;
    hopRecords: MultiHopStepRecord[];
    currentPayload: Record<string, unknown>;
    totalDurationMs: number;
    contentionOccurred: boolean;
    failureReason?: string;
    errorCode?: string;
  }> {
    const startedMs = Date.now();
    const { path } = params.candidate;
    const hopRecords: MultiHopStepRecord[] = [];
    const acquiredRelayLeases: Array<{
      nodeId: string;
      relayKey: string;
      leaseId: string;
      actor: string;
    }> = [];
    const leaseByRelayNode = new Map<string, { relayKey: string; leaseId: string }>();
    let currentPayload: Record<string, unknown> = { ...params.req.payload };
    let contentionOccurred = false;

    try {
      // 1. Live relay authorization + canonical `atlas:relay:<nodeId>` URAL lease acquisition BEFORE forwarding
      for (const interId of path.intermediateNodeIds) {
        const liveRelay = await this.verifyLiveRelayAuthorization({
          relayNodeId: interId,
          correlationId: params.correlationId,
        });
        if (!liveRelay.allowed) {
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred: false,
            failureReason: liveRelay.reason,
            errorCode: liveRelay.errorCode ?? 'RELAY_NOT_AUTHORIZED',
          };
        }

        const relayKey = formatAtlasRelayResourceKey(interId);
        if (this.deps.arbitrator.isResourceFenced(relayKey)) {
          contentionOccurred = true;
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred: true,
            failureReason: `Canonical URAL relay resource "${relayKey}" is hardware-fenced; forwarding denied fail-closed.`,
            errorCode: 'RELAY_RESOURCE_FENCED',
          };
        }

        const leaseActor = params.resolvedCallerSubject;
        const leaseDecision = await this.deps.arbitrator.requestLease({
          resourceKey: relayKey,
          ownerSystemId: liveRelay.relaySubjectId,
          requesterSystemId: leaseActor,
          holderNodeId: interId,
          mode: 'shared',
          priority: params.priority,
          ttlSeconds: 30,
          purpose: `Authorized pit-stop relay for ${params.operationId}`,
          allowPreemption: params.priority >= 85,
          queueIfBusy: false,
        });

        if (!leaseDecision.granted || !leaseDecision.lease) {
          contentionOccurred = true;
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred: true,
            failureReason: `URAL denied relay lease on "${relayKey}": ${leaseDecision.reason}`,
            errorCode: 'RELAY_RESOURCE_CONTENTION',
          };
        }

        const leaseEntry = {
          nodeId: interId,
          relayKey,
          leaseId: leaseDecision.lease.leaseId,
          actor: leaseActor,
        };
        acquiredRelayLeases.push(leaseEntry);
        leaseByRelayNode.set(interId, { relayKey, leaseId: leaseEntry.leaseId });
      }

      // 2. Forward hop-by-hop with live TOCTOU revalidation immediately before EVERY hop
      for (let i = 0; i < path.edges.length; i++) {
        const hopStart = Date.now();
        const fromNodeId = path.nodeIds[i]!;
        const toNodeId = path.nodeIds[i + 1]!;
        const edge = path.edges[i]!;
        const isFromIntermediate = i > 0;
        const isToIntermediate = i < path.edges.length - 1;
        const activeRelayNodeId = isToIntermediate ? toNodeId : isFromIntermediate ? fromNodeId : undefined;
        const relayLeaseInfo = activeRelayNodeId ? leaseByRelayNode.get(activeRelayNodeId) : undefined;
        const relayLeaseId = relayLeaseInfo?.leaseId;

        // 2a. Pre-forward TOCTOU revalidation of caller identity, SDIM revocation, and required permissions
        const preForwardCaller = await this.verifyLiveCallerAuthorization({
          actorId: params.trimmedActorId,
          resolvedSubject: params.resolvedCallerSubject,
          targetSystemId: params.req.targetSystemId,
          capabilityId: params.req.capabilityId,
          operationKey: params.req.operationKey,
          requiredPermissions: params.req.requiredPermissions,
          correlationId: params.correlationId,
        });
        if (!preForwardCaller.allowed) {
          const detail = preForwardCaller.reason ?? 'Caller failed pre-forward live authorization check.';
          hopRecords.push({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            intermediateAuthorized: false,
            relayLeaseId,
            executionMode: params.req.hopExecutor ? 'injected_test_executor' : 'unavailable',
            status: 'blocked_unauthorized',
            errorCode: preForwardCaller.errorCode ?? 'CALLER_PERMISSION_DENIED',
            durationMs: Math.max(1, Date.now() - hopStart),
            detail,
          });
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred,
            failureReason: detail,
            errorCode: preForwardCaller.errorCode ?? 'CALLER_PERMISSION_DENIED',
          };
        }

        // 2b. Verify destination node availability
        const toNode = this.deps.topology.getNode(toNodeId);
        if (!toNode || toNode.discovery.status !== 'online') {
          const detail = `Hop ${i + 1} target "${toNodeId}" is unavailable.`;
          hopRecords.push({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            intermediateAuthorized: !isToIntermediate,
            relayLeaseId,
            executionMode: params.req.hopExecutor ? 'injected_test_executor' : 'unavailable',
            status: 'failed',
            errorCode: 'HOP_NODE_UNAVAILABLE',
            durationMs: Math.max(1, Date.now() - hopStart),
            detail,
          });
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred,
            failureReason: detail,
            errorCode: 'HOP_NODE_UNAVAILABLE',
          };
        }

        // 2c. Pre-forward TOCTOU revalidation of EVERY intermediate relay touched by this hop:
        // live relay:forward grant + SDIM non-revoked + active URAL lease + non-fenced canonical key + edge.relayPermitted
        const relaysToVerify: string[] = [];
        if (isFromIntermediate) relaysToVerify.push(fromNodeId);
        if (isToIntermediate) relaysToVerify.push(toNodeId);

        if (relaysToVerify.length > 0 && !edge.relayPermitted) {
          const detail = `Multi-hop edge "${edge.edgeId}" is not explicitly permitted for relay forwarding.`;
          hopRecords.push({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            intermediateAuthorized: false,
            relayLeaseId,
            executionMode: params.req.hopExecutor ? 'injected_test_executor' : 'unavailable',
            status: 'blocked_unauthorized',
            errorCode: 'RELAY_NOT_AUTHORIZED',
            durationMs: Math.max(1, Date.now() - hopStart),
            detail,
          });
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred,
            failureReason: detail,
            errorCode: 'RELAY_NOT_AUTHORIZED',
          };
        }

        for (const rNodeId of relaysToVerify) {
          const liveRelay = await this.verifyLiveRelayAuthorization({
            relayNodeId: rNodeId,
            correlationId: params.correlationId,
          });
          if (!liveRelay.allowed) {
            const detail = liveRelay.reason ?? `Intermediate relay "${rNodeId}" failed pre-forward authorization.`;
            hopRecords.push({
              hopIndex: i,
              fromNodeId,
              toNodeId,
              transportKind: edge.transportKind,
              intermediateAuthorized: false,
              relayLeaseId: leaseByRelayNode.get(rNodeId)?.leaseId,
              executionMode: params.req.hopExecutor ? 'injected_test_executor' : 'unavailable',
              status: 'blocked_unauthorized',
              errorCode: liveRelay.errorCode ?? 'RELAY_NOT_AUTHORIZED',
              durationMs: Math.max(1, Date.now() - hopStart),
              detail,
            });
            return {
              succeeded: false,
              hopRecords,
              currentPayload,
              totalDurationMs: Math.max(1, Date.now() - startedMs),
              contentionOccurred,
              failureReason: detail,
              errorCode: liveRelay.errorCode ?? 'RELAY_NOT_AUTHORIZED',
            };
          }

          const rLease = leaseByRelayNode.get(rNodeId);
          const canonicalKey = rLease?.relayKey ?? formatAtlasRelayResourceKey(rNodeId);
          if (this.deps.arbitrator.isResourceFenced(canonicalKey)) {
            const detail = `Canonical URAL relay resource "${canonicalKey}" became fenced before hop ${i + 1}; forwarding aborted fail-closed.`;
            hopRecords.push({
              hopIndex: i,
              fromNodeId,
              toNodeId,
              transportKind: edge.transportKind,
              intermediateAuthorized: false,
              relayLeaseId: rLease?.leaseId,
              executionMode: params.req.hopExecutor ? 'injected_test_executor' : 'unavailable',
              status: 'blocked_unauthorized',
              errorCode: 'RELAY_RESOURCE_FENCED',
              durationMs: Math.max(1, Date.now() - hopStart),
              detail,
            });
            return {
              succeeded: false,
              hopRecords,
              currentPayload,
              totalDurationMs: Math.max(1, Date.now() - startedMs),
              contentionOccurred: true,
              failureReason: detail,
              errorCode: 'RELAY_RESOURCE_FENCED',
            };
          }

          if (!rLease || !this.deps.arbitrator.isLeaseActive(rLease.leaseId)) {
            const detail = `URAL lease "${rLease?.leaseId ?? 'missing'}" on "${canonicalKey}" is no longer active immediately before hop ${i + 1}; forwarding aborted fail-closed.`;
            hopRecords.push({
              hopIndex: i,
              fromNodeId,
              toNodeId,
              transportKind: edge.transportKind,
              intermediateAuthorized: false,
              relayLeaseId: rLease?.leaseId,
              executionMode: params.req.hopExecutor ? 'injected_test_executor' : 'unavailable',
              status: 'blocked_unauthorized',
              errorCode: 'RELAY_LEASE_INACTIVE',
              durationMs: Math.max(1, Date.now() - hopStart),
              detail,
            });
            return {
              succeeded: false,
              hopRecords,
              currentPayload,
              totalDurationMs: Math.max(1, Date.now() - startedMs),
              contentionOccurred: true,
              failureReason: detail,
              errorCode: 'RELAY_LEASE_INACTIVE',
            };
          }
        }

        // 2d. Fail closed when no explicit transport executor is supplied (zero implicit simulated delivery or fabricated ACK)
        if (!params.req.hopExecutor) {
          const detail = `HOP_TRANSPORT_UNAVAILABLE: No verified transport adapter or explicit test hopExecutor was provided for hop ${i + 1} (${fromNodeId} -> ${toNodeId}); implicit simulated delivery is disabled.`;
          hopRecords.push({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            intermediateAuthorized: true,
            relayLeaseId,
            executionMode: 'unavailable',
            status: 'failed',
            errorCode: 'HOP_TRANSPORT_UNAVAILABLE',
            durationMs: Math.max(1, Date.now() - hopStart),
            detail,
          });
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred,
            failureReason: detail,
            errorCode: 'HOP_TRANSPORT_UNAVAILABLE',
          };
        }

        const execRes = await params.req.hopExecutor({
          hopIndex: i,
          fromNodeId,
          toNodeId,
          transportKind: edge.transportKind,
          operationId: params.operationId,
          correlationId: params.correlationId,
          payload: currentPayload,
        });
        const delivered = execRes.delivered === true;
        const ackId = delivered
          ? execRes.ackId?.trim() || `test_ack_${params.operationId}_h${i}_${crypto.randomBytes(3).toString('hex')}`
          : undefined;
        if (execRes.transformedPayload) currentPayload = execRes.transformedPayload;
        const hopError = execRes.error;

        const hopDurationMs = Math.max(1, Date.now() - hopStart);
        if (!delivered) {
          hopRecords.push({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            intermediateAuthorized: true,
            relayLeaseId,
            executionMode: 'injected_test_executor',
            status: 'failed',
            errorCode: 'HOP_DELIVERY_FAILED',
            durationMs: hopDurationMs,
            detail: hopError ?? `Hop ${i + 1} (${fromNodeId} -> ${toNodeId}) delivery failed.`,
          });
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred,
            failureReason: hopError ?? `Hop ${i + 1} (${fromNodeId} -> ${toNodeId}) delivery failed.`,
            errorCode: 'HOP_DELIVERY_FAILED',
          };
        }

        hopRecords.push({
          hopIndex: i,
          fromNodeId,
          toNodeId,
          transportKind: edge.transportKind,
          intermediateAuthorized: true,
          relayLeaseId,
          executionMode: 'injected_test_executor',
          status: 'acknowledged',
          ackId,
          durationMs: hopDurationMs,
          detail: `Hop ${i + 1} (${fromNodeId} -> ${toNodeId} via ${edge.transportKind}, mode=injected_test_executor) acknowledged [${ackId}].`,
        });

        if (this.deps.tupleSpace) {
          await this.deps.tupleSpace.out(
            'intermediate_results',
            {
              operationId: params.operationId,
              hopIndex: i,
              fromNodeId,
              toNodeId,
              ackId,
              executionMode: 'injected_test_executor',
              transportKind: edge.transportKind,
            },
            params.trimmedActorId,
            180,
            {
              ownerId: params.trimmedActorId,
              correlationId: params.correlationId,
              idempotencyKey: `mhop:${params.operationId}:h${i}`,
            }
          );
        }
      }

      return {
        succeeded: true,
        hopRecords,
        currentPayload,
        totalDurationMs: Math.max(1, Date.now() - startedMs),
        contentionOccurred,
      };
    } finally {
      for (const lease of acquiredRelayLeases) {
        if (this.deps.arbitrator.isLeaseActive(lease.leaseId)) {
          await this.deps.arbitrator.releaseLeaseWithPromotion(lease.leaseId, {
            actorSystemId: lease.actor,
          });
        }
      }
    }
  }
}
