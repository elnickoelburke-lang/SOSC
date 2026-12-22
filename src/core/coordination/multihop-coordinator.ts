import crypto from 'node:crypto';
import type { SecurityEngine } from '../security/engine.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { DtnStoreAndForwardQueue, LindaTupleSpace } from '../udca/distributed-extensions.js';
import type { AdaptivePathSelector, EvaluatedPathCandidate } from './path-selector.js';
import type { TopologyRelationshipGraph } from './topology-graph.js';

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
  /** Optional hop transport executor hook (defaults to verified local/in-process delivery simulation for unit/integration harnesses or real adapter hook) */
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
  status: 'acknowledged' | 'failed' | 'queued_dtn' | 'blocked_unauthorized';
  ackId?: string;
  durationMs: number;
  detail: string;
}

export interface MultiHopCoordinationResult {
  operationId: string;
  correlationId: string;
  succeeded: boolean;
  status: 'delivered' | 'queued_store_and_forward' | 'failed_no_authorized_path' | 'failed_hop_delivery';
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
 * Stage 8: Multi-Hop Pit-Stop Coordinator.
 *
 * Coordinates authorised end-to-end operations across one or more intermediate relay nodes:
 * - Strict loop prevention and hop limits (via TopologyRelationshipGraph.findPaths)
 * - Explicit capability, availability, and relay authorization verification at EVERY intermediate hop
 *   (relay NEVER inherits originator authority; connectivity alone NEVER permits relay)
 * - Live URAL lease acquisition & release on each intermediate relay resource
 * - Preserved operationId, correlationId, per-hop delivery ACKs, and tuple-space progress traces
 * - Automatic safe replanning onto alternate authorized routes if an intermediate fails
 * - Optional DTN store-and-forward fallback when explicitly permitted and supported
 */
export class MultiHopPitStopCoordinator {
  constructor(
    private readonly deps: {
      topology: TopologyRelationshipGraph;
      pathSelector: AdaptivePathSelector;
      arbitrator: ResourceArbitrator;
      security: SecurityEngine;
      tupleSpace?: LindaTupleSpace;
      dtnQueue?: DtnStoreAndForwardQueue;
    }
  ) {}

  async coordinateMultiHopOperation(
    req: MultiHopDeliveryRequest
  ): Promise<MultiHopCoordinationResult> {
    const operationId = req.operationId ?? `mhop_${crypto.randomBytes(6).toString('hex')}`;
    const correlationId = req.correlationId ?? `corr_${crypto.randomBytes(6).toString('hex')}`;
    const priority = Math.max(1, Math.min(100, Math.round(req.priority ?? 60)));
    const maxHops = Math.max(1, Math.min(6, req.maxHops ?? 4));
    const maxReplanAttempts = 3;

    const excludePathIds: string[] = [];
    const replanHistory: MultiHopCoordinationResult['replanHistory'] = [];
    const allRejectedReasons = new Set<string>();

    let attempt = 0;
    let currentSelection = await this.deps.pathSelector.selectBestPath({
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
    });

    for (const rej of currentSelection.rejectedPaths) {
      if (rej.rejectedReason) allRejectedReasons.add(rej.rejectedReason);
    }

    while (attempt <= maxReplanAttempts) {
      if (!currentSelection.found || !currentSelection.selectedPath) {
        // Optional DTN Store-and-Forward fallback when explicitly allowed and source supports DTN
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
                  actorId: req.actorId,
                  capabilityId: req.capabilityId,
                  operationKey: req.operationKey,
                  payload: req.payload,
                }),
                'utf8'
              ),
              ttlSeconds: 3600,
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
              summary: `No live authorized path available; queued DTN store-and-forward bundle "${bundle.bundleId}" for "${req.targetNodeId}".`,
            };
          }
        }

        await this.deps.security.recordAudit({
          category: 'orchestration',
          actorId: req.actorId,
          targetSystemId: req.targetSystemId ?? req.targetNodeId,
          action: 'multihop_no_authorized_path',
          outcome: 'denied',
          details: {
            operationId,
            correlationId,
            sourceNodeId: req.sourceNodeId,
            targetNodeId: req.targetNodeId,
            rejectedReasons: Array.from(allRejectedReasons),
          },
        });

        return {
          operationId,
          correlationId,
          succeeded: false,
          status: 'failed_no_authorized_path',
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
          actorId: req.actorId,
          targetSystemId: req.targetSystemId ?? req.targetNodeId,
          action: 'multihop_operation_delivered',
          outcome: 'allowed',
          details: {
            operationId,
            correlationId,
            path: candidate.path.nodeIds,
            hopCount: candidate.path.hopCount,
            replanAttempts: replanHistory.length,
            deliveryAckSha256,
          },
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
          summary: `Delivered operation "${operationId}" end-to-end across ${candidate.path.hopCount} hop(s): ${candidate.path.nodeIds.join(' -> ')}${replanHistory.length > 0 ? ` (after ${replanHistory.length} safe replan(s))` : ''}.`,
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
        return {
          operationId,
          correlationId,
          succeeded: false,
          status: 'failed_hop_delivery',
          selectedPathNodeIds: [...candidate.path.nodeIds],
          hopRecords: attemptOutcome.hopRecords,
          replanAttempts: replanHistory.length,
          replanHistory,
          rejectedCandidateReasons: Array.from(allRejectedReasons),
          summary: `Multi-hop delivery failed on "${candidate.path.nodeIds.join('->')}" (${failureReason}) and no remaining authorized alternate path succeeded.`,
        };
      }
    }

    return {
      operationId,
      correlationId,
      succeeded: false,
      status: 'failed_hop_delivery',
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
    const acquiredRelayLeases: Array<{ leaseId: string; actor: string }> = [];
    let currentPayload: Record<string, unknown> = { ...params.req.payload };
    let contentionOccurred = false;

    try {
      // 1. Acquire URAL leases on every intermediate relay BEFORE forwarding & double-check live relay authorization
      for (const interId of path.intermediateNodeIds) {
        const interNode = this.deps.topology.getNode(interId);
        if (!interNode || interNode.discovery.status !== 'online' || !interNode.intentRelay.relayAuthorized) {
          return {
            succeeded: false,
            hopRecords,
            currentPayload,
            totalDurationMs: Math.max(1, Date.now() - startedMs),
            contentionOccurred: false,
            failureReason: `Intermediate relay "${interId}" failed live authorization or availability check immediately before forwarding.`,
            errorCode: 'RELAY_NOT_AUTHORIZED',
          };
        }

        const relayKey = `relay:${interId}`;
        const leaseActor = `multihop:${params.operationId}:${params.req.actorId}`;
        const leaseDecision = await this.deps.arbitrator.requestLease({
          resourceKey: relayKey,
          ownerSystemId: interId,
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

        acquiredRelayLeases.push({ leaseId: leaseDecision.lease.leaseId, actor: leaseActor });
      }

      // 2. Forward hop-by-hop with delivery acknowledgement and optional transport/format metadata
      for (let i = 0; i < path.edges.length; i++) {
        const hopStart = Date.now();
        const fromNodeId = path.nodeIds[i]!;
        const toNodeId = path.nodeIds[i + 1]!;
        const edge = path.edges[i]!;
        const relayLeaseId = i > 0 ? acquiredRelayLeases[i - 1]?.leaseId : undefined;

        const toNode = this.deps.topology.getNode(toNodeId);
        const isIntermediate = i < path.edges.length - 1;
        if (!toNode || toNode.discovery.status !== 'online') {
          const detail = `Hop ${i + 1} target "${toNodeId}" is unavailable.`;
          hopRecords.push({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            intermediateAuthorized: !isIntermediate,
            relayLeaseId,
            status: 'failed',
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

        if (isIntermediate && (!toNode.intentRelay.relayAuthorized || !edge.relayPermitted)) {
          const detail = `Intermediate hop "${toNodeId}" lacks explicit relay authorization.`;
          hopRecords.push({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            intermediateAuthorized: false,
            relayLeaseId,
            status: 'blocked_unauthorized',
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

        let delivered = true;
        let ackId = `ack_${params.operationId}_h${i}_${crypto.randomBytes(3).toString('hex')}`;
        let hopError: string | undefined;

        if (params.req.hopExecutor) {
          const execRes = await params.req.hopExecutor({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            operationId: params.operationId,
            correlationId: params.correlationId,
            payload: currentPayload,
          });
          delivered = execRes.delivered;
          if (execRes.ackId) ackId = execRes.ackId;
          if (execRes.transformedPayload) currentPayload = execRes.transformedPayload;
          hopError = execRes.error;
        } else if (isIntermediate && toNode.intentRelay.supportsFormatTranslation) {
          currentPayload = {
            ...currentPayload,
            _relayedVia: [
              ...(Array.isArray(currentPayload._relayedVia) ? currentPayload._relayedVia : []),
              { nodeId: toNodeId, transport: edge.transportKind, translated: true },
            ],
          };
        }

        const hopDurationMs = Math.max(1, Date.now() - hopStart);
        if (!delivered) {
          hopRecords.push({
            hopIndex: i,
            fromNodeId,
            toNodeId,
            transportKind: edge.transportKind,
            intermediateAuthorized: true,
            relayLeaseId,
            status: 'failed',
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
          status: 'acknowledged',
          ackId,
          durationMs: hopDurationMs,
          detail: `Hop ${i + 1} (${fromNodeId} -> ${toNodeId} via ${edge.transportKind}) acknowledged [${ackId}].`,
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
              transportKind: edge.transportKind,
            },
            params.req.actorId,
            180,
            {
              ownerId: params.req.actorId,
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
        await this.deps.arbitrator.releaseLeaseWithPromotion(lease.leaseId, {
          actorSystemId: lease.actor,
        });
      }
    }
  }
}
