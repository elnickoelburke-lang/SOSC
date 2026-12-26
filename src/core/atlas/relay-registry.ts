import crypto from 'node:crypto';
import type { CentralApplicationBrain } from '../brain/central-brain.js';
import type { TopologyRelationshipGraph } from '../coordination/topology-graph.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import type { StorageAdapter } from '../storage/storage.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { ResourceArbitrationDecision } from '../udca/types.js';
import {
  formatAtlasRelayResourceKey,
  type ParticipatingRelayRecord,
  type RegisterParticipatingRelayInput,
  type RegisterParticipatingRelayResult,
} from './types.js';

const ATLAS_RELAYS_NS = 'sosc_atlas_relays';

function safeRelayStorageKey(nodeId: string): string {
  const hash = crypto.createHash('sha256').update(nodeId).digest('hex').slice(0, 24);
  const slug = nodeId.replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 40).replace(/^_+|_+$/g, '');
  return `relay:${slug || 'node'}_${hash}`;
}

export interface AtlasRelayRegistryDeps {
  storage: StorageAdapter;
  security: SecurityEngine;
  sdim?: SdimSecurityKernel;
  arbitrator: ResourceArbitrator;
  topology: TopologyRelationshipGraph;
  brain: CentralApplicationBrain;
  nodeIdProvider: () => string;
  isPublicProbeChecker: (nodeId: string) => boolean;
}

/**
 * Strictly separates Participating SoSC Relay Nodes (Tier 5 authorized_resource)
 * from public measurement probes and public BGP infrastructure (Tiers 1-3).
 *
 * Every participating relay MUST:
 * 1. NOT be a public measurement probe or passive infrastructure record.
 * 2. Hold a verified, active identity in SecurityEngine.
 * 3. Hold an active, revocable SecurityEngine grant for `sosc.atlas.relay` / `cap.atlas.relay` (`relay:forward`).
 * 4. Be registered as a bounded resource in URAL (`atlas:relay:<nodeId>`) and acquire live URAL leases per hop.
 * 5. Emit CAB-owned coordination receipts and obey immediate revocation propagation.
 */
export class AtlasRelayRegistry {
  private relays = new Map<string, ParticipatingRelayRecord>();

  constructor(private readonly deps: AtlasRelayRegistryDeps) {}

  async hydrate(): Promise<void> {
    const saved = await this.deps.storage.list<ParticipatingRelayRecord>(ATLAS_RELAYS_NS);
    this.relays.clear();
    for (const rec of saved) {
      if (rec?.nodeId) {
        this.relays.set(rec.nodeId, rec);
      }
    }
  }

  listRelays(includeRevoked = true): ParticipatingRelayRecord[] {
    const all = Array.from(this.relays.values());
    return includeRevoked ? all : all.filter((r) => r.status === 'active');
  }

  getRelay(nodeId: string): ParticipatingRelayRecord | undefined {
    return this.relays.get(nodeId);
  }

  async registerParticipatingRelay(
    input: RegisterParticipatingRelayInput
  ): Promise<RegisterParticipatingRelayResult> {
    const startedMs = Date.now();
    const nodeId = typeof input.nodeId === 'string' ? input.nodeId.trim() : '';
    const systemId = typeof input.systemId === 'string' ? input.systemId.trim() : '';
    const actorId = typeof input.actorId === 'string' ? input.actorId.trim() : '';
    if (!nodeId || !systemId || !actorId || !Array.isArray(input.allowedMedia) || input.allowedMedia.length === 0) {
      return {
        registered: false,
        errorCode: 'INVALID_INPUT',
        reason: 'Participating relay registration requires explicit non-empty actorId, nodeId, systemId, and at least one allowed medium.',
      };
    }

    // 1. Hard boundary: public measurement probes can NEVER become participating relays
    if (this.deps.isPublicProbeChecker(nodeId) || nodeId.startsWith('atlas:probe:')) {
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'atlas_relay',
        actorId: this.deps.security.resolveExecutionSubject(input.actorId),
        capabilityId: 'cap.atlas.relay',
        operationId: 'register_participating_relay',
        selectedSystemId: nodeId,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: Math.max(0, Date.now() - startedMs),
        summary: `Denied relay registration for "${nodeId}": public measurement probes cannot be registered as SoSC relays.`,
      });
      return {
        registered: false,
        errorCode: 'PUBLIC_PROBE_CANNOT_BE_RELAY',
        reason: `Node "${nodeId}" is a public measurement probe and is strictly prohibited from participating as an authorized SoSC relay.`,
      };
    }

    // 2. Caller governance authorization via SecurityEngine
    const callerSubject = this.deps.security.resolveExecutionSubject(input.actorId);
    const callerAuth = await this.deps.security.authorize({
      subjectSystemId: callerSubject,
      targetSystemId: 'sosc.atlas.relay',
      capabilityId: 'cap.atlas.relay',
      operationId: 'register_participating_relay',
      requiredScopes: ['relay:register'],
      correlationId: `atlas_relay_reg_${crypto.randomBytes(4).toString('hex')}`,
    });
    if (!callerAuth.allowed) {
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'atlas_relay',
        actorId: callerSubject,
        capabilityId: 'cap.atlas.relay',
        operationId: 'register_participating_relay',
        selectedSystemId: nodeId,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: Math.max(0, Date.now() - startedMs),
        summary: `PERMISSION_DENIED registering participating relay "${nodeId}": ${callerAuth.reason}`,
      });
      return {
        registered: false,
        errorCode: 'PERMISSION_DENIED',
        reason: `Caller authorization denied: ${callerAuth.reason}`,
      };
    }

    // 3. Relay identity MUST exist, be active, and be trustLevel='verified'
    const identity = this.deps.security.getIdentity(systemId);
    if (!identity || !identity.active || identity.trustLevel !== 'verified') {
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'atlas_relay',
        actorId: callerSubject,
        capabilityId: 'cap.atlas.relay',
        operationId: 'register_participating_relay',
        selectedSystemId: systemId,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: Math.max(0, Date.now() - startedMs),
        summary: `Denied relay registration for "${nodeId}": subject "${systemId}" lacks a verified active SecurityEngine identity.`,
      });
      return {
        registered: false,
        errorCode: 'IDENTITY_NOT_VERIFIED',
        reason: `Relay subject "${systemId}" must have an active, verified SecurityEngine identity before relay participation.`,
      };
    }

    // 4. Relay subject itself MUST hold an explicit, revocable SecurityEngine grant for relay:forward
    const relayAuth = await this.deps.security.authorize({
      subjectSystemId: systemId,
      targetSystemId: 'sosc.atlas.relay',
      capabilityId: 'cap.atlas.relay',
      operationId: 'relay_forward',
      requiredScopes: ['relay:forward'],
      correlationId: `atlas_relay_verify_${crypto.randomBytes(4).toString('hex')}`,
    });
    if (!relayAuth.allowed || !relayAuth.matchedGrantId) {
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'atlas_relay',
        actorId: systemId,
        capabilityId: 'cap.atlas.relay',
        operationId: 'relay_forward',
        selectedSystemId: nodeId,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: Math.max(0, Date.now() - startedMs),
        summary: `Denied relay registration for "${nodeId}": subject "${systemId}" lacks active SecurityEngine grant for relay:forward.`,
      });
      return {
        registered: false,
        errorCode: 'PERMISSION_DENIED',
        reason: `Relay subject "${systemId}" lacks an active SecurityEngine grant for relay:forward (${relayAuth.reason}).`,
      };
    }

    // 5. Register bounded URAL resource for this participating relay using canonical helper
    const maxConcurrentRelays = Math.max(1, Math.min(64, Math.round(input.maxConcurrentRelays ?? 4)));
    const maxBandwidthMbps = Math.max(1, Math.min(100_000, Math.round(input.maxBandwidthMbps ?? 100)));
    const uralResourceKey = formatAtlasRelayResourceKey(nodeId);
    if (!this.deps.arbitrator.getResource(uralResourceKey)) {
      await this.deps.arbitrator.registerResource({
        resourceKey: uralResourceKey,
        ownerNodeId: this.deps.nodeIdProvider(),
        ownerSystemId: systemId,
        resourceClass: 'custom',
        displayName: `Atlas Participating Relay (${input.displayName})`,
        accessPolicy: maxConcurrentRelays > 1 ? 'shared' : 'serialized',
        capacity: maxConcurrentRelays,
        discoveredBy: 'explicit_registration',
        metadata: {
          atlasRelayNodeId: nodeId,
          systemId,
          maxBandwidthMbps,
          allowedMedia: input.allowedMedia.join(','),
        },
      });
    }

    const now = new Date().toISOString();
    const record: ParticipatingRelayRecord = {
      relayId: `relay_${crypto.randomBytes(6).toString('hex')}`,
      nodeId,
      systemId,
      displayName: input.displayName.trim() || nodeId,
      epistemicTier: 'authorized_resource',
      status: 'active',
      sdimVerified: true,
      securityGrantId: relayAuth.matchedGrantId,
      uralResourceKey,
      allowedMedia: Array.from(new Set(input.allowedMedia)),
      supportedProtocols: Array.from(new Set(input.supportedProtocols ?? [])),
      maxConcurrentRelays,
      maxBandwidthMbps,
      supportsStoreAndForward: Boolean(input.supportsStoreAndForward),
      geo: input.geo,
      asn: input.asn,
      authorizedBy: input.actorId,
      authorizedAt: now,
      updatedAt: now,
    };

    this.relays.set(nodeId, record);
    await this.deps.storage.set(ATLAS_RELAYS_NS, safeRelayStorageKey(nodeId), record);

    // Mirror explicit relay authorization into TopologyRelationshipGraph if node is registered there
    const topoNode = this.deps.topology.getNode(nodeId);
    if (topoNode && topoNode.intentRelay.supportsRelay) {
      this.deps.topology.grantRelayAuthorization({
        nodeId,
        grantId: relayAuth.matchedGrantId,
        authorizedBy: input.actorId,
        permitOnConnectedEdges: true,
      });
    }

    await this.deps.brain.recordExternalCoordinationReceipt({
      sourcePath: 'atlas_relay',
      actorId: callerSubject,
      capabilityId: 'cap.atlas.relay',
      operationId: 'register_participating_relay',
      selectedSystemId: nodeId,
      succeeded: true,
      terminalOutcome: 'verified_success',
      authorizationChecked: true,
      durationMs: Math.max(0, Date.now() - startedMs),
      summary: `Registered verified participating SoSC relay "${nodeId}" (system=${systemId}, grant=${relayAuth.matchedGrantId}, ural=${uralResourceKey}).`,
    });

    return {
      registered: true,
      relay: record,
      reason: `Participating relay "${nodeId}" verified and registered under SecurityEngine grant ${relayAuth.matchedGrantId} and URAL resource ${uralResourceKey}.`,
    };
  }

  /**
   * Live eligibility check combining ParticipatingRelayRecord + live SecurityEngine identity & grant verification.
   * Public probes, revoked relays, or relays whose SecurityEngine grant was revoked always return eligible=false.
   */
  async verifyRelayEligibility(nodeId: string): Promise<{
    eligible: boolean;
    relay?: ParticipatingRelayRecord;
    reason: string;
  }> {
    if (this.deps.isPublicProbeChecker(nodeId) || nodeId.startsWith('atlas:probe:')) {
      return {
        eligible: false,
        reason: `Node "${nodeId}" is a public measurement probe and is never eligible as a relay.`,
      };
    }

    const relay = this.relays.get(nodeId);
    if (!relay) {
      return {
        eligible: false,
        reason: `Node "${nodeId}" is not registered in the Participating SoSC Relay Registry.`,
      };
    }

    if (relay.status !== 'active') {
      return {
        eligible: false,
        relay,
        reason: `Participating relay "${nodeId}" is ${relay.status}${relay.revocationReason ? ` (${relay.revocationReason})` : ''}.`,
      };
    }

    if (
      this.deps.sdim &&
      (this.deps.sdim.isNodeRevoked(nodeId) || this.deps.sdim.isNodeRevoked(relay.systemId))
    ) {
      return {
        eligible: false,
        relay,
        reason: `Participating relay "${nodeId}" (system="${relay.systemId}") is revoked in SDIM.`,
      };
    }

    const liveAuth = await this.deps.security.authorize({
      subjectSystemId: relay.systemId,
      targetSystemId: 'sosc.atlas.relay',
      capabilityId: 'cap.atlas.relay',
      operationId: 'relay_forward',
      requiredScopes: ['relay:forward'],
      correlationId: `atlas_relay_elig_${crypto.randomBytes(4).toString('hex')}`,
    });
    if (!liveAuth.allowed) {
      return {
        eligible: false,
        relay,
        reason: `Live SecurityEngine verification denied relay "${nodeId}": ${liveAuth.reason}`,
      };
    }

    return {
      eligible: true,
      relay,
      reason: `Participating relay "${nodeId}" verified active under grant ${liveAuth.matchedGrantId ?? relay.securityGrantId}.`,
    };
  }

  /**
   * Inseparable SecurityEngine + URAL gate for using a participating relay hop.
   */
  async acquireRelayLeaseForHop(params: {
    relayNodeId: string;
    requesterActorId: string;
    correlationId: string;
    priority?: number;
    ttlSeconds?: number;
    purpose: string;
  }): Promise<{
    authorized: boolean;
    leased: boolean;
    leaseDecision?: ResourceArbitrationDecision;
    relay?: ParticipatingRelayRecord;
    reason: string;
  }> {
    const startedMs = Date.now();
    const trimmedRequester = typeof params.requesterActorId === 'string' ? params.requesterActorId.trim() : '';
    if (!trimmedRequester) {
      return {
        authorized: false,
        leased: false,
        reason: 'MISSING_ACTOR_IDENTITY: Relay hop lease acquisition requires an explicit non-empty requesterActorId.',
      };
    }
    const eligibility = await this.verifyRelayEligibility(params.relayNodeId);
    if (!eligibility.eligible || !eligibility.relay) {
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'atlas_relay',
        actorId: this.deps.security.resolveExecutionSubject(params.requesterActorId),
        capabilityId: 'cap.atlas.relay',
        operationId: 'acquire_relay_hop_lease',
        selectedSystemId: params.relayNodeId,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: Math.max(0, Date.now() - startedMs),
        summary: `Denied relay hop lease for "${params.relayNodeId}": ${eligibility.reason}`,
      });
      return {
        authorized: false,
        leased: false,
        relay: eligibility.relay,
        reason: eligibility.reason,
      };
    }

    const relay = eligibility.relay;
    const leaseDecision = await this.deps.arbitrator.requestLease({
      resourceKey: relay.uralResourceKey,
      ownerSystemId: relay.systemId,
      requesterSystemId: this.deps.security.resolveExecutionSubject(params.requesterActorId),
      holderNodeId: this.deps.nodeIdProvider(),
      mode: relay.maxConcurrentRelays > 1 ? 'shared' : 'exclusive',
      priority: Math.max(1, Math.min(100, Math.round(params.priority ?? 60))),
      ttlSeconds: Math.max(5, Math.min(300, Math.round(params.ttlSeconds ?? 30))),
      purpose: params.purpose,
    });

    await this.deps.brain.recordExternalCoordinationReceipt({
      sourcePath: 'atlas_relay',
      actorId: this.deps.security.resolveExecutionSubject(params.requesterActorId),
      capabilityId: 'cap.atlas.relay',
      operationId: 'acquire_relay_hop_lease',
      selectedSystemId: relay.nodeId,
      leaseId: leaseDecision.lease?.leaseId,
      succeeded: leaseDecision.granted,
      terminalOutcome: leaseDecision.granted ? 'verified_success' : 'denied',
      authorizationChecked: true,
      durationMs: Math.max(0, Date.now() - startedMs),
      summary: leaseDecision.granted
        ? `Authorized and acquired URAL relay lease ${leaseDecision.lease?.leaseId} on "${relay.nodeId}".`
        : `Authorized relay "${relay.nodeId}" denied by URAL arbitration: ${leaseDecision.reason}`,
    });

    return {
      authorized: true,
      leased: leaseDecision.granted,
      leaseDecision,
      relay,
      reason: leaseDecision.granted
        ? `Acquired URAL lease ${leaseDecision.lease?.leaseId} on participating relay "${relay.nodeId}".`
        : `URAL arbitration denied lease on "${relay.nodeId}": ${leaseDecision.reason}`,
    };
  }

  /**
   * Revokes a participating relay by nodeId or systemId, reclaims URAL leases,
   * and strips topology relay authorization without erasing Tier 1-3 public Atlas knowledge.
   */
  async revokeParticipatingRelay(
    targetNodeOrSystemId: string,
    actorId: string,
    reason: string
  ): Promise<ParticipatingRelayRecord[]> {
    const matched: ParticipatingRelayRecord[] = [];
    const now = new Date().toISOString();

    for (const relay of this.relays.values()) {
      if (relay.nodeId === targetNodeOrSystemId || relay.systemId === targetNodeOrSystemId) {
        if (relay.status !== 'revoked') {
          const updated: ParticipatingRelayRecord = {
            ...relay,
            status: 'revoked',
            epistemicTier: 'verified_capability',
            revokedAt: now,
            revocationReason: reason,
            updatedAt: now,
          };
          this.relays.set(relay.nodeId, updated);
          await this.deps.storage.set(ATLAS_RELAYS_NS, safeRelayStorageKey(relay.nodeId), updated);
          matched.push(updated);

          await this.deps.arbitrator.revokeActorAccess(
            relay.systemId,
            `Atlas participating relay "${relay.nodeId}" revoked: ${reason}`
          );
          await this.deps.arbitrator.revokeActorAccess(
            relay.nodeId,
            `Atlas participating relay "${relay.nodeId}" revoked: ${reason}`
          );
          // Reclaim any active leases held ON this revoked relay's URAL resource immediately
          for (const lease of this.deps.arbitrator.listLeases(false)) {
            if (lease.resourceKey === relay.uralResourceKey) {
              await this.deps.arbitrator.releaseLeaseWithPromotion(lease.leaseId, {
                actorSystemId: actorId,
                operatorOverride: true,
              });
            }
          }
          this.deps.topology.revokeRelayAuthorization(relay.nodeId, reason);

          await this.deps.security.recordAudit({
            category: 'permission_revocation',
            actorId,
            targetSystemId: relay.systemId,
            action: 'atlas_relay_revoked',
            outcome: 'allowed',
            details: {
              relayId: relay.relayId,
              nodeId: relay.nodeId,
              uralResourceKey: relay.uralResourceKey,
              reason,
            },
          });

          await this.deps.brain.recordExternalCoordinationReceipt({
            sourcePath: 'atlas_relay',
            actorId: this.deps.security.resolveExecutionSubject(actorId),
            capabilityId: 'cap.atlas.relay',
            operationId: 'revoke_participating_relay',
            selectedSystemId: relay.nodeId,
            succeeded: true,
            terminalOutcome: 'verified_success',
            authorizationChecked: true,
            durationMs: 0,
            summary: `Revoked participating relay "${relay.nodeId}" and reclaimed URAL resource "${relay.uralResourceKey}": ${reason}`,
          });
        }
      }
    }

    return matched;
  }
}
