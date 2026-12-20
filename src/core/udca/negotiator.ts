import crypto from 'node:crypto';
import { CommunicationBus } from '../messaging/bus.js';
import { PresentationEncoding, TransportProtocol } from '../messaging/types.js';
import { CapabilityRegistry } from '../registry/registry.js';
import { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { checkUSICVersionCompatibility } from '../usic/schema.js';
import {
  CapabilityNegotiationRequest,
  CapabilityNegotiationResult,
  GracefulDegradationEntry,
} from './types.js';

const NEGOTIATION_NS = 'udca_negotiations';

function parseSemVer(v: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(v.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemVerDesc(a: string, b: string): number {
  const pa = parseSemVer(a);
  const pb = parseSemVer(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pb[i] - pa[i];
  }
  return 0;
}

/**
 * Deterministic SemVer version negotiation supporting backward-compatible
 * minor/patch upgrades within the same major version while rejecting breaking majors.
 */
export function negotiateProtocolVersion(
  localSupported: string[],
  remoteSupported: string[]
): { compatible: boolean; negotiatedVersion: string | null; reason: string } {
  const sortedLocal = [...localSupported].filter((v) => parseSemVer(v) !== null).sort(compareSemVerDesc);
  const sortedRemote = [...remoteSupported].filter((v) => parseSemVer(v) !== null).sort(compareSemVerDesc);

  for (const lv of sortedLocal) {
    const lp = parseSemVer(lv)!;
    for (const rv of sortedRemote) {
      const rp = parseSemVer(rv)!;
      if (lp[0] === rp[0]) {
        const chosen = compareSemVerDesc(lv, rv) >= 0 ? lv : rv;
        return {
          compatible: true,
          negotiatedVersion: chosen,
          reason: `Negotiated backward-compatible v${chosen} (local=${lv}, remote=${rv}).`,
        };
      }
    }
  }

  return {
    compatible: false,
    negotiatedVersion: null,
    reason: `No compatible major protocol version between local [${localSupported.join(', ')}] and remote [${remoteSupported.join(', ')}].`,
  };
}

/**
 * UDCA Capability Negotiation & Graceful Degradation Engine.
 * Negotiates compatible contract versions, OSI transports, Layer 6 encodings,
 * trust posture, and required vs. optional capabilities without assuming
 * uniform hardware, OS, or vendor implementations.
 */
export class CapabilityNegotiator {
  private readonly registry: CapabilityRegistry;
  private readonly bus: CommunicationBus;
  private readonly security: SecurityEngine;
  private readonly storage: StorageAdapter;
  private history: CapabilityNegotiationResult[] = [];

  constructor(
    registry: CapabilityRegistry,
    bus: CommunicationBus,
    security: SecurityEngine,
    storage?: StorageAdapter
  ) {
    this.registry = registry;
    this.bus = bus;
    this.security = security;
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<CapabilityNegotiationResult>(NEGOTIATION_NS);
    this.history = saved.sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 100);
  }

  listNegotiations(limit = 50): CapabilityNegotiationResult[] {
    return this.history.slice(0, limit);
  }

  async negotiate(request: CapabilityNegotiationRequest): Promise<CapabilityNegotiationResult> {
    const initiator = this.registry.getSystem(request.initiatorSystemId);
    const initiatorSecIdentity = initiator ? null : this.security.getIdentity(request.initiatorSystemId);
    const target = this.registry.getSystem(request.targetSystemId);

    if (!initiator && !initiatorSecIdentity) {
      throw new Error(`Initiator system "${request.initiatorSystemId}" is not registered.`);
    }
    const resolvedInitiatorId = initiator?.systemId ?? request.initiatorSystemId;
    if (!target) {
      throw new Error(`Target system "${request.targetSystemId}" is not registered.`);
    }

    // 1. Contract & Protocol Version Negotiation
    const initiatorVersions = request.supportedContractVersions?.length
      ? request.supportedContractVersions
      : [initiator?.contract.contractVersion ?? '1.0.0'];
    const targetVersions = [target.contract.contractVersion];
    const verCheck = negotiateProtocolVersion(initiatorVersions, targetVersions);
    const usicCompat = checkUSICVersionCompatibility(target.contract.contractVersion);
    const versionCompatible = verCheck.compatible && usicCompat.compatible;

    // 2. Active OSI Transport & Presentation Encoding Negotiation
    const activeBusProtocols = new Set(
      this.bus
        .getLiveTransportCatalog()
        .filter((t) => t.status === 'active_bus_transport')
        .map((t) => t.protocol)
    );
    const preferredTransports: TransportProtocol[] = request.preferredTransports?.length
      ? request.preferredTransports
      : ['tcp', 'websocket', 'http', 'rest', 'udp', 'in_process_bus'];

    const targetDeclared = new Set<string>(target.contract.supportedProtocols);
    // Pick highest-preference transport that is active on the bus (preferring target-declared first)
    const selectedTransport: TransportProtocol | null =
      preferredTransports.find((p) => activeBusProtocols.has(p) && targetDeclared.has(p)) ??
      preferredTransports.find((p) => activeBusProtocols.has(p)) ??
      null;

    const preferredEncodings: PresentationEncoding[] = request.preferredEncodings?.length
      ? request.preferredEncodings
      : ['gzip+json', 'json'];
    const selectedEncoding: PresentationEncoding | null =
      preferredEncodings.find((e) => e === 'gzip+json' || e === 'json') ?? 'json';

    // 3. Trust Evaluation
    const initiatorIdentity = this.security.getIdentity(resolvedInitiatorId);
    const targetIdentity = this.security.getIdentity(target.systemId);
    const initiatorTrust = initiatorIdentity?.trustLevel ?? 'untrusted';
    const targetTrust = targetIdentity?.trustLevel ?? 'untrusted';
    const trustedForCoordination =
      initiatorTrust !== 'revoked' &&
      targetTrust !== 'revoked' &&
      targetTrust !== 'untrusted';

    // 4. Capability Matching & Graceful Degradation Analysis
    const targetCaps = new Map(
      this.registry
        .listCapabilities()
        .filter((c) => c.systemId === target.systemId)
        .map((c) => [c.capability.capabilityId, c])
    );

    const matchedRequired: Array<{
      capabilityId: string;
      verificationStatus: string;
      executionValidated: boolean;
      authorized: boolean;
    }> = [];
    const missingRequired: string[] = [];
    const unverifiedRequired: string[] = [];

    const activeGrants = this.security.listGrants().filter((g) => g.status === 'active');

    const hasAuthorization = (capabilityId: string, requiredPermissions: string[]): boolean => {
      if (requiredPermissions.length === 0) return true;
      return activeGrants.some(
        (g) =>
          g.subjectSystemId === resolvedInitiatorId &&
          g.targetSystemId === target.systemId &&
          g.capabilityId === capabilityId &&
          requiredPermissions.every((scope) => g.scopes.includes(scope))
      );
    };

    for (const capId of request.requiredCapabilities) {
      const rec = targetCaps.get(capId);
      if (!rec || rec.verificationStatus === 'UNAVAILABLE') {
        missingRequired.push(capId);
      } else {
        const executionValidated = rec.verificationStatus === 'VERIFIED';
        const authorized = hasAuthorization(capId, rec.capability.requiredPermissions);
        if (!executionValidated) {
          unverifiedRequired.push(capId);
        }
        matchedRequired.push({
          capabilityId: capId,
          verificationStatus: rec.verificationStatus,
          executionValidated,
          authorized,
        });
      }
    }

    const matchedOptional: Array<{
      capabilityId: string;
      verificationStatus: string;
      executionValidated: boolean;
      authorized: boolean;
    }> = [];
    const degradedOptional: GracefulDegradationEntry[] = [];

    for (const optId of request.optionalCapabilities ?? []) {
      const rec = targetCaps.get(optId);
      if (!rec) {
        degradedOptional.push({
          capabilityId: optId,
          reason: 'not_advertised',
          fallbackAction: `Proceed without "${optId}"; target system "${target.systemId}" does not advertise this optional interface.`,
        });
      } else if (rec.verificationStatus === 'UNAVAILABLE') {
        degradedOptional.push({
          capabilityId: optId,
          reason: 'capability_unavailable',
          fallbackAction: `Degrade gracefully: skip "${optId}" while capability is UNAVAILABLE.`,
        });
      } else {
        matchedOptional.push({
          capabilityId: optId,
          verificationStatus: rec.verificationStatus,
          executionValidated: rec.verificationStatus === 'VERIFIED',
          authorized: hasAuthorization(optId, rec.capability.requiredPermissions),
        });
      }
    }

    const strictVerificationBlocked =
      Boolean(request.requireVerifiedCapabilities) && unverifiedRequired.length > 0;

    let status: CapabilityNegotiationResult['status'];
    let summary: string;

    if (
      !versionCompatible ||
      !selectedTransport ||
      !trustedForCoordination ||
      missingRequired.length > 0 ||
      strictVerificationBlocked
    ) {
      status = 'incompatible';
      const reasons: string[] = [];
      if (!versionCompatible) reasons.push(verCheck.reason);
      if (!selectedTransport) reasons.push('No mutually active OSI transport available.');
      if (!trustedForCoordination) {
        reasons.push(`Trust check blocked coordination (initiator=${initiatorTrust}, target=${targetTrust}).`);
      }
      if (missingRequired.length > 0) {
        reasons.push(`Missing required capabilities: ${missingRequired.join(', ')}.`);
      }
      if (strictVerificationBlocked) {
        reasons.push(
          `Strict verification required: advertised capabilities not yet execution-verified (${unverifiedRequired.join(', ')}).`
        );
      }
      summary = reasons.join(' ');
    } else if (degradedOptional.length > 0) {
      status = 'negotiated_degraded';
      summary = `Negotiated v${verCheck.negotiatedVersion} over ${selectedTransport} (${selectedEncoding}) with ${matchedRequired.length} required capability(ies) (${unverifiedRequired.length} unverified) and ${degradedOptional.length} optional capability(ies) gracefully degraded.`;
    } else if (unverifiedRequired.length > 0) {
      status = 'negotiated_provisional';
      summary = `Provisional compatibility v${verCheck.negotiatedVersion} over ${selectedTransport} (${selectedEncoding}): ${unverifiedRequired.length} required capability(ies) advertised but not yet execution-verified.`;
    } else {
      status = 'negotiated_verified';
      summary = `Verified compatibility v${verCheck.negotiatedVersion} over ${selectedTransport} (${selectedEncoding}) with all ${matchedRequired.length} required capability(ies) execution-verified.`;
    }

    const result: CapabilityNegotiationResult = {
      negotiationId: `neg_${crypto.randomBytes(6).toString('hex')}`,
      createdAt: new Date().toISOString(),
      initiatorSystemId: resolvedInitiatorId,
      targetSystemId: target.systemId,
      status,
      negotiatedContractVersion: verCheck.negotiatedVersion,
      versionCompatible,
      selectedTransport,
      selectedEncoding,
      trustStatus: {
        initiatorTrust,
        targetTrust,
        trustedForCoordination,
      },
      matchedRequired,
      missingRequired,
      unverifiedRequired,
      matchedOptional,
      degradedOptional,
      summary,
    };

    this.history.unshift(result);
    if (this.history.length > 100) {
      this.history = this.history.slice(0, 100);
    }
    await this.storage.set(NEGOTIATION_NS, result.negotiationId, result);
    return result;
  }
}
