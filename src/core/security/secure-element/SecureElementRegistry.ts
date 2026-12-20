import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../../storage/storage.js';
import { ResourceArbitrator } from '../../udca/arbitrator.js';
import { SecurityEngine } from '../engine.js';
import { SdimSecurityKernel } from '../../sdim/engine.js';
import {
  SecureElementIdentityRecord,
  computePublicKeyFingerprint,
  deriveSecureElementId,
  evaluateSimSwapBoundary,
} from './SecureElementIdentity.js';
import {
  SecureElementPolicyDecision,
  SecureElementPolicyEngine,
  SecureElementPolicyRule,
} from './SecureElementPolicy.js';
import {
  SOSC_SE_PROTOCOL_VERSION,
  SecureElementChallengeContext,
  SecureElementChallengeSignature,
  computeChallengeContextDigest,
  verifySecureElementSignature,
} from './SecureElementProtocol.js';
import {
  HostReadOnlySecureElementProvider,
  SecureElementProvider,
  SecureElementReaderDescriptor,
} from './SecureElementProvider.js';
import { SecureElementTelemetry } from './SecureElementTelemetry.js';

const SE_IDENTITIES_NS = 'secure_element_identities';
const SE_READERS_NS = 'secure_element_readers';

interface PendingSeChallenge {
  context: SecureElementChallengeContext;
  consumed: boolean;
}

/**
 * Coordinates SIM/UICC Secure Element discovery, URAL-arbitrated APDU sessions
 * (`secure-element://uicc/slot-1`), SDIM & SecurityEngine binding, context-bound
 * challenge-response authentication, anti-replay enforcement, SIM-swap blocking,
 * credential rotation/revocation, and automatic session recovery.
 */
export class SecureElementRegistry {
  private readonly storage: StorageAdapter;
  private provider: SecureElementProvider;
  private readonly arbitrator: ResourceArbitrator;
  private readonly security: SecurityEngine;
  private readonly sdim: SdimSecurityKernel;
  readonly policy: SecureElementPolicyEngine;
  readonly telemetry: SecureElementTelemetry;

  private readers = new Map<string, SecureElementReaderDescriptor>();
  private identities = new Map<string, SecureElementIdentityRecord>();
  private pendingChallenges = new Map<string, PendingSeChallenge>();
  private consumedChallengeIds = new Set<string>();
  private usedNonces = new Set<string>();

  constructor(deps: {
    storage?: StorageAdapter;
    provider?: SecureElementProvider;
    arbitrator: ResourceArbitrator;
    security: SecurityEngine;
    sdim: SdimSecurityKernel;
    policy?: SecureElementPolicyEngine;
    telemetry?: SecureElementTelemetry;
  }) {
    this.storage = deps.storage ?? new MemoryStorageAdapter();
    this.provider = deps.provider ?? new HostReadOnlySecureElementProvider();
    this.arbitrator = deps.arbitrator;
    this.security = deps.security;
    this.sdim = deps.sdim;
    this.policy = deps.policy ?? new SecureElementPolicyEngine();
    this.telemetry = deps.telemetry ?? new SecureElementTelemetry();
  }

  setProvider(provider: SecureElementProvider): void {
    this.provider = provider;
  }

  getProvider(): SecureElementProvider {
    return this.provider;
  }

  async hydrate(): Promise<void> {
    this.identities.clear();
    for (const id of await this.storage.list<SecureElementIdentityRecord>(SE_IDENTITIES_NS)) {
      this.identities.set(id.secureElementId, id);
    }
    this.readers.clear();
    for (const r of await this.storage.list<SecureElementReaderDescriptor>(SE_READERS_NS)) {
      this.readers.set(r.readerId, r);
    }
  }

  listReaders(): SecureElementReaderDescriptor[] {
    return Array.from(this.readers.values()).sort((a, b) => a.slotIndex - b.slotIndex);
  }

  listIdentities(): SecureElementIdentityRecord[] {
    return Array.from(this.identities.values()).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  getIdentity(secureElementId: string): SecureElementIdentityRecord | undefined {
    const rec = this.identities.get(secureElementId);
    return rec ? { ...rec, previousPublicKeys: [...rec.previousPublicKeys] } : undefined;
  }

  /**
   * Executes a secure-element operation under an exclusive URAL lease on the UICC's
   * formal resource URI (e.g. `secure-element://uicc/slot-1`), coordinating competing
   * SoSC subsystems without claiming to override carrier/OMAPI access controls.
   */
  private async withUralSeLease<T>(params: {
    resourceUri: string;
    requesterSystemId: string;
    purpose: string;
    priority?: number;
    fn: () => Promise<T>;
  }): Promise<T> {
    const deviceNodeId = this.sdim.getLogicalNodeId();
    const decision = await this.arbitrator.requestLease({
      resourceKey: params.resourceUri,
      ownerSystemId: 'sosc.secure_element',
      requesterSystemId: params.requesterSystemId,
      holderNodeId: deviceNodeId,
      mode: 'exclusive',
      priority: params.priority ?? 70,
      ttlSeconds: 30,
      purpose: params.purpose,
      allowPreemption: (params.priority ?? 70) >= 90,
      queueIfBusy: false,
    });

    if (!decision.granted || !decision.lease) {
      await this.telemetry.record({
        kind: 'ural_contention',
        deviceNodeId,
        verificationEnvironment: this.provider.verificationEnvironment,
        succeeded: false,
        latencyMs: 1,
        summary: `URAL blocked concurrent access to ${params.resourceUri}: ${decision.reason}`,
      });
      throw new Error(`URAL secure-element contention on ${params.resourceUri}: ${decision.reason}`);
    }

    try {
      return await params.fn();
    } finally {
      await this.arbitrator.releaseLeaseWithPromotion(decision.lease.leaseId, {
        actorSystemId: params.requesterSystemId,
      });
    }
  }

  /**
   * Stage 1: Read-only UICC / Secure Element reader discovery.
   * Registers each discovered reader formally in URAL (e.g. `secure-element://uicc/slot-1`).
   */
  async discoverReaders(): Promise<SecureElementReaderDescriptor[]> {
    const startedMs = Date.now();
    const deviceNodeId = this.sdim.getLogicalNodeId();
    const discovered = await this.provider.discoverReaders();

    for (const reader of discovered) {
      this.readers.set(reader.readerId, reader);
      await this.storage.set(SE_READERS_NS, reader.readerId, reader);

      // Register formal URAL resource identity for each UICC/SE slot
      await this.arbitrator.registerResource({
        resourceKey: reader.resourceUri,
        ownerNodeId: deviceNodeId,
        ownerSystemId: 'sosc.secure_element',
        resourceClass: 'custom',
        displayName: reader.displayName,
        accessPolicy: 'serialized',
        capacity: 1,
        discoveredBy: 'local_host_discovery',
        available: reader.cardPresent && reader.accessState === 'accessible_applet_ready',
        metadata: {
          readerId: reader.readerId,
          elementType: reader.elementType,
          verificationEnvironment: reader.verificationEnvironment,
          accessState: reader.accessState,
          omapiSupported: reader.omapiSupported,
          appletSelected: reader.appletSelected,
          appletAidHex: reader.appletAidHex,
        },
      });

      // Mark previously enrolled identities on this reader as CARD_REMOVED if card disappeared
      if (!reader.cardPresent) {
        for (const id of this.identities.values()) {
          if (id.readerId === reader.readerId && id.state === 'BOUND_ACTIVE') {
            id.state = 'CARD_REMOVED';
            id.updatedAt = new Date().toISOString();
            await this.storage.set(SE_IDENTITIES_NS, id.secureElementId, id);
            await this.telemetry.record({
              kind: 'card_removed',
              secureElementId: id.secureElementId,
              readerId: reader.readerId,
              deviceNodeId,
              verificationEnvironment: reader.verificationEnvironment,
              succeeded: false,
              latencyMs: Math.max(1, Date.now() - startedMs),
              summary: `UICC card removed from reader "${reader.readerId}"; identity marked CARD_REMOVED.`,
            });
          }
        }
      }
    }

    await this.telemetry.record({
      kind: 'reader_discovery',
      deviceNodeId,
      verificationEnvironment: this.provider.verificationEnvironment,
      succeeded: true,
      latencyMs: Math.max(1, Date.now() - startedMs),
      summary: `Discovered ${discovered.length} secure element reader(s) [${this.provider.verificationEnvironment}].`,
    });

    return this.listReaders();
  }

  /**
   * Registers/ingests a reader discovery report pushed from an enrolled Android OMAPI agent.
   */
  async ingestRemoteAndroidReaderReport(
    deviceNodeId: string,
    readers: SecureElementReaderDescriptor[]
  ): Promise<SecureElementReaderDescriptor[]> {
    for (const r of readers) {
      const normalized: SecureElementReaderDescriptor = {
        ...r,
        discoveredAt: r.discoveredAt || new Date().toISOString(),
      };
      this.readers.set(normalized.readerId, normalized);
      await this.storage.set(SE_READERS_NS, normalized.readerId, normalized);
      await this.arbitrator.registerResource({
        resourceKey: normalized.resourceUri,
        ownerNodeId: deviceNodeId,
        ownerSystemId: 'sosc.android.omapi',
        resourceClass: 'custom',
        displayName: normalized.displayName,
        accessPolicy: 'serialized',
        capacity: 1,
        discoveredBy: 'peer_snapshot',
        available: normalized.cardPresent && normalized.accessState === 'accessible_applet_ready',
        metadata: {
          readerId: normalized.readerId,
          elementType: normalized.elementType,
          verificationEnvironment: normalized.verificationEnvironment,
          accessState: normalized.accessState,
          omapiSupported: normalized.omapiSupported,
        },
      });
    }
    return this.listReaders();
  }

  /**
   * Enrolls a discovered UICC/Java Card secure-element identity and explicitly binds it
   * to the current device (`deviceNodeId`) and optional operator (`operatorId`) while
   * keeping all 3 identities strictly distinct.
   */
  async enrollReaderIdentity(params: {
    readerId: string;
    operatorId?: string;
    deviceNodeId?: string;
  }): Promise<SecureElementIdentityRecord> {
    const startedMs = Date.now();
    const deviceNodeId = params.deviceNodeId ?? this.sdim.getLogicalNodeId();
    const readers = await this.discoverReaders();
    const reader = readers.find((r) => r.readerId === params.readerId);
    if (!reader) {
      throw new Error(`Secure element reader "${params.readerId}" not discovered.`);
    }
    if (!reader.cardPresent || reader.accessState !== 'accessible_applet_ready') {
      throw new Error(
        `Reader "${params.readerId}" is not ready for enrollment (state=${reader.accessState}).`
      );
    }

    return this.withUralSeLease({
      resourceUri: reader.resourceUri,
      requesterSystemId: `se.enroll:${params.operatorId ?? 'sosc.operator'}`,
      purpose: `Enroll UICC identity from ${reader.readerId}`,
      priority: 80,
      fn: async () => {
        const session = await this.provider.openSession(reader.readerId);
        try {
          const status = await this.provider.getAppletStatus(session.sessionId);
          if (status.revoked) {
            throw new Error(`Applet on "${reader.readerId}" is permanently revoked on card.`);
          }
          if (!status.provisioned) {
            throw new Error(`Applet on "${reader.readerId}" is unprovisioned; verify provisioning credential first.`);
          }
          const publicKeyPem = await this.provider.getPublicKeyPem(session.sessionId);
          const secureElementId = deriveSecureElementId(publicKeyPem, reader.elementType);
          const existing = this.identities.get(secureElementId);

          // Prevent silent SIM-swap transfer onto a different device
          if (existing && existing.boundDeviceNodeId !== deviceNodeId) {
            existing.state = 'SIM_SWAP_BLOCKED';
            existing.updatedAt = new Date().toISOString();
            await this.storage.set(SE_IDENTITIES_NS, existing.secureElementId, existing);
            await this.telemetry.record({
              kind: 'sim_swap_detected',
              secureElementId,
              readerId: reader.readerId,
              deviceNodeId,
              verificationEnvironment: reader.verificationEnvironment,
              succeeded: false,
              latencyMs: Math.max(1, Date.now() - startedMs),
              summary: `SIM swap detected: "${secureElementId}" was bound to "${existing.boundDeviceNodeId}" and presented on "${deviceNodeId}".`,
            });
            throw new Error(
              `SIM swap blocked: "${secureElementId}" is already bound to device "${existing.boundDeviceNodeId}". Revoke or explicitly rebind before use on "${deviceNodeId}".`
            );
          }

          if (existing && existing.state === 'REVOKED') {
            throw new Error(`Secure element identity "${secureElementId}" has been revoked and cannot be re-enrolled.`);
          }

          const nowIso = new Date().toISOString();
          const record: SecureElementIdentityRecord = {
            secureElementId,
            readerId: reader.readerId,
            resourceUri: reader.resourceUri,
            elementType: reader.elementType,
            verificationEnvironment: reader.verificationEnvironment,
            boundDeviceNodeId: deviceNodeId,
            boundOperatorId: params.operatorId,
            publicKeyPem,
            publicKeyFingerprintSha256: computePublicKeyFingerprint(publicKeyPem),
            keyVersion: status.keyVersion,
            lastSignatureCounter: status.signatureCounter,
            appletVersion: status.appletVersion,
            protocolVersion: status.protocolVersion,
            state: 'BOUND_ACTIVE',
            enrolledAt: existing?.enrolledAt ?? nowIso,
            updatedAt: nowIso,
            lastVerifiedAt: existing?.lastVerifiedAt,
            previousPublicKeys: existing?.previousPublicKeys ?? [],
          };

          this.identities.set(record.secureElementId, record);
          await this.storage.set(SE_IDENTITIES_NS, record.secureElementId, record);

          await this.security.recordAudit({
            category: 'identity',
            actorId: params.operatorId ?? 'sosc.operator',
            targetSystemId: record.secureElementId,
            action: 'secure_element_enrolled',
            outcome: 'recorded',
            details: {
              secureElementId: record.secureElementId,
              boundDeviceNodeId: record.boundDeviceNodeId,
              boundOperatorId: record.boundOperatorId ?? null,
              readerId: record.readerId,
              verificationEnvironment: record.verificationEnvironment,
              keyVersion: record.keyVersion,
            },
          });

          await this.telemetry.record({
            kind: 'enrollment',
            secureElementId: record.secureElementId,
            readerId: reader.readerId,
            deviceNodeId,
            verificationEnvironment: reader.verificationEnvironment,
            succeeded: true,
            latencyMs: Math.max(1, Date.now() - startedMs),
            summary: `Enrolled ${reader.verificationEnvironment} UICC identity ${record.secureElementId} bound to ${deviceNodeId}.`,
          });

          return { ...record, previousPublicKeys: [...record.previousPublicKeys] };
        } finally {
          await this.provider.closeSession(session.sessionId);
        }
      },
    });
  }

  /**
   * Issues a fresh, single-use, context-bound challenge binding device, SE, operator,
   * operation, session, and protocol version.
   */
  issueChallenge(params: {
    secureElementId: string;
    operationId: string;
    sessionId: string;
    deviceNodeId?: string;
    operatorId?: string;
    ttlSeconds?: number;
  }): SecureElementChallengeContext {
    const rec = this.identities.get(params.secureElementId);
    if (!rec) {
      throw new Error(`Secure element identity "${params.secureElementId}" is not registered.`);
    }
    if (rec.state === 'REVOKED') {
      throw new Error(`Cannot issue challenge for revoked secure element "${params.secureElementId}".`);
    }
    const nowMs = Date.now();
    const ttlMs = Math.max(10, Math.min(300, params.ttlSeconds ?? 60)) * 1000;
    const context: SecureElementChallengeContext = {
      protocolVersion: SOSC_SE_PROTOCOL_VERSION,
      challengeId: `se_ch_${crypto.randomBytes(8).toString('hex')}`,
      nonce: crypto.randomBytes(32).toString('hex'),
      deviceNodeId: params.deviceNodeId ?? this.sdim.getLogicalNodeId(),
      secureElementId: rec.secureElementId,
      operatorId: params.operatorId,
      operationId: params.operationId.trim(),
      sessionId: params.sessionId.trim(),
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlMs).toISOString(),
    };
    this.pendingChallenges.set(context.challengeId, { context, consumed: false });
    return { ...context };
  }

  /**
   * Requests the secure element to sign a fresh context-bound challenge under an exclusive
   * URAL lease, with automatic single-retry session recovery if a transient OMAPI channel drop occurs.
   */
  async signChallengeWithProvider(
    context: SecureElementChallengeContext,
    requesterSystemId = 'sosc.sdim'
  ): Promise<SecureElementChallengeSignature> {
    const rec = this.identities.get(context.secureElementId);
    if (!rec) {
      throw new Error(`Secure element "${context.secureElementId}" is not enrolled.`);
    }
    const digest = computeChallengeContextDigest(context);

    return this.withUralSeLease({
      resourceUri: rec.resourceUri,
      requesterSystemId,
      purpose: `Sign SE challenge ${context.challengeId} for ${context.operationId}`,
      priority: 85,
      fn: async () => {
        let lastError: Error | null = null;
        for (let attempt = 1; attempt <= 2; attempt++) {
          let session: Awaited<ReturnType<SecureElementProvider['openSession']>> | null = null;
          try {
            session = await this.provider.openSession(rec.readerId);
            // Verify live card public key matches bound card before signing (detects card replacement!)
            const livePublicKeyPem = await this.provider.getPublicKeyPem(session.sessionId);
            const swapCheck = evaluateSimSwapBoundary(rec, context.deviceNodeId, livePublicKeyPem);
            if (!swapCheck.consistent) {
              rec.state = 'SIM_SWAP_BLOCKED';
              rec.updatedAt = new Date().toISOString();
              await this.storage.set(SE_IDENTITIES_NS, rec.secureElementId, rec);
              await this.telemetry.record({
                kind: 'sim_swap_detected',
                secureElementId: rec.secureElementId,
                readerId: rec.readerId,
                deviceNodeId: context.deviceNodeId,
                verificationEnvironment: rec.verificationEnvironment,
                succeeded: false,
                latencyMs: 1,
                summary: swapCheck.reason,
              });
              throw new Error(swapCheck.reason);
            }

            const sig = await this.provider.signChallengeDigest(session.sessionId, digest);
            if (attempt > 1) {
              await this.telemetry.record({
                kind: 'session_recovered',
                secureElementId: rec.secureElementId,
                readerId: rec.readerId,
                deviceNodeId: context.deviceNodeId,
                verificationEnvironment: rec.verificationEnvironment,
                succeeded: true,
                latencyMs: 1,
                summary: `Recovered UICC logical channel session on attempt #${attempt}.`,
              });
            }

            return {
              challengeId: context.challengeId,
              secureElementId: context.secureElementId,
              deviceNodeId: context.deviceNodeId,
              operationId: context.operationId,
              sessionId: context.sessionId,
              protocolVersion: context.protocolVersion,
              keyVersion: sig.keyVersion,
              signatureCounter: sig.signatureCounter,
              algorithm: 'ECDSA-P256-SHA256',
              contextDigestSha256Hex: digest.toString('hex'),
              signatureDerBase64: sig.signatureDerBase64,
              signedAt: new Date().toISOString(),
            };
          } catch (err) {
            lastError = err as Error;
            const msg = lastError.message.toLowerCase();
            // Retry ONLY on transient channel drop; fail immediately on revocation, removal, or SIM swap
            const retryable = msg.includes('transient') || msg.includes('session dropped');
            if (!retryable || attempt === 2) {
              if (msg.includes('absent') || msg.includes('removed')) {
                rec.state = 'CARD_REMOVED';
                rec.updatedAt = new Date().toISOString();
                await this.storage.set(SE_IDENTITIES_NS, rec.secureElementId, rec);
              }
              throw lastError;
            }
          } finally {
            if (session) {
              await this.provider.closeSession(session.sessionId);
            }
          }
        }
        throw lastError ?? new Error('Secure element challenge signing failed.');
      },
    });
  }

  /**
   * Verifies a signed UICC challenge response against the single-use pending challenge,
   * enforcing anti-replay (challengeId + nonce + monotonic signatureCounter), expiration,
   * revocation status, and device binding.
   */
  async verifyChallengeResponse(
    signature: SecureElementChallengeSignature
  ): Promise<{ verified: boolean; reason: string; identity?: SecureElementIdentityRecord }> {
    const startedMs = Date.now();
    const nowMs = Date.now();

    if (!signature?.challengeId || !signature.secureElementId) {
      return { verified: false, reason: 'Malformed secure element signature response.' };
    }

    if (this.consumedChallengeIds.has(signature.challengeId)) {
      await this.telemetry.record({
        kind: 'replay_rejected',
        secureElementId: signature.secureElementId,
        deviceNodeId: signature.deviceNodeId,
        verificationEnvironment: this.identities.get(signature.secureElementId)?.verificationEnvironment ?? this.provider.verificationEnvironment,
        succeeded: false,
        latencyMs: Math.max(1, Date.now() - startedMs),
        summary: `Replayed secure element challenge "${signature.challengeId}" rejected.`,
      });
      return { verified: false, reason: `Replay rejected: challenge "${signature.challengeId}" was already consumed.` };
    }

    const pending = this.pendingChallenges.get(signature.challengeId);
    if (!pending) {
      return { verified: false, reason: `Challenge "${signature.challengeId}" is unknown or expired.` };
    }
    if (pending.consumed || this.usedNonces.has(pending.context.nonce)) {
      return { verified: false, reason: 'Replay rejected: challenge nonce already consumed.' };
    }

    const ctx = pending.context;
    if (Date.parse(ctx.expiresAt) <= nowMs) {
      this.pendingChallenges.delete(ctx.challengeId);
      return { verified: false, reason: `Challenge "${ctx.challengeId}" has expired.` };
    }

    const rec = this.identities.get(ctx.secureElementId);
    if (!rec) {
      return { verified: false, reason: `Secure element "${ctx.secureElementId}" is not registered.` };
    }
    if (rec.state === 'REVOKED' || rec.state === 'SUSPENDED' || rec.state === 'SIM_SWAP_BLOCKED') {
      return { verified: false, reason: `Secure element "${rec.secureElementId}" is ${rec.state} and denied authentication.` };
    }
    if (rec.boundDeviceNodeId !== ctx.deviceNodeId || signature.deviceNodeId !== rec.boundDeviceNodeId) {
      return {
        verified: false,
        reason: `Device binding mismatch: SE "${rec.secureElementId}" is bound to "${rec.boundDeviceNodeId}", not "${signature.deviceNodeId}".`,
      };
    }
    if (signature.signatureCounter <= rec.lastSignatureCounter) {
      await this.telemetry.record({
        kind: 'replay_rejected',
        secureElementId: rec.secureElementId,
        readerId: rec.readerId,
        deviceNodeId: rec.boundDeviceNodeId,
        verificationEnvironment: rec.verificationEnvironment,
        succeeded: false,
        latencyMs: Math.max(1, Date.now() - startedMs),
        summary: `Non-monotonic card signature counter (${signature.signatureCounter} <= ${rec.lastSignatureCounter}) rejected.`,
      });
      return {
        verified: false,
        reason: `Replay/rollback rejected: signatureCounter ${signature.signatureCounter} <= last seen ${rec.lastSignatureCounter}.`,
      };
    }

    const cryptoCheck = verifySecureElementSignature(ctx, signature, rec.publicKeyPem);
    if (!cryptoCheck.valid) {
      await this.telemetry.record({
        kind: 'challenge_rejected',
        secureElementId: rec.secureElementId,
        readerId: rec.readerId,
        deviceNodeId: rec.boundDeviceNodeId,
        verificationEnvironment: rec.verificationEnvironment,
        succeeded: false,
        latencyMs: Math.max(1, Date.now() - startedMs),
        summary: cryptoCheck.reason ?? 'Cryptographic verification failed.',
      });
      return { verified: false, reason: cryptoCheck.reason ?? 'Cryptographic verification failed.' };
    }

    // Consume challenge & nonce atomically so identical response can NEVER be replayed
    pending.consumed = true;
    this.pendingChallenges.delete(ctx.challengeId);
    this.consumedChallengeIds.add(ctx.challengeId);
    this.usedNonces.add(ctx.nonce);

    rec.lastSignatureCounter = signature.signatureCounter;
    rec.lastVerifiedAt = new Date(nowMs).toISOString();
    rec.state = 'BOUND_ACTIVE';
    rec.updatedAt = rec.lastVerifiedAt;
    await this.storage.set(SE_IDENTITIES_NS, rec.secureElementId, rec);

    await this.security.recordAudit({
      category: 'authentication',
      actorId: ctx.operatorId ?? rec.boundDeviceNodeId,
      targetSystemId: rec.secureElementId,
      action: `se_challenge_verified:${ctx.operationId}`,
      outcome: 'allowed',
      details: {
        challengeId: ctx.challengeId,
        secureElementId: rec.secureElementId,
        deviceNodeId: rec.boundDeviceNodeId,
        operationId: ctx.operationId,
        sessionId: ctx.sessionId,
        signatureCounter: signature.signatureCounter,
        verificationEnvironment: rec.verificationEnvironment,
      },
    });

    await this.telemetry.record({
      kind: 'challenge_verified',
      secureElementId: rec.secureElementId,
      readerId: rec.readerId,
      deviceNodeId: rec.boundDeviceNodeId,
      verificationEnvironment: rec.verificationEnvironment,
      succeeded: true,
      latencyMs: Math.max(1, Date.now() - startedMs),
      summary: `Verified ${rec.verificationEnvironment} UICC challenge for "${ctx.operationId}" (counter=${signature.signatureCounter}).`,
    });

    return {
      verified: true,
      reason: `Verified UICC challenge-response on ${rec.secureElementId} (${rec.verificationEnvironment}).`,
      identity: { ...rec, previousPublicKeys: [...rec.previousPublicKeys] },
    };
  }

  /**
   * Convenience end-to-end authentication flow:
   * issue context-bound challenge -> URAL-locked APDU sign -> verify -> return policy decision.
   */
  async authenticateOperation(params: {
    secureElementId: string;
    operationId: string;
    sessionId: string;
    deviceNodeId?: string;
    operatorId?: string;
  }): Promise<{
    verified: boolean;
    challenge: SecureElementChallengeContext;
    signature?: SecureElementChallengeSignature;
    policyDecision: SecureElementPolicyDecision;
    reason: string;
  }> {
    const deviceNodeId = params.deviceNodeId ?? this.sdim.getLogicalNodeId();
    const challenge = this.issueChallenge({
      secureElementId: params.secureElementId,
      operationId: params.operationId,
      sessionId: params.sessionId,
      deviceNodeId,
      operatorId: params.operatorId,
    });

    try {
      const signature = await this.signChallengeWithProvider(
        challenge,
        `se.auth:${params.operatorId ?? 'sosc.operator'}`
      );
      const verification = await this.verifyChallengeResponse(signature);
      const identity = this.identities.get(params.secureElementId) ?? null;
      const reader = identity ? this.readers.get(identity.readerId) ?? null : null;
      const policyDecision = this.policy.evaluateOperationRequirement({
        operationId: params.operationId,
        deviceNodeId,
        requireHardwareBackedExplicit: true,
        identity,
        reader,
        freshVerificationAt: verification.verified ? identity?.lastVerifiedAt : null,
      });
      return {
        verified: verification.verified && policyDecision.allowed,
        challenge,
        signature,
        policyDecision,
        reason: verification.verified ? policyDecision.reason : verification.reason,
      };
    } catch (err) {
      const identity = this.identities.get(params.secureElementId) ?? null;
      const reader = identity ? this.readers.get(identity.readerId) ?? null : null;
      const policyDecision = this.policy.evaluateOperationRequirement({
        operationId: params.operationId,
        deviceNodeId,
        requireHardwareBackedExplicit: true,
        identity,
        reader,
        freshVerificationAt: null,
      });
      return {
        verified: false,
        challenge,
        policyDecision,
        reason: (err as Error).message,
      };
    }
  }

  /**
   * Rotates a secure element identity record after on-card key generation.
   */
  async recordKeyRotation(params: {
    secureElementId: string;
    newPublicKeyPem: string;
    newKeyVersion: number;
    actorId: string;
    reason?: string;
  }): Promise<SecureElementIdentityRecord> {
    const rec = this.identities.get(params.secureElementId);
    if (!rec) {
      throw new Error(`Secure element "${params.secureElementId}" not found.`);
    }
    if (rec.state === 'REVOKED') {
      throw new Error(`Cannot rotate revoked secure element "${params.secureElementId}".`);
    }
    if (params.newKeyVersion <= rec.keyVersion) {
      throw new Error(`New keyVersion ${params.newKeyVersion} must exceed current ${rec.keyVersion}.`);
    }
    const nowIso = new Date().toISOString();
    rec.previousPublicKeys.unshift({
      keyVersion: rec.keyVersion,
      publicKeyPem: rec.publicKeyPem,
      rotatedAt: nowIso,
    });
    rec.publicKeyPem = params.newPublicKeyPem;
    rec.publicKeyFingerprintSha256 = computePublicKeyFingerprint(params.newPublicKeyPem);
    rec.keyVersion = params.newKeyVersion;
    rec.state = 'BOUND_ACTIVE';
    rec.updatedAt = nowIso;
    await this.storage.set(SE_IDENTITIES_NS, rec.secureElementId, rec);

    await this.security.recordAudit({
      category: 'identity',
      actorId: params.actorId,
      targetSystemId: rec.secureElementId,
      action: 'secure_element_key_rotated',
      outcome: 'recorded',
      details: { newKeyVersion: params.newKeyVersion, reason: params.reason ?? 'Scheduled UICC key rotation' },
    });

    await this.telemetry.record({
      kind: 'key_rotated',
      secureElementId: rec.secureElementId,
      readerId: rec.readerId,
      deviceNodeId: rec.boundDeviceNodeId,
      verificationEnvironment: rec.verificationEnvironment,
      succeeded: true,
      latencyMs: 1,
      summary: `Rotated UICC key on ${rec.secureElementId} to v${rec.keyVersion}.`,
    });

    return { ...rec, previousPublicKeys: [...rec.previousPublicKeys] };
  }

  /**
   * Permanently revokes a secure-element identity so all subsequent operations fail closed.
   */
  async revokeIdentity(params: {
    secureElementId: string;
    actorId: string;
    reason: string;
  }): Promise<SecureElementIdentityRecord> {
    const rec = this.identities.get(params.secureElementId);
    if (!rec) {
      throw new Error(`Secure element "${params.secureElementId}" not found.`);
    }
    const nowIso = new Date().toISOString();
    rec.state = 'REVOKED';
    rec.revokedAt = nowIso;
    rec.revokedReason = params.reason.trim() || 'Revoked by operator';
    rec.updatedAt = nowIso;
    await this.storage.set(SE_IDENTITIES_NS, rec.secureElementId, rec);

    await this.security.recordAudit({
      category: 'permission_revocation',
      actorId: params.actorId,
      targetSystemId: rec.secureElementId,
      action: 'secure_element_revoked',
      outcome: 'recorded',
      details: { reason: rec.revokedReason },
    });

    await this.telemetry.record({
      kind: 'credential_revoked',
      secureElementId: rec.secureElementId,
      readerId: rec.readerId,
      deviceNodeId: rec.boundDeviceNodeId,
      verificationEnvironment: rec.verificationEnvironment,
      succeeded: true,
      latencyMs: 1,
      summary: `Revoked UICC identity ${rec.secureElementId}: ${rec.revokedReason}`,
    });

    return { ...rec, previousPublicKeys: [...rec.previousPublicKeys] };
  }

  evaluateOperationPolicy(params: {
    operationId: string;
    deviceNodeId?: string;
    secureElementId?: string;
    requireHardwareBackedExplicit?: boolean;
  }): SecureElementPolicyDecision {
    const deviceNodeId = params.deviceNodeId ?? this.sdim.getLogicalNodeId();
    const identity = params.secureElementId
      ? this.identities.get(params.secureElementId) ?? null
      : this.listIdentities().find((i) => i.boundDeviceNodeId === deviceNodeId && i.state === 'BOUND_ACTIVE') ?? null;
    const reader = identity ? this.readers.get(identity.readerId) ?? null : null;
    return this.policy.evaluateOperationRequirement({
      operationId: params.operationId,
      deviceNodeId,
      requireHardwareBackedExplicit: params.requireHardwareBackedExplicit,
      identity,
      reader,
    });
  }

  upsertPolicy(rule: SecureElementPolicyRule): SecureElementPolicyRule {
    return this.policy.upsertPolicy(rule);
  }

  getOverviewSnapshot() {
    const readers = this.listReaders();
    const identities = this.listIdentities();
    const physicalHardwareVerified = identities.some(
      (i) => i.verificationEnvironment === 'physical_hardware' && Boolean(i.lastVerifiedAt) && i.state === 'BOUND_ACTIVE'
    );
    return {
      protocolVersion: SOSC_SE_PROTOCOL_VERSION,
      providerId: this.provider.providerId,
      verificationEnvironment: this.provider.verificationEnvironment,
      physicalHardwareVerified,
      honestHardwareNote: physicalHardwareVerified
        ? 'Physical SIM/UICC hardware challenge-response verified via OMAPI.'
        : 'No physical SIM/UICC hardware verified on this runtime yet; use an Android OMAPI device with a programmable development UICC.',
      readers,
      identities: identities.map((i) => ({
        ...i,
        previousKeyCount: i.previousPublicKeys.length,
      })),
      policies: this.policy.listPolicies(),
      telemetry: this.telemetry.getSummary(),
    };
  }
}
