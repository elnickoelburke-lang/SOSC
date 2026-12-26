import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { canonicalizeJson } from '../utils/canonical-json.js';
import { EncryptedVaultKeyProvider } from './key-provider.js';
import {
  SDIM_ASSURANCE_RANK,
  SDIM_ASSURANCE_WEIGHT,
  SDIM_SPEC_VERSION,
  SdimAssuranceTier,
  SdimAuthChallenge,
  SdimChallengeResponsePayload,
  SdimDomainSignedEnvelope,
  SdimEnrollmentTicket,
  SdimEnrollmentTicketPayload,
  SdimHardwareAttestation,
  SdimKeyProvider,
  SdimKeyRotationPayload,
  SdimKeyRotationRecord,
  SdimLifecycleState,
  SdimLocator,
  SdimManifestExtension,
  SdimProvisioningAction,
  SdimProvisioningPackage,
  SdimProvisioningPackagePayload,
  SdimRevocationPayload,
  SdimRevocationRecord,
  SdimRoamingLocatorPayload,
  SdimSecurityDomain,
  SdimStoredKeyMaterial,
  SignedSdimChallengeResponse,
  SignedSdimRoamingUpdate,
} from './types.js';

const SDIM_STATE_NS = 'sdim_state';
const SDIM_REVOCATIONS_NS = 'sdim_revocations';
const SDIM_ROTATION_LOG_NS = 'sdim_rotation_log';
const SDIM_LIFECYCLE_RECORD_KEY = 'local_lifecycle';

interface PersistedSdimLifecycleState {
  lifecycleState: SdimLifecycleState;
  revocationEpoch: number;
  lastProvisioningSeq: number;
  roamingSequence: number;
  locators: SdimLocator[];
  updatedAt: string;
}

interface PendingChallengeRecord {
  challenge: SdimAuthChallenge;
  consumed: boolean;
}

interface IssuedTicketRecord {
  ticket: SdimEnrollmentTicket;
  uses: number;
}

export function deriveLogicalNodeIdFromPublicKey(publicKeyPem: string): string {
  const pubKey = crypto.createPublicKey(publicKeyPem);
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
  const fingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 24);
  return `udca:node:${fingerprint}`;
}

export function computeAssuranceWeight(tier?: SdimAssuranceTier): number {
  if (!tier) return SDIM_ASSURANCE_WEIGHT.tier0_software;
  return SDIM_ASSURANCE_WEIGHT[tier] ?? SDIM_ASSURANCE_WEIGHT.tier0_software;
}

export function meetsMinimumAssuranceTier(
  actual: SdimAssuranceTier,
  minimum: SdimAssuranceTier
): boolean {
  return SDIM_ASSURANCE_RANK[actual] >= SDIM_ASSURANCE_RANK[minimum];
}

/**
 * Verifies any domain-separated SDIM signed envelope (`sdim.fed.v1`, `sdim.lifecycle.v1`,
 * `sdim.arb.v1`, `sdim.hw.v1`). Strictly rejects cross-domain replay.
 */
export function verifyDomainSignedEnvelope<T extends Record<string, unknown>>(
  envelope: SdimDomainSignedEnvelope<T>,
  expectedDomain: SdimSecurityDomain,
  expectedPublicKeyPem?: string
): { valid: boolean; reason?: string } {
  try {
    if (!envelope || !envelope.payload || !envelope.signatureBase64 || !envelope.publicKeyPem) {
      return { valid: false, reason: 'Signed SDIM envelope missing required fields.' };
    }
    if (envelope.domain !== expectedDomain) {
      return {
        valid: false,
        reason: `Domain separation violation: expected "${expectedDomain}" but got "${envelope.domain}".`,
      };
    }
    if (expectedPublicKeyPem && envelope.publicKeyPem.trim() !== expectedPublicKeyPem.trim()) {
      return { valid: false, reason: 'Envelope publicKeyPem does not match pinned peer key.' };
    }

    const domainFramed = canonicalizeJson({
      domain: envelope.domain,
      nodeId: envelope.nodeId,
      keyVersion: envelope.keyVersion,
      payload: envelope.payload,
    });
    const bytes = Buffer.from(domainFramed, 'utf8');
    const computedSha = crypto.createHash('sha256').update(bytes).digest('hex');
    if (envelope.payloadSha256 !== computedSha) {
      return { valid: false, reason: 'SDIM envelope SHA-256 digest mismatch (payload tampered).' };
    }

    const pubKey = crypto.createPublicKey(envelope.publicKeyPem);
    const sigBuf = Buffer.from(envelope.signatureBase64, 'base64');
    if (!crypto.verify(null, bytes, pubKey, sigBuf)) {
      return { valid: false, reason: 'Ed25519 signature verification failed for SDIM envelope.' };
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, reason: `SDIM envelope verification error: ${(err as Error).message}` };
  }
}

/**
 * Verifies a dual-signed chained KeyRotationRecord:
 * - Proves continuity via previous operational key signature
 * - Proves possession via new operational key signature
 * - Enforces strictly monotonic keyVersion (`toKeyVersion === fromKeyVersion + 1`)
 * - Optionally verifies ECDSA P-256 hardware root countersignature when pinned
 */
export function verifyKeyRotationRecord(
  record: SdimKeyRotationRecord,
  expectedCurrentPublicKeyPem: string,
  expectedCurrentVersion: number,
  expectedHwRootPublicKeyPem?: string
): { valid: boolean; reason?: string } {
  try {
    if (!record || record.domain !== 'sdim.lifecycle.v1' || !record.payload) {
      return { valid: false, reason: 'Key rotation record missing payload or wrong security domain.' };
    }
    const p = record.payload;
    if (p.fromKeyVersion !== expectedCurrentVersion || p.toKeyVersion !== expectedCurrentVersion + 1) {
      return {
        valid: false,
        reason: `Non-monotonic key rotation (${p.fromKeyVersion} -> ${p.toKeyVersion}, expected ${expectedCurrentVersion} -> ${expectedCurrentVersion + 1}).`,
      };
    }
    if (p.previousPublicKeyPem.trim() !== expectedCurrentPublicKeyPem.trim()) {
      return { valid: false, reason: 'Rotation previousPublicKeyPem does not match pinned peer key.' };
    }
    if (p.newPublicKeyPem.trim() === p.previousPublicKeyPem.trim()) {
      return { valid: false, reason: 'Rotated key must differ from previous key.' };
    }

    const canonical = canonicalizeJson({ domain: record.domain, payload: p });
    const bytes = Buffer.from(canonical, 'utf8');
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    if (record.payloadSha256 !== sha) {
      return { valid: false, reason: 'Key rotation payloadSha256 mismatch.' };
    }

    const prevPub = crypto.createPublicKey(p.previousPublicKeyPem);
    const newPub = crypto.createPublicKey(p.newPublicKeyPem);
    const prevOk = crypto.verify(null, bytes, prevPub, Buffer.from(record.previousKeySignatureBase64, 'base64'));
    if (!prevOk) {
      return { valid: false, reason: 'Previous operational key signature invalid (continuity check failed).' };
    }
    const newOk = crypto.verify(null, bytes, newPub, Buffer.from(record.newKeySignatureBase64, 'base64'));
    if (!newOk) {
      return { valid: false, reason: 'New operational key signature invalid (possession check failed).' };
    }

    if (expectedHwRootPublicKeyPem && record.hwRootSignatureBase64) {
      const hwPub = crypto.createPublicKey(expectedHwRootPublicKeyPem);
      const hwOk = crypto.verify(
        'sha256',
        bytes,
        hwPub,
        Buffer.from(record.hwRootSignatureBase64, 'base64')
      );
      if (!hwOk) {
        return { valid: false, reason: 'Hardware root ECDSA P-256 countersignature invalid.' };
      }
    }

    return { valid: true };
  } catch (err) {
    return { valid: false, reason: `Key rotation verification error: ${(err as Error).message}` };
  }
}

export function verifyRevocationRecord(
  record: SdimRevocationRecord,
  expectedAuthorityPublicKeyPem?: string
): { valid: boolean; reason?: string } {
  try {
    if (!record || record.domain !== 'sdim.lifecycle.v1' || !record.payload) {
      return { valid: false, reason: 'Revocation record missing payload or wrong domain.' };
    }
    if (
      expectedAuthorityPublicKeyPem &&
      record.authorityPublicKeyPem.trim() !== expectedAuthorityPublicKeyPem.trim()
    ) {
      return { valid: false, reason: 'Revocation authority key does not match trusted authority.' };
    }
    const canonical = canonicalizeJson({ domain: record.domain, payload: record.payload });
    const bytes = Buffer.from(canonical, 'utf8');
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    if (record.payloadSha256 !== sha) {
      return { valid: false, reason: 'Revocation record digest mismatch.' };
    }
    const pub = crypto.createPublicKey(record.authorityPublicKeyPem);
    const ok = crypto.verify(null, bytes, pub, Buffer.from(record.signatureBase64, 'base64'));
    if (!ok) {
      return { valid: false, reason: 'Revocation record Ed25519 signature invalid.' };
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, reason: `Revocation verification error: ${(err as Error).message}` };
  }
}

export function verifyEnrollmentTicket(
  ticket: SdimEnrollmentTicket,
  expectedIssuerPublicKeyPem?: string,
  nowMs = Date.now()
): { valid: boolean; reason?: string } {
  try {
    if (!ticket || ticket.domain !== 'sdim.lifecycle.v1' || !ticket.payload) {
      return { valid: false, reason: 'Enrollment ticket missing payload or wrong domain.' };
    }
    if (
      expectedIssuerPublicKeyPem &&
      ticket.issuerPublicKeyPem.trim() !== expectedIssuerPublicKeyPem.trim()
    ) {
      return { valid: false, reason: 'Enrollment ticket issuer key does not match expected authority.' };
    }
    if (Date.parse(ticket.payload.expiresAt) <= nowMs) {
      return { valid: false, reason: 'Enrollment ticket has expired.' };
    }
    const canonical = canonicalizeJson({ domain: ticket.domain, payload: ticket.payload });
    const bytes = Buffer.from(canonical, 'utf8');
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    if (ticket.payloadSha256 !== sha) {
      return { valid: false, reason: 'Enrollment ticket digest mismatch.' };
    }
    const pub = crypto.createPublicKey(ticket.issuerPublicKeyPem);
    const ok = crypto.verify(null, bytes, pub, Buffer.from(ticket.signatureBase64, 'base64'));
    if (!ok) {
      return { valid: false, reason: 'Enrollment ticket signature invalid.' };
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, reason: `Enrollment ticket verification error: ${(err as Error).message}` };
  }
}

export function verifyProvisioningPackage(
  pkg: SdimProvisioningPackage,
  expectedAuthorityPublicKeyPem: string,
  expectedTargetNodeId: string,
  lastProvisioningSeq: number,
  nowMs = Date.now()
): { valid: boolean; reason?: string } {
  try {
    if (!pkg || pkg.domain !== 'sdim.lifecycle.v1' || !pkg.payload) {
      return { valid: false, reason: 'Provisioning package missing payload or wrong domain.' };
    }
    if (pkg.issuerPublicKeyPem.trim() !== expectedAuthorityPublicKeyPem.trim()) {
      return { valid: false, reason: 'Provisioning package issuer key is not an authorized authority.' };
    }
    if (pkg.payload.targetNodeId !== expectedTargetNodeId) {
      return { valid: false, reason: 'Provisioning package targetNodeId does not match this device.' };
    }
    if (pkg.payload.provisioningSeq <= lastProvisioningSeq) {
      return {
        valid: false,
        reason: `Replayed or stale provisioning package (seq=${pkg.payload.provisioningSeq} <= last=${lastProvisioningSeq}).`,
      };
    }
    if (Date.parse(pkg.payload.expiresAt) <= nowMs) {
      return { valid: false, reason: 'Provisioning package has expired.' };
    }
    const canonical = canonicalizeJson({ domain: pkg.domain, payload: pkg.payload });
    const bytes = Buffer.from(canonical, 'utf8');
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    if (pkg.payloadSha256 !== sha) {
      return { valid: false, reason: 'Provisioning package digest mismatch.' };
    }
    const pub = crypto.createPublicKey(pkg.issuerPublicKeyPem);
    const ok = crypto.verify(null, bytes, pub, Buffer.from(pkg.signatureBase64, 'base64'));
    if (!ok) {
      return { valid: false, reason: 'Provisioning package signature verification failed.' };
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, reason: `Provisioning package verification error: ${(err as Error).message}` };
  }
}

/**
 * SoSC Device Identity Module (SDIM) Security Kernel.
 *
 * Adapts proven SIM/eSIM/Java Card/Secure Element architectural principles to SoSC
 * WITHOUT requiring any physical SIM, eSIM, or carrier privileges:
 * 1. Protected Key Storage via pluggable `SdimKeyProvider` (AES-256-GCM encrypted vault / Keystore / StrongBox / TPM)
 * 2. Decoupled Stable Logical Identity (`logicalNodeId`) supporting lossless in-place key rotation (`keyVersion`)
 * 3. Domain-Separated Modular Signing (`sdim.lifecycle.v1`, `sdim.fed.v1`, `sdim.arb.v1`, `sdim.hw.v1`)
 * 4. Live Mutual Challenge-Response with single-use nonces and TTL bounds
 * 5. Signed Revocation Records & Epoch Tracking
 * 6. Multi-Locator Roaming Identity Descriptors
 * 7. Controlled Consent-Gated Remote Provisioning Lifecycle
 */
export class SdimSecurityKernel {
  private readonly storage: StorageAdapter;
  readonly keyProvider: SdimKeyProvider;

  private keyMaterial: SdimStoredKeyMaterial | null = null;
  private lifecycle: PersistedSdimLifecycleState = {
    lifecycleState: 'UNPROVISIONED',
    revocationEpoch: 0,
    lastProvisioningSeq: 0,
    roamingSequence: 0,
    locators: [],
    updatedAt: new Date().toISOString(),
  };

  private pendingChallenges = new Map<string, PendingChallengeRecord>();
  private issuedTickets = new Map<string, IssuedTicketRecord>();
  private revocations = new Map<string, SdimRevocationRecord>();
  private rotationHistory: SdimKeyRotationRecord[] = [];
  private verifiedChallengeLiveness = new Map<string, { verifiedAt: string; assuranceTier: SdimAssuranceTier; hardwareBacked: boolean }>();

  constructor(options: {
    storage?: StorageAdapter;
    keyProvider?: SdimKeyProvider;
    vaultSecret?: string;
  } = {}) {
    this.storage = options.storage ?? new MemoryStorageAdapter();
    this.keyProvider =
      options.keyProvider ??
      new EncryptedVaultKeyProvider(this.storage, { vaultSecret: options.vaultSecret });
  }

  /**
   * Initializes SDIM, transparently migrating any legacy UDCA Ed25519 keypair into
   * the protected `SdimKeyProvider` while preserving its exact `logicalNodeId`.
   */
  async initialize(legacySeed?: {
    nodeId: string;
    publicKeyPem: string;
    privateKeyPem: string;
    createdAt?: string;
  }): Promise<void> {
    const savedLifecycle = await this.storage.get<PersistedSdimLifecycleState>(
      SDIM_STATE_NS,
      SDIM_LIFECYCLE_RECORD_KEY
    );
    if (savedLifecycle) {
      this.lifecycle = savedLifecycle;
    }

    const savedRevocations = await this.storage.list<SdimRevocationRecord>(SDIM_REVOCATIONS_NS);
    this.revocations.clear();
    for (const r of savedRevocations) {
      this.revocations.set(r.payload.revocationId, r);
      if (r.payload.revocationEpoch > this.lifecycle.revocationEpoch) {
        this.lifecycle.revocationEpoch = r.payload.revocationEpoch;
      }
    }

    const savedRotations = await this.storage.list<SdimKeyRotationRecord>(SDIM_ROTATION_LOG_NS);
    this.rotationHistory = savedRotations.sort((a, b) =>
      b.payload.rotatedAt.localeCompare(a.payload.rotatedAt)
    );

    const loaded = await this.keyProvider.loadKeyMaterial();
    if (loaded) {
      this.keyMaterial = loaded;
      if (this.lifecycle.lifecycleState === 'UNPROVISIONED') {
        this.lifecycle.lifecycleState = 'ENROLLED_ACTIVE';
        await this.persistLifecycle();
      }
      return;
    }

    // Generate optional ECDSA P-256 hardware-anchor/root keypair alongside Ed25519 operational key
    const p256 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const hwRootPublicKeyPem = p256.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const hwRootPrivateKeyPem = p256.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

    if (legacySeed?.nodeId && legacySeed.publicKeyPem && legacySeed.privateKeyPem) {
      this.keyMaterial = {
        logicalNodeId: legacySeed.nodeId,
        keyVersion: 1,
        publicKeyPem: legacySeed.publicKeyPem,
        privateKeyPem: legacySeed.privateKeyPem,
        createdAt: legacySeed.createdAt ?? new Date().toISOString(),
        hwRootPublicKeyPem,
        hwRootPrivateKeyPem,
      };
    } else {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
      this.keyMaterial = {
        logicalNodeId: deriveLogicalNodeIdFromPublicKey(publicKeyPem),
        keyVersion: 1,
        publicKeyPem,
        privateKeyPem,
        createdAt: new Date().toISOString(),
        hwRootPublicKeyPem,
        hwRootPrivateKeyPem,
      };
    }

    await this.keyProvider.saveKeyMaterial(this.keyMaterial);
    this.lifecycle.lifecycleState = 'ENROLLED_ACTIVE';
    await this.persistLifecycle();
  }

  private ensureInitialized(): SdimStoredKeyMaterial {
    if (!this.keyMaterial) {
      throw new Error('SdimSecurityKernel has not been initialized.');
    }
    return this.keyMaterial;
  }

  private async persistLifecycle(): Promise<void> {
    this.lifecycle.updatedAt = new Date().toISOString();
    await this.storage.set(SDIM_STATE_NS, SDIM_LIFECYCLE_RECORD_KEY, this.lifecycle);
  }

  getLogicalNodeId(): string {
    return this.ensureInitialized().logicalNodeId;
  }

  getKeyVersion(): number {
    return this.ensureInitialized().keyVersion;
  }

  getActivePublicKeyPem(): string {
    return this.ensureInitialized().publicKeyPem;
  }

  getActivePrivateKeyPemForCoreBridge(): string {
    return this.ensureInitialized().privateKeyPem;
  }

  getLifecycleState(): SdimLifecycleState {
    return this.lifecycle.lifecycleState;
  }

  getRevocationEpoch(): number {
    return this.lifecycle.revocationEpoch;
  }

  getLocators(): SdimLocator[] {
    return this.lifecycle.locators.map((l) => ({ ...l }));
  }

  getAttestation(): SdimHardwareAttestation {
    this.ensureInitialized();
    const base = this.keyProvider.getAttestation();
    return {
      ...base,
      hwRootAlgorithm: this.keyMaterial?.hwRootPublicKeyPem ? 'ECDSA-P256' : base.hwRootAlgorithm,
      hwRootPublicKeyPem: this.keyMaterial?.hwRootPublicKeyPem ?? base.hwRootPublicKeyPem,
    };
  }

  buildManifestExtension(): SdimManifestExtension {
    const km = this.ensureInitialized();
    const attestation = this.getAttestation();
    let hwBindingSignatureBase64: string | undefined;
    if (km.hwRootPrivateKeyPem) {
      const bindingData = Buffer.from(
        canonicalizeJson({
          domain: 'sdim.hw.v1',
          logicalNodeId: km.logicalNodeId,
          keyVersion: km.keyVersion,
          publicKeyPem: km.publicKeyPem,
        }),
        'utf8'
      );
      const sig = crypto.sign('sha256', bindingData, crypto.createPrivateKey(km.hwRootPrivateKeyPem));
      hwBindingSignatureBase64 = sig.toString('base64');
    }

    return {
      sdimVersion: SDIM_SPEC_VERSION,
      logicalNodeId: km.logicalNodeId,
      keyVersion: km.keyVersion,
      assuranceTier: attestation.assuranceTier,
      hardwareBacked: attestation.hardwareBacked,
      lifecycleState: this.lifecycle.lifecycleState,
      revocationEpoch: this.lifecycle.revocationEpoch,
      locators: this.getLocators(),
      attestation,
      hwBindingSignatureBase64,
    };
  }

  /**
   * Signs a payload inside one of the 4 strictly isolated SDIM security domains.
   */
  signDomainPayload<T extends Record<string, unknown>>(
    domain: SdimSecurityDomain,
    payload: T
  ): SdimDomainSignedEnvelope<T> {
    const km = this.ensureInitialized();
    if (this.lifecycle.lifecycleState === 'REVOKED' || this.lifecycle.lifecycleState === 'DECOMMISSIONED') {
      throw new Error(`SDIM node "${km.logicalNodeId}" is ${this.lifecycle.lifecycleState} and cannot sign.`);
    }

    const framed = canonicalizeJson({
      domain,
      nodeId: km.logicalNodeId,
      keyVersion: km.keyVersion,
      payload,
    });
    const bytes = Buffer.from(framed, 'utf8');
    const priv = crypto.createPrivateKey(km.privateKeyPem);
    const sig = crypto.sign(null, bytes, priv);

    let hwBindingSignatureBase64: string | undefined;
    if (km.hwRootPrivateKeyPem) {
      hwBindingSignatureBase64 = crypto
        .sign('sha256', bytes, crypto.createPrivateKey(km.hwRootPrivateKeyPem))
        .toString('base64');
    }

    return {
      domain,
      nodeId: km.logicalNodeId,
      keyVersion: km.keyVersion,
      publicKeyPem: km.publicKeyPem,
      payload,
      payloadSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      signatureBase64: sig.toString('base64'),
      hwBindingSignatureBase64,
    };
  }

  // --- Mutual Challenge-Response Authentication ---

  issueChallenge(options: { expectedResponderNodeId?: string; ttlSeconds?: number } = {}): SdimAuthChallenge {
    const km = this.ensureInitialized();
    const nowMs = Date.now();
    const ttlMs = Math.max(10, Math.min(300, options.ttlSeconds ?? 60)) * 1000;
    const challenge: SdimAuthChallenge = {
      challengeId: `sdim_ch_${crypto.randomBytes(8).toString('hex')}`,
      verifierNodeId: km.logicalNodeId,
      expectedResponderNodeId: options.expectedResponderNodeId?.trim() || undefined,
      nonce: crypto.randomBytes(32).toString('hex'),
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlMs).toISOString(),
    };
    this.pendingChallenges.set(challenge.challengeId, { challenge, consumed: false });
    this.pruneExpiredChallenges(nowMs);
    return challenge;
  }

  private pruneExpiredChallenges(nowMs = Date.now()): void {
    for (const [id, rec] of this.pendingChallenges) {
      if (Date.parse(rec.challenge.expiresAt) <= nowMs) {
        this.pendingChallenges.delete(id);
      }
    }
  }

  respondToChallenge(challenge: SdimAuthChallenge): SignedSdimChallengeResponse {
    const km = this.ensureInitialized();
    if (!challenge?.challengeId || !challenge.nonce || !challenge.verifierNodeId) {
      throw new Error('Invalid challenge: challengeId, verifierNodeId, and nonce are required.');
    }
    if (Date.parse(challenge.expiresAt) <= Date.now()) {
      throw new Error('Cannot respond to an expired authentication challenge.');
    }
    const attestation = this.getAttestation();
    const payload: SdimChallengeResponsePayload = {
      challengeId: challenge.challengeId,
      verifierNodeId: challenge.verifierNodeId,
      responderNodeId: km.logicalNodeId,
      keyVersion: km.keyVersion,
      nonce: challenge.nonce,
      respondedAt: new Date().toISOString(),
      assuranceTier: attestation.assuranceTier,
      hardwareBacked: attestation.hardwareBacked,
      locators: this.getLocators(),
    };
    return this.signDomainPayload('sdim.fed.v1', payload);
  }

  verifyChallengeResponse(
    response: SignedSdimChallengeResponse,
    pinnedPublicKeyPem: string,
    options: { expectedKeyVersion?: number } = {}
  ): { verified: boolean; responderNodeId?: string; assuranceTier?: SdimAssuranceTier; reason?: string } {
    const nowMs = Date.now();
    this.pruneExpiredChallenges(nowMs);

    const challengeId = response?.payload?.challengeId;
    if (!challengeId) {
      return { verified: false, reason: 'Challenge response missing payload.challengeId.' };
    }
    const pending = this.pendingChallenges.get(challengeId);
    if (!pending) {
      return { verified: false, reason: 'Challenge unknown or expired.' };
    }
    if (pending.consumed) {
      return { verified: false, reason: 'Challenge nonce already consumed (replay rejected).' };
    }

    const ch = pending.challenge;
    if (Date.parse(ch.expiresAt) <= nowMs) {
      this.pendingChallenges.delete(challengeId);
      return { verified: false, reason: 'Challenge expired.' };
    }
    if (response.payload.nonce !== ch.nonce || response.payload.verifierNodeId !== ch.verifierNodeId) {
      return { verified: false, reason: 'Challenge nonce or verifierNodeId mismatch.' };
    }
    if (ch.expectedResponderNodeId && response.payload.responderNodeId !== ch.expectedResponderNodeId) {
      return { verified: false, reason: 'Responder nodeId does not match expected target.' };
    }
    if (this.isNodeRevoked(response.payload.responderNodeId, response.keyVersion)) {
      return { verified: false, reason: `Peer "${response.payload.responderNodeId}" is revoked.` };
    }
    if (options.expectedKeyVersion && response.keyVersion !== options.expectedKeyVersion) {
      return {
        verified: false,
        reason: `Challenge response keyVersion ${response.keyVersion} does not match expected ${options.expectedKeyVersion}.`,
      };
    }

    const sig = verifyDomainSignedEnvelope(response, 'sdim.fed.v1', pinnedPublicKeyPem);
    if (!sig.valid) {
      return { verified: false, reason: sig.reason };
    }

    // Consume single-use challenge ONLY on valid check (or burn on any matching attempt to stop brute force)
    pending.consumed = true;
    this.pendingChallenges.delete(challengeId);

    this.verifiedChallengeLiveness.set(response.payload.responderNodeId, {
      verifiedAt: new Date(nowMs).toISOString(),
      assuranceTier: response.payload.assuranceTier,
      hardwareBacked: response.payload.hardwareBacked,
    });

    return {
      verified: true,
      responderNodeId: response.payload.responderNodeId,
      assuranceTier: response.payload.assuranceTier,
    };
  }

  getPeerChallengeLiveness(nodeId: string) {
    return this.verifiedChallengeLiveness.get(nodeId) ?? null;
  }

  // --- Network-Independent Multi-Locator Roaming ---

  async updateLocalLocators(locators: SdimLocator[]): Promise<SignedSdimRoamingUpdate> {
    const km = this.ensureInitialized();
    const normalized = locators
      .filter((l) => l && typeof l.uri === 'string' && l.uri.trim().length > 0)
      .map((l) => ({
        transport: l.transport,
        uri: l.uri.trim(),
        priority: Math.max(0, Math.min(100, Math.round(l.priority ?? 50))),
        interfaceClass: l.interfaceClass,
        lastSeenAt: l.lastSeenAt || new Date().toISOString(),
        reachable: l.reachable ?? true,
      }))
      .sort((a, b) => b.priority - a.priority);

    this.lifecycle.locators = normalized;
    this.lifecycle.roamingSequence += 1;
    await this.persistLifecycle();

    const payload: SdimRoamingLocatorPayload = {
      nodeId: km.logicalNodeId,
      keyVersion: km.keyVersion,
      sequenceNumber: this.lifecycle.roamingSequence,
      capturedAt: new Date().toISOString(),
      locators: normalized,
    };
    return this.signDomainPayload('sdim.fed.v1', payload);
  }

  // --- Chained In-Place Key Rotation (Stable Logical Identity) ---

  async rotateOperationalKey(
    reason = 'Scheduled SDIM credential rotation',
    graceWindowSeconds = 300
  ): Promise<SdimKeyRotationRecord> {
    const km = this.ensureInitialized();
    if (this.lifecycle.lifecycleState === 'REVOKED' || this.lifecycle.lifecycleState === 'DECOMMISSIONED') {
      throw new Error(`Cannot rotate key while node is ${this.lifecycle.lifecycleState}.`);
    }

    this.lifecycle.lifecycleState = 'KEY_ROTATING';
    await this.persistLifecycle();

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const newPublicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const newPrivateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const nowIso = new Date().toISOString();
    const nextVersion = km.keyVersion + 1;

    const payload: SdimKeyRotationPayload = {
      logicalNodeId: km.logicalNodeId,
      fromKeyVersion: km.keyVersion,
      toKeyVersion: nextVersion,
      previousPublicKeyPem: km.publicKeyPem,
      newPublicKeyPem,
      rotatedAt: nowIso,
      reason,
      graceWindowSeconds: Math.max(0, Math.min(86400, graceWindowSeconds)),
    };

    const canonical = canonicalizeJson({ domain: 'sdim.lifecycle.v1', payload });
    const bytes = Buffer.from(canonical, 'utf8');
    const prevSig = crypto.sign(null, bytes, crypto.createPrivateKey(km.privateKeyPem));
    const newSig = crypto.sign(null, bytes, privateKey);
    const hwSig = km.hwRootPrivateKeyPem
      ? crypto.sign('sha256', bytes, crypto.createPrivateKey(km.hwRootPrivateKeyPem)).toString('base64')
      : undefined;

    const record: SdimKeyRotationRecord = {
      domain: 'sdim.lifecycle.v1',
      payload,
      payloadSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      previousKeySignatureBase64: prevSig.toString('base64'),
      newKeySignatureBase64: newSig.toString('base64'),
      hwRootSignatureBase64: hwSig,
    };

    const updated: SdimStoredKeyMaterial = {
      ...km,
      keyVersion: nextVersion,
      publicKeyPem: newPublicKeyPem,
      privateKeyPem: newPrivateKeyPem,
      rotatedAt: nowIso,
      previousPublicKeyPem: km.publicKeyPem,
      previousKeyExpiresAt:
        graceWindowSeconds > 0
          ? new Date(Date.now() + graceWindowSeconds * 1000).toISOString()
          : undefined,
    };

    await this.keyProvider.saveKeyMaterial(updated);
    this.keyMaterial = updated;

    this.rotationHistory.unshift(record);
    await this.storage.set(SDIM_ROTATION_LOG_NS, `rot_${nextVersion}_${Date.now()}`, record);

    this.lifecycle.lifecycleState = 'ENROLLED_ACTIVE';
    await this.persistLifecycle();
    return record;
  }

  listRotationHistory(): SdimKeyRotationRecord[] {
    return [...this.rotationHistory];
  }

  // --- Enrollment Tickets ---

  issueEnrollmentTicket(options: {
    label?: string;
    requiredMinTier?: SdimAssuranceTier;
    ttlSeconds?: number;
    maxUses?: number;
  } = {}): SdimEnrollmentTicket {
    const km = this.ensureInitialized();
    const nowMs = Date.now();
    const ttlMs = Math.max(30, Math.min(86400, options.ttlSeconds ?? 600)) * 1000;
    const payload: SdimEnrollmentTicketPayload = {
      ticketId: `sdim_tkt_${crypto.randomBytes(8).toString('hex')}`,
      issuerNodeId: km.logicalNodeId,
      label: options.label?.trim() || 'Operator Peer Enrollment Ticket',
      requiredMinTier: options.requiredMinTier ?? 'tier0_software',
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlMs).toISOString(),
      maxUses: Math.max(1, Math.min(20, options.maxUses ?? 1)),
    };
    const canonical = canonicalizeJson({ domain: 'sdim.lifecycle.v1', payload });
    const bytes = Buffer.from(canonical, 'utf8');
    const sig = crypto.sign(null, bytes, crypto.createPrivateKey(km.privateKeyPem));
    const ticket: SdimEnrollmentTicket = {
      domain: 'sdim.lifecycle.v1',
      payload,
      payloadSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      issuerPublicKeyPem: km.publicKeyPem,
      signatureBase64: sig.toString('base64'),
    };
    this.issuedTickets.set(payload.ticketId, { ticket, uses: 0 });
    return ticket;
  }

  consumeEnrollmentTicket(
    ticket: SdimEnrollmentTicket,
    candidateTier: SdimAssuranceTier
  ): { valid: boolean; reason?: string } {
    const km = this.ensureInitialized();
    const check = verifyEnrollmentTicket(ticket, km.publicKeyPem);
    if (!check.valid) return check;

    const tracked = this.issuedTickets.get(ticket.payload.ticketId);
    if (!tracked) {
      return { valid: false, reason: 'Enrollment ticket is not recognized by this issuer.' };
    }
    if (tracked.uses >= tracked.ticket.payload.maxUses) {
      return { valid: false, reason: 'Enrollment ticket has already been consumed.' };
    }
    if (!meetsMinimumAssuranceTier(candidateTier, ticket.payload.requiredMinTier)) {
      return {
        valid: false,
        reason: `Candidate hardware assurance tier "${candidateTier}" does not meet required minimum "${ticket.payload.requiredMinTier}".`,
      };
    }

    tracked.uses += 1;
    return { valid: true };
  }

  // --- Revocation & Compromise Containment ---

  async issueRevocationRecord(params: {
    targetNodeId: string;
    scope?: 'all_keys' | 'single_key_version';
    revokedKeyVersion?: number;
    reason: string;
  }): Promise<SdimRevocationRecord> {
    const km = this.ensureInitialized();
    this.lifecycle.revocationEpoch += 1;
    const payload: SdimRevocationPayload = {
      revocationId: `sdim_rev_${crypto.randomBytes(6).toString('hex')}`,
      targetNodeId: params.targetNodeId.trim(),
      scope: params.scope ?? 'all_keys',
      revokedKeyVersion: params.revokedKeyVersion,
      revocationEpoch: this.lifecycle.revocationEpoch,
      reason: params.reason.trim() || 'Operator/authority credential revocation',
      revokedByNodeId: km.logicalNodeId,
      revokedAt: new Date().toISOString(),
    };
    const canonical = canonicalizeJson({ domain: 'sdim.lifecycle.v1', payload });
    const bytes = Buffer.from(canonical, 'utf8');
    const sig = crypto.sign(null, bytes, crypto.createPrivateKey(km.privateKeyPem));
    const record: SdimRevocationRecord = {
      domain: 'sdim.lifecycle.v1',
      payload,
      payloadSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      authorityPublicKeyPem: km.publicKeyPem,
      signatureBase64: sig.toString('base64'),
    };
    await this.storeRevocation(record);
    if (payload.targetNodeId === km.logicalNodeId && payload.scope === 'all_keys') {
      this.lifecycle.lifecycleState = 'REVOKED';
    }
    await this.persistLifecycle();
    return record;
  }

  async ingestRevocationRecord(
    record: SdimRevocationRecord,
    expectedAuthorityPublicKeyPem?: string
  ): Promise<{ accepted: boolean; reason?: string }> {
    const check = verifyRevocationRecord(record, expectedAuthorityPublicKeyPem);
    if (!check.valid) {
      return { accepted: false, reason: check.reason };
    }
    await this.storeRevocation(record);
    if (record.payload.revocationEpoch > this.lifecycle.revocationEpoch) {
      this.lifecycle.revocationEpoch = record.payload.revocationEpoch;
    }
    if (
      this.keyMaterial &&
      record.payload.targetNodeId === this.keyMaterial.logicalNodeId &&
      record.payload.scope === 'all_keys'
    ) {
      this.lifecycle.lifecycleState = 'REVOKED';
    }
    await this.persistLifecycle();
    return { accepted: true };
  }

  private async storeRevocation(record: SdimRevocationRecord): Promise<void> {
    this.revocations.set(record.payload.revocationId, record);
    await this.storage.set(SDIM_REVOCATIONS_NS, record.payload.revocationId, record);
  }

  isNodeRevoked(nodeId: string, keyVersion?: number): boolean {
    for (const r of this.revocations.values()) {
      if (r.payload.targetNodeId !== nodeId) continue;
      if (r.payload.scope === 'all_keys') return true;
      if (
        r.payload.scope === 'single_key_version' &&
        typeof keyVersion === 'number' &&
        r.payload.revokedKeyVersion === keyVersion
      ) {
        return true;
      }
    }
    return false;
  }

  listRevocations(): SdimRevocationRecord[] {
    return Array.from(this.revocations.values()).sort((a, b) =>
      b.payload.revokedAt.localeCompare(a.payload.revokedAt)
    );
  }

  // --- Controlled Consent-Gated Remote Provisioning ---

  createProvisioningPackage(params: {
    targetNodeId: string;
    action: SdimProvisioningAction;
    provisioningSeq: number;
    requiresLocalConsent?: boolean;
    ttlSeconds?: number;
    parameters?: Record<string, unknown>;
  }): SdimProvisioningPackage {
    const km = this.ensureInitialized();
    const nowMs = Date.now();
    const ttlMs = Math.max(30, Math.min(86400, params.ttlSeconds ?? 900)) * 1000;
    const payload: SdimProvisioningPackagePayload = {
      packageId: `sdim_pkg_${crypto.randomBytes(6).toString('hex')}`,
      targetNodeId: params.targetNodeId.trim(),
      issuerNodeId: km.logicalNodeId,
      provisioningSeq: params.provisioningSeq,
      action: params.action,
      requiresLocalConsent: params.requiresLocalConsent ?? (params.action !== 'revoke_node'),
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlMs).toISOString(),
      parameters: params.parameters ?? {},
    };
    const canonical = canonicalizeJson({ domain: 'sdim.lifecycle.v1', payload });
    const bytes = Buffer.from(canonical, 'utf8');
    const sig = crypto.sign(null, bytes, crypto.createPrivateKey(km.privateKeyPem));
    return {
      domain: 'sdim.lifecycle.v1',
      payload,
      payloadSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      issuerPublicKeyPem: km.publicKeyPem,
      signatureBase64: sig.toString('base64'),
    };
  }

  async applyProvisioningPackage(
    pkg: SdimProvisioningPackage,
    expectedAuthorityPublicKeyPem: string,
    options: { localConsentGranted: boolean }
  ): Promise<{
    applied: boolean;
    lifecycleState: SdimLifecycleState;
    rotationRecord?: SdimKeyRotationRecord;
    reason: string;
  }> {
    const km = this.ensureInitialized();
    const check = verifyProvisioningPackage(
      pkg,
      expectedAuthorityPublicKeyPem,
      km.logicalNodeId,
      this.lifecycle.lastProvisioningSeq
    );
    if (!check.valid) {
      return {
        applied: false,
        lifecycleState: this.lifecycle.lifecycleState,
        reason: check.reason ?? 'Provisioning package failed verification.',
      };
    }

    if (pkg.payload.requiresLocalConsent && !options.localConsentGranted) {
      return {
        applied: false,
        lifecycleState: this.lifecycle.lifecycleState,
        reason: `Provisioning action "${pkg.payload.action}" requires explicit local device/operator consent.`,
      };
    }

    this.lifecycle.lastProvisioningSeq = pkg.payload.provisioningSeq;
    let rotationRecord: SdimKeyRotationRecord | undefined;

    switch (pkg.payload.action) {
      case 'schedule_key_rotation': {
        rotationRecord = await this.rotateOperationalKey(
          String(pkg.payload.parameters.reason ?? 'Controlled remote provisioning key rotation')
        );
        break;
      }
      case 'update_locators': {
        const locs = Array.isArray(pkg.payload.parameters.locators)
          ? (pkg.payload.parameters.locators as SdimLocator[])
          : [];
        await this.updateLocalLocators(locs);
        break;
      }
      case 'suspend_node': {
        this.lifecycle.lifecycleState = 'SUSPENDED';
        await this.persistLifecycle();
        break;
      }
      case 'resume_node': {
        if (this.lifecycle.lifecycleState === 'REVOKED' || this.lifecycle.lifecycleState === 'DECOMMISSIONED') {
          return {
            applied: false,
            lifecycleState: this.lifecycle.lifecycleState,
            reason: `Cannot resume a ${this.lifecycle.lifecycleState} device identity.`,
          };
        }
        this.lifecycle.lifecycleState = 'ENROLLED_ACTIVE';
        await this.persistLifecycle();
        break;
      }
      case 'revoke_node': {
        this.lifecycle.lifecycleState = 'REVOKED';
        await this.persistLifecycle();
        break;
      }
      case 'decommission_node': {
        this.lifecycle.lifecycleState = 'DECOMMISSIONED';
        await this.persistLifecycle();
        break;
      }
      case 'enroll_trust_anchor': {
        if (this.lifecycle.lifecycleState === 'UNPROVISIONED' || this.lifecycle.lifecycleState === 'BOOTSTRAPPING') {
          this.lifecycle.lifecycleState = 'ENROLLED_ACTIVE';
        }
        await this.persistLifecycle();
        break;
      }
    }

    return {
      applied: true,
      lifecycleState: this.lifecycle.lifecycleState,
      rotationRecord,
      reason: `Applied signed provisioning package #${pkg.payload.provisioningSeq} (${pkg.payload.action}).`,
    };
  }

  getOverviewSnapshot() {
    const km = this.ensureInitialized();
    const attestation = this.getAttestation();
    return {
      sdimVersion: SDIM_SPEC_VERSION,
      logicalNodeId: km.logicalNodeId,
      keyVersion: km.keyVersion,
      publicKeyPem: km.publicKeyPem,
      createdAt: km.createdAt,
      rotatedAt: km.rotatedAt ?? null,
      lifecycleState: this.lifecycle.lifecycleState,
      revocationEpoch: this.lifecycle.revocationEpoch,
      lastProvisioningSeq: this.lifecycle.lastProvisioningSeq,
      assuranceTier: attestation.assuranceTier,
      assuranceWeight: computeAssuranceWeight(attestation.assuranceTier),
      hardwareBacked: attestation.hardwareBacked,
      attestation,
      locators: this.getLocators(),
      securityDomains: ['sdim.lifecycle.v1', 'sdim.fed.v1', 'sdim.arb.v1', 'sdim.hw.v1'] as SdimSecurityDomain[],
      rotationHistory: this.listRotationHistory().slice(0, 20),
      revocations: this.listRevocations().slice(0, 50),
      activeChallengeCount: this.pendingChallenges.size,
      activeTicketCount: this.issuedTickets.size,
      verifiedPeerLiveness: Array.from(this.verifiedChallengeLiveness.entries()).map(([nodeId, info]) => ({
        nodeId,
        ...info,
      })),
    };
  }
}
