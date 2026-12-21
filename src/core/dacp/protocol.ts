import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';

export const DACP_SPEC_VERSION = 1;
export const DACP_MAX_MANIFEST_BYTES = 2048;
export const DACP_MAX_DELEGATION_DEPTH = 1;

// ============================================================================
// Core Authority Scope Bitmask (Section 7.2 — Scoped vs Global Revocation)
// ============================================================================
export const DACP_SCOPE = {
  SENSING: 0x0001,
  ACTUATION: 0x0002,
  COMMUNICATION: 0x0004,
  ADMINISTRATIVE: 0x0008,
  GLOBAL_IDENTITY: 0x8000,
} as const;

export type DacpRole = 'owner' | 'administrator' | 'operator' | 'guest' | 'autonomous_device';

export type DacpLifecyclePhase =
  | 'phase1_first_contact'
  | 'phase2_identity_verification'
  | 'phase3_physical_trust'
  | 'phase4_authority_establishment'
  | 'phase5_capability_negotiation'
  | 'phase6_operational_execution'
  | 'phase7_recovery'
  | 'phase8_re_enrolment';

export type DacpCapabilityTier = 'core' | 'extended' | 'vendor';

// ============================================================================
// Module 1: Identity, Challenge-Response & Physical Trust Anchor (Relay-Safe)
// ============================================================================

export interface DacpKeyPair {
  deviceId: string;
  publicKeyPem: string;
  privateKeyPem: string;
  publicKeyId: string;
}

export function deriveKeyId(publicKeyPem: string): string {
  const der = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('hex').slice(0, 32);
}

export function createDacpKeyPair(label = 'dev'): DacpKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyId = deriveKeyId(publicKeyPem);
  return {
    deviceId: `dacp:${label}:${publicKeyId.slice(0, 16)}`,
    publicKeyPem,
    privateKeyPem,
    publicKeyId,
  };
}

export function signBytes(privateKeyPem: string, data: Buffer): Buffer {
  return crypto.sign(null, data, crypto.createPrivateKey(privateKeyPem));
}

export function verifyBytes(publicKeyPem: string, data: Buffer, signature: Buffer): boolean {
  try {
    return crypto.verify(null, data, crypto.createPublicKey(publicKeyPem), signature);
  } catch {
    return false;
  }
}

export interface DacpAuthChallenge {
  challengeId: string;
  nonceHex: string;
  issuedAtMs: number;
  expiresAtMs: number;
}

export interface DacpChallengeProof {
  challengeId: string;
  nonceHex: string;
  responderDeviceId: string;
  publicKeyPem: string;
  signatureHex: string;
}

export function issueDacpChallenge(ttlMs = 30_000): DacpAuthChallenge {
  const now = Date.now();
  return {
    challengeId: `ch_${crypto.randomBytes(8).toString('hex')}`,
    nonceHex: crypto.randomBytes(32).toString('hex'),
    issuedAtMs: now,
    expiresAtMs: now + Math.max(1000, Math.min(300_000, ttlMs)),
  };
}

export function answerDacpChallenge(identity: DacpKeyPair, challenge: DacpAuthChallenge): DacpChallengeProof {
  const payload = Buffer.from(
    `DACP_CHALLENGE_V1|${challenge.challengeId}|${challenge.nonceHex}|${identity.deviceId}`,
    'utf8'
  );
  return {
    challengeId: challenge.challengeId,
    nonceHex: challenge.nonceHex,
    responderDeviceId: identity.deviceId,
    publicKeyPem: identity.publicKeyPem,
    signatureHex: signBytes(identity.privateKeyPem, payload).toString('hex'),
  };
}

export function verifyDacpChallengeProof(
  challenge: DacpAuthChallenge,
  proof: DacpChallengeProof,
  nowMs = Date.now()
): { valid: boolean; publicKeyId?: string; reason?: string } {
  if (nowMs > challenge.expiresAtMs) {
    return { valid: false, reason: 'Challenge expired.' };
  }
  if (proof.challengeId !== challenge.challengeId || proof.nonceHex !== challenge.nonceHex) {
    return { valid: false, reason: 'Challenge ID or nonce mismatch.' };
  }
  const payload = Buffer.from(
    `DACP_CHALLENGE_V1|${challenge.challengeId}|${challenge.nonceHex}|${proof.responderDeviceId}`,
    'utf8'
  );
  const sigBuf = Buffer.from(proof.signatureHex, 'hex');
  if (!verifyBytes(proof.publicKeyPem, payload, sigBuf)) {
    return { valid: false, reason: 'Invalid Ed25519 challenge-response signature.' };
  }
  return { valid: true, publicKeyId: deriveKeyId(proof.publicKeyPem) };
}

export interface PhysicalTrustAnchorEvidence {
  method: 'physical_button' | 'nfc_tap' | 'led_confirmation' | 'audio_proximity';
  measuredRoundTripMs: number;
  humanConfirmedOutOfBand: boolean;
  confirmationCodeMatched: boolean;
}

/**
 * Verifies first-time physical trust anchor while enforcing Section 2 relay-attack mitigation:
 * NFC or audio proximity ALONE is NEVER sufficient proof of physical proximity.
 */
export function verifyPhysicalTrustAnchor(evidence: PhysicalTrustAnchorEvidence): {
  trusted: boolean;
  relaySuspected: boolean;
  reason: string;
} {
  if (!evidence.humanConfirmedOutOfBand || !evidence.confirmationCodeMatched) {
    return {
      trusted: false,
      relaySuspected: evidence.method === 'nfc_tap' || evidence.method === 'audio_proximity',
      reason:
        'Physical trust rejected: NFC/audio proximity alone is insufficient without human-perceptible out-of-band confirmation.',
    };
  }
  const maxAllowedRttMs =
    evidence.method === 'nfc_tap' ? 25 : evidence.method === 'audio_proximity' ? 40 : 500;
  if (!Number.isFinite(evidence.measuredRoundTripMs) || evidence.measuredRoundTripMs < 0 || evidence.measuredRoundTripMs > maxAllowedRttMs) {
    return {
      trusted: false,
      relaySuspected: true,
      reason: `Relay attack suspected: measured proximity RTT ${evidence.measuredRoundTripMs}ms exceeds strict bound (${maxAllowedRttMs}ms) for ${evidence.method}.`,
    };
  }
  return {
    trusted: true,
    relaySuspected: false,
    reason: `Physical trust anchor verified via ${evidence.method} (RTT=${evidence.measuredRoundTripMs}ms, human confirmation matched).`,
  };
}

// ============================================================================
// Module 2 & 3: Deterministic Binary TLV Codec, 3-Tier Vocabulary & Discovery
// ============================================================================

export interface DacpCapabilityDescriptor {
  capabilityCode: number; // Core: 0x0001..0x0FFF, Extended: 0x1000..0x7FFF, Vendor: 0x8000..0xFFFF
  tier: DacpCapabilityTier;
  requiredResourceMask: number; // uint32 core resource bitfield
  availableResourceMask: number; // uint32 currently available bitfield
  requiredPermissionMask: number; // uint32 DACP_SCOPE bitmask
  vendorNamespace?: string; // only allowed for Vendor tier
}

export interface DacpCapabilityManifest {
  protocolVersion: number;
  deviceId: string;
  sequenceNumber: number;
  expiresAtMs: number;
  capabilities: DacpCapabilityDescriptor[];
  optionalExtensions?: Array<{ tag: number; value: Buffer }>; // tag >= 0x80 safely ignorable
}

export function classifyCapabilityTier(code: number): DacpCapabilityTier {
  if (code >= 0x0001 && code <= 0x0fff) return 'core';
  if (code >= 0x1000 && code <= 0x7fff) return 'extended';
  return 'vendor';
}

function writeTlv(tag: number, value: Buffer): Buffer {
  if (value.length > 0xffff) throw new Error(`TLV field too large (${value.length} bytes).`);
  const hdr = Buffer.alloc(3);
  hdr.writeUInt8(tag & 0xff, 0);
  hdr.writeUInt16BE(value.length, 1);
  return Buffer.concat([hdr, value]);
}

/**
 * Deterministic compact binary TLV encoder for Capability Manifests (Section 4.1).
 * Magic: 'DCMV' (4 bytes) + Version (1 byte) + TLV sequence.
 */
export function encodeCapabilityManifestTlv(manifest: DacpCapabilityManifest): Buffer {
  if (manifest.protocolVersion !== DACP_SPEC_VERSION) {
    throw new Error(`Unsupported DACP manifest version ${manifest.protocolVersion}.`);
  }
  const chunks: Buffer[] = [Buffer.from('DCMV', 'ascii'), Buffer.from([manifest.protocolVersion])];

  // Tag 0x01: deviceId
  chunks.push(writeTlv(0x01, Buffer.from(manifest.deviceId, 'utf8')));
  // Tag 0x02: sequenceNumber (uint32)
  const seqBuf = Buffer.alloc(4);
  seqBuf.writeUInt32BE(manifest.sequenceNumber >>> 0, 0);
  chunks.push(writeTlv(0x02, seqBuf));
  // Tag 0x03: expiresAtMs (uint64)
  const expBuf = Buffer.alloc(8);
  expBuf.writeBigUInt64BE(BigInt(Math.max(0, Math.floor(manifest.expiresAtMs))), 0);
  chunks.push(writeTlv(0x03, expBuf));

  // Tag 0x10: capability entries (14-byte fixed core binary record + optional vendor namespace)
  for (const cap of manifest.capabilities) {
    const derivedTier = classifyCapabilityTier(cap.capabilityCode);
    if (cap.tier === 'vendor' && derivedTier !== 'vendor') {
      throw new Error(
        `Vendor extension code 0x${cap.capabilityCode.toString(16)} attempted to redefine Core/Extended tier.`
      );
    }
    if (cap.tier !== derivedTier) {
      throw new Error(
        `Capability code 0x${cap.capabilityCode.toString(16)} tier mismatch (expected ${derivedTier}, got ${cap.tier}).`
      );
    }
    const fixed = Buffer.alloc(14);
    fixed.writeUInt16BE(cap.capabilityCode & 0xffff, 0);
    fixed.writeUInt32BE(cap.requiredResourceMask >>> 0, 2);
    fixed.writeUInt32BE(cap.availableResourceMask >>> 0, 6);
    fixed.writeUInt32BE(cap.requiredPermissionMask >>> 0, 10);
    const nsBuf =
      cap.tier === 'vendor' && cap.vendorNamespace ? Buffer.from(cap.vendorNamespace, 'utf8') : Buffer.alloc(0);
    chunks.push(writeTlv(0x10, Buffer.concat([fixed, nsBuf])));
  }

  for (const ext of manifest.optionalExtensions ?? []) {
    if (ext.tag < 0x80 || ext.tag > 0xff) {
      throw new Error('Optional TLV extension tags must be in range 0x80..0xFF.');
    }
    chunks.push(writeTlv(ext.tag, ext.value));
  }

  const out = Buffer.concat(chunks);
  if (out.length > DACP_MAX_MANIFEST_BYTES) {
    throw new Error(`Capability manifest exceeds hard bound of ${DACP_MAX_MANIFEST_BYTES} bytes.`);
  }
  return out;
}

/**
 * Strict deterministic TLV decoder: safely ignores unknown optional extensions (tag >= 0x80),
 * strictly rejects truncated/corrupted frames, unknown mandatory tags, or oversized manifests.
 */
export function decodeCapabilityManifestTlv(buf: Buffer): {
  valid: boolean;
  manifest?: DacpCapabilityManifest;
  ignoredOptionalTags: number[];
  reason?: string;
} {
  if (!Buffer.isBuffer(buf) || buf.length < 5) {
    return { valid: false, ignoredOptionalTags: [], reason: 'Malformed manifest: frame shorter than 5-byte header.' };
  }
  if (buf.length > DACP_MAX_MANIFEST_BYTES) {
    return {
      valid: false,
      ignoredOptionalTags: [],
      reason: `Manifest exceeds maximum bounded size (${DACP_MAX_MANIFEST_BYTES} bytes).`,
    };
  }
  if (buf.subarray(0, 4).toString('ascii') !== 'DCMV') {
    return { valid: false, ignoredOptionalTags: [], reason: 'Malformed manifest: invalid magic header.' };
  }
  const protocolVersion = buf.readUInt8(4);
  if (protocolVersion !== DACP_SPEC_VERSION) {
    return { valid: false, ignoredOptionalTags: [], reason: `Incompatible protocol version ${protocolVersion}.` };
  }

  let offset = 5;
  let deviceId: string | undefined;
  let sequenceNumber: number | undefined;
  let expiresAtMs: number | undefined;
  const capabilities: DacpCapabilityDescriptor[] = [];
  const ignoredOptionalTags: number[] = [];

  while (offset < buf.length) {
    if (offset + 3 > buf.length) {
      return { valid: false, ignoredOptionalTags, reason: 'Malformed TLV: truncated tag/length header.' };
    }
    const tag = buf.readUInt8(offset);
    const len = buf.readUInt16BE(offset + 1);
    offset += 3;
    if (offset + len > buf.length) {
      return { valid: false, ignoredOptionalTags, reason: `Malformed TLV: field 0x${tag.toString(16)} truncated.` };
    }
    const val = buf.subarray(offset, offset + len);
    offset += len;

    if (tag === 0x01) {
      deviceId = val.toString('utf8');
    } else if (tag === 0x02) {
      if (len !== 4) return { valid: false, ignoredOptionalTags, reason: 'Malformed sequenceNumber field.' };
      sequenceNumber = val.readUInt32BE(0);
    } else if (tag === 0x03) {
      if (len !== 8) return { valid: false, ignoredOptionalTags, reason: 'Malformed expiresAtMs field.' };
      expiresAtMs = Number(val.readBigUInt64BE(0));
    } else if (tag === 0x10) {
      if (len < 14) return { valid: false, ignoredOptionalTags, reason: 'Malformed capability record (<14 bytes).' };
      const code = val.readUInt16BE(0);
      const tier = classifyCapabilityTier(code);
      const ns = len > 14 ? val.subarray(14).toString('utf8') : undefined;
      if (tier !== 'vendor' && ns) {
        return { valid: false, ignoredOptionalTags, reason: 'Non-vendor capability cannot carry vendor namespace.' };
      }
      capabilities.push({
        capabilityCode: code,
        tier,
        requiredResourceMask: val.readUInt32BE(2),
        availableResourceMask: val.readUInt32BE(6),
        requiredPermissionMask: val.readUInt32BE(10),
        ...(ns ? { vendorNamespace: ns } : {}),
      });
    } else if (tag >= 0x80) {
      ignoredOptionalTags.push(tag);
    } else {
      return {
        valid: false,
        ignoredOptionalTags,
        reason: `Unknown mandatory TLV tag 0x${tag.toString(16)} rejected fail-closed.`,
      };
    }
  }

  if (!deviceId || sequenceNumber === undefined || expiresAtMs === undefined) {
    return { valid: false, ignoredOptionalTags, reason: 'Manifest missing mandatory identity/sequence/expiry fields.' };
  }

  return {
    valid: true,
    ignoredOptionalTags,
    manifest: { protocolVersion, deviceId, sequenceNumber, expiresAtMs, capabilities },
  };
}

export interface SignedDiscoveryAdvertisement {
  protocolVersion: number;
  transport: 'bluetooth' | 'wifi' | 'nfc' | 'audio' | 'lan_local' | 'usb';
  deviceId: string;
  publicKeyPem: string;
  sequenceNumber: number;
  expiresAtMs: number;
  manifestTlvBase64: string;
  signatureHex: string;
}

export function createDiscoveryAdvertisement(
  identity: DacpKeyPair,
  manifest: DacpCapabilityManifest,
  transport: SignedDiscoveryAdvertisement['transport']
): SignedDiscoveryAdvertisement {
  const tlv = encodeCapabilityManifestTlv(manifest);
  const signingData = Buffer.concat([
    Buffer.from(`DACP_ADV_V1|${transport}|${identity.deviceId}|${manifest.sequenceNumber}|${manifest.expiresAtMs}|`, 'utf8'),
    tlv,
  ]);
  return {
    protocolVersion: DACP_SPEC_VERSION,
    transport,
    deviceId: identity.deviceId,
    publicKeyPem: identity.publicKeyPem,
    sequenceNumber: manifest.sequenceNumber,
    expiresAtMs: manifest.expiresAtMs,
    manifestTlvBase64: tlv.toString('base64'),
    signatureHex: signBytes(identity.privateKeyPem, signingData).toString('hex'),
  };
}

// ============================================================================
// Module 4: Intent Relay & Deterministic Versioned Routing (Fail-Closed)
// ============================================================================

export interface DacpIntentRequest {
  intentId: string;
  requiredCapabilityCode: number;
  requiredPermissionScope: number;
  priority: number; // 1..100
  expiresAtMs: number;
  stateEpoch: number;
}

export interface DacpRoutingCandidateSnapshot {
  deviceId: string;
  stateEpoch: number;
  snapshotVersion: number;
  snapshotDigest: string;
  capturedAtMs: number;
  expiresAtMs: number;
  hasCapability: boolean;
  permissionAuthorized: boolean;
  resourcesAvailable: boolean;
  deviceAvailable: boolean;
  linkQualityPct: number; // 0..100
  energyLevelPct: number; // 0..100
  latencyMs: number;
}

export interface DacpDeterministicRoutingResult {
  scoringVersion: 'dacp.route.v1';
  decided: boolean;
  failedClosed: boolean;
  conflictDetected: boolean;
  conflictReason?: string;
  selectedDeviceId?: string;
  rankedCandidates: Array<{
    deviceId: string;
    score: number;
    eligible: boolean;
    reason?: string;
  }>;
}

/**
 * Deterministic versioned routing function (Section 5.1).
 * Identical inputs always yield identical rankings across independent vendor implementations.
 * Conflicting state snapshots for the same device/epoch FAIL CLOSED and refuse to pick a fallback winner.
 */
export function routeIntentDeterministically(
  intent: DacpIntentRequest,
  snapshots: DacpRoutingCandidateSnapshot[],
  nowMs = Date.now(),
  maxFreshnessMs = 60_000
): DacpDeterministicRoutingResult {
  if (nowMs > intent.expiresAtMs) {
    return {
      scoringVersion: 'dacp.route.v1',
      decided: false,
      failedClosed: true,
      conflictDetected: false,
      conflictReason: 'Intent expired prior to routing.',
      rankedCandidates: [],
    };
  }

  // Detect conflicting state snapshots for the same deviceId & epoch
  const byDevice = new Map<string, DacpRoutingCandidateSnapshot>();
  for (const snap of snapshots) {
    const existing = byDevice.get(snap.deviceId);
    if (existing) {
      if (
        existing.stateEpoch === snap.stateEpoch &&
        existing.snapshotVersion === snap.snapshotVersion &&
        existing.snapshotDigest !== snap.snapshotDigest
      ) {
        return {
          scoringVersion: 'dacp.route.v1',
          decided: false,
          failedClosed: true,
          conflictDetected: true,
          conflictReason: `Conflicting state snapshots for device "${snap.deviceId}" at epoch ${snap.stateEpoch} v${snap.snapshotVersion} (${existing.snapshotDigest.slice(0, 10)} vs ${snap.snapshotDigest.slice(0, 10)}). Privileged execution blocked fail-closed; administrator review required.`,
          rankedCandidates: [],
        };
      }
      if (snap.snapshotVersion > existing.snapshotVersion) {
        byDevice.set(snap.deviceId, snap);
      }
    } else {
      byDevice.set(snap.deviceId, snap);
    }
  }

  const ranked = Array.from(byDevice.values()).map((s) => {
    if (nowMs > s.expiresAtMs || nowMs - s.capturedAtMs > maxFreshnessMs) {
      return { deviceId: s.deviceId, score: -1, eligible: false, latencyMs: s.latencyMs, reason: 'State snapshot expired or stale.' };
    }
    if (!s.hasCapability) {
      return { deviceId: s.deviceId, score: -1, eligible: false, latencyMs: s.latencyMs, reason: 'Capability unsupported.' };
    }
    if (!s.permissionAuthorized) {
      return { deviceId: s.deviceId, score: -1, eligible: false, latencyMs: s.latencyMs, reason: 'Permission not granted locally.' };
    }
    if (!s.resourcesAvailable || !s.deviceAvailable) {
      return { deviceId: s.deviceId, score: -1, eligible: false, latencyMs: s.latencyMs, reason: 'Resources or device unavailable.' };
    }
    // Deterministic integer-scaled scoring (avoids cross-language IEEE754 drift)
    const linkScore = Math.max(0, Math.min(100, Math.round(s.linkQualityPct))) * 40;
    const energyScore = Math.max(0, Math.min(100, Math.round(s.energyLevelPct))) * 25;
    const latencyPenalty = Math.min(2500, Math.max(0, Math.round(s.latencyMs)) * 5);
    const priorityBoost = Math.max(1, Math.min(100, Math.round(intent.priority))) * 10;
    const score = linkScore + energyScore + priorityBoost - latencyPenalty;
    return { deviceId: s.deviceId, score, eligible: true, latencyMs: s.latencyMs };
  });

  // Deterministic tie-breaking: eligible -> score desc -> latency asc -> deviceId lexicographical asc
  ranked.sort((a, b) => {
    if (a.eligible !== b.eligible) return a.eligible ? -1 : 1;
    if (b.score !== a.score) return b.score - a.score;
    if (a.latencyMs !== b.latencyMs) return a.latencyMs - b.latencyMs;
    return a.deviceId.localeCompare(b.deviceId);
  });

  const winner = ranked.find((r) => r.eligible);
  return {
    scoringVersion: 'dacp.route.v1',
    decided: Boolean(winner),
    failedClosed: !winner,
    conflictDetected: false,
    selectedDeviceId: winner?.deviceId,
    rankedCandidates: ranked.map(({ deviceId, score, eligible, reason }) => ({
      deviceId,
      score,
      eligible,
      ...(reason ? { reason } : {}),
    })),
  };
}

// ============================================================================
// Module 6: Authority Revocation Record (ARR) TLV & Push+Pull Ledger
// ============================================================================

export interface AuthorityRevocationRecord {
  protocolVersion: number;
  issuerDeviceId: string;
  issuerPublicKeyPem: string;
  revokedPublicKeyId: string;
  authorityScopeBitmask: number; // DACP_SCOPE bitmask (no mandatory affectedDeviceId!)
  sequenceNumber: number;
  effectiveAtMs: number;
  previousHashHex: string; // 64-char SHA-256 hex of previous ARR or '0'*64 genesis
  reasonCode: number;
  recordHashHex: string;
  signatureHex: string;
}

export function computeArrCanonicalBytes(arr: Omit<AuthorityRevocationRecord, 'recordHashHex' | 'signatureHex'>): Buffer {
  const chunks: Buffer[] = [Buffer.from('DARR', 'ascii'), Buffer.from([arr.protocolVersion])];
  chunks.push(writeTlv(0x01, Buffer.from(arr.issuerDeviceId, 'utf8')));
  chunks.push(writeTlv(0x02, Buffer.from(arr.revokedPublicKeyId, 'utf8')));
  const scopeBuf = Buffer.alloc(4);
  scopeBuf.writeUInt32BE(arr.authorityScopeBitmask >>> 0, 0);
  chunks.push(writeTlv(0x03, scopeBuf));
  const seqBuf = Buffer.alloc(4);
  seqBuf.writeUInt32BE(arr.sequenceNumber >>> 0, 0);
  chunks.push(writeTlv(0x04, seqBuf));
  const effBuf = Buffer.alloc(8);
  effBuf.writeBigUInt64BE(BigInt(Math.max(0, Math.floor(arr.effectiveAtMs))), 0);
  chunks.push(writeTlv(0x05, effBuf));
  chunks.push(writeTlv(0x06, Buffer.from(arr.previousHashHex, 'hex')));
  const rcBuf = Buffer.alloc(2);
  rcBuf.writeUInt16BE(arr.reasonCode & 0xffff, 0);
  chunks.push(writeTlv(0x07, rcBuf));
  return Buffer.concat(chunks);
}

export function createSignedArr(
  issuer: DacpKeyPair,
  params: {
    revokedPublicKeyId: string;
    authorityScopeBitmask: number;
    sequenceNumber: number;
    previousHashHex: string;
    reasonCode: number;
    effectiveAtMs?: number;
  }
): AuthorityRevocationRecord {
  const base = {
    protocolVersion: DACP_SPEC_VERSION,
    issuerDeviceId: issuer.deviceId,
    issuerPublicKeyPem: issuer.publicKeyPem,
    revokedPublicKeyId: params.revokedPublicKeyId,
    authorityScopeBitmask: params.authorityScopeBitmask >>> 0,
    sequenceNumber: params.sequenceNumber,
    effectiveAtMs: params.effectiveAtMs ?? Date.now(),
    previousHashHex: params.previousHashHex,
    reasonCode: params.reasonCode,
  };
  const tlv = computeArrCanonicalBytes(base);
  const recordHashHex = crypto.createHash('sha256').update(tlv).digest('hex');
  const signatureHex = signBytes(issuer.privateKeyPem, tlv).toString('hex');
  return { ...base, recordHashHex, signatureHex };
}

export function encodeArrTlv(arr: AuthorityRevocationRecord): Buffer {
  const body = computeArrCanonicalBytes(arr);
  return Buffer.concat([
    body,
    writeTlv(0x08, Buffer.from(arr.issuerPublicKeyPem, 'utf8')),
    writeTlv(0x09, Buffer.from(arr.signatureHex, 'hex')),
  ]);
}

export function decodeArrTlv(buf: Buffer): { valid: boolean; record?: AuthorityRevocationRecord; reason?: string } {
  if (!Buffer.isBuffer(buf) || buf.length < 5 || buf.subarray(0, 4).toString('ascii') !== 'DARR') {
    return { valid: false, reason: 'Invalid ARR magic header.' };
  }
  const protocolVersion = buf.readUInt8(4);
  if (protocolVersion !== DACP_SPEC_VERSION) {
    return { valid: false, reason: `Unsupported ARR version ${protocolVersion}.` };
  }
  let offset = 5;
  const fields = new Map<number, Buffer>();
  while (offset < buf.length) {
    if (offset + 3 > buf.length) return { valid: false, reason: 'Truncated ARR TLV header.' };
    const tag = buf.readUInt8(offset);
    const len = buf.readUInt16BE(offset + 1);
    offset += 3;
    if (offset + len > buf.length) return { valid: false, reason: 'Truncated ARR TLV payload.' };
    fields.set(tag, buf.subarray(offset, offset + len));
    offset += len;
  }
  for (const req of [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]) {
    if (!fields.has(req)) return { valid: false, reason: `ARR missing mandatory tag 0x${req.toString(16)}.` };
  }
  const base = {
    protocolVersion,
    issuerDeviceId: fields.get(0x01)!.toString('utf8'),
    revokedPublicKeyId: fields.get(0x02)!.toString('utf8'),
    authorityScopeBitmask: fields.get(0x03)!.readUInt32BE(0),
    sequenceNumber: fields.get(0x04)!.readUInt32BE(0),
    effectiveAtMs: Number(fields.get(0x05)!.readBigUInt64BE(0)),
    previousHashHex: fields.get(0x06)!.toString('hex'),
    reasonCode: fields.get(0x07)!.readUInt16BE(0),
    issuerPublicKeyPem: fields.get(0x08)!.toString('utf8'),
  };
  const canonical = computeArrCanonicalBytes(base);
  const recordHashHex = crypto.createHash('sha256').update(canonical).digest('hex');
  const signatureHex = fields.get(0x09)!.toString('hex');
  return { valid: true, record: { ...base, recordHashHex, signatureHex } };
}

// ============================================================================
// Module 7: Shamir Threshold Secret Sharing over GF(256) (AES polynomial 0x11b)
// ============================================================================

const GF256_EXP = new Uint8Array(512);
const GF256_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF256_EXP[i] = x;
    GF256_LOG[x] = i;
    // Generator 3 in GF(2^8) with Rijndael polynomial x^8 + x^4 + x^3 + x + 1 (0x11b)
    const x2 = (x << 1) ^ (x & 0x80 ? 0x1b : 0);
    x = (x2 ^ x) & 0xff;
  }
  for (let i = 255; i < 512; i++) GF256_EXP[i] = GF256_EXP[i - 255]!;
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF256_EXP[GF256_LOG[a]! + GF256_LOG[b]!]!;
}

function gfDiv(a: number, b: number): number {
  if (b === 0) throw new Error('GF(256) division by zero.');
  if (a === 0) return 0;
  return GF256_EXP[GF256_LOG[a]! + 255 - GF256_LOG[b]!]!;
}

export interface ShamirRecoveryShare {
  shareEpoch: number;
  shareIndex: number; // 1..255
  threshold: number;
  totalShares: number;
  custodianId: string;
  dataHex: string;
  secretFingerprintSha256: string;
}

/**
 * Cryptographically splits a secret across N independently controlled shares with threshold K
 * using Shamir Secret Sharing over GF(256). Any K-1 shares reveal zero information.
 */
export function shamirSplitSecret(
  secret: Buffer,
  threshold: number,
  custodians: string[],
  shareEpoch = 1
): ShamirRecoveryShare[] {
  const totalShares = custodians.length;
  if (threshold < 2 || totalShares < threshold || totalShares > 255) {
    throw new Error(`Invalid Shamir threshold ${threshold}-of-${totalShares} (requires 2 <= K <= N <= 255).`);
  }
  if (new Set(custodians).size !== custodians.length) {
    throw new Error('Recovery share custodians must be distinct and independently controlled.');
  }
  const secretFingerprintSha256 = crypto.createHash('sha256').update(secret).digest('hex');
  const shareBuffers = Array.from({ length: totalShares }, () => Buffer.alloc(secret.length));

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    const coeffs = new Uint8Array(threshold);
    coeffs[0] = secret[byteIdx]!;
    const rand = crypto.randomBytes(threshold - 1);
    for (let c = 1; c < threshold; c++) coeffs[c] = rand[c - 1]!;

    for (let s = 0; s < totalShares; s++) {
      const x = s + 1;
      let y = 0;
      for (let c = threshold - 1; c >= 0; c--) {
        y = gfMul(y, x) ^ coeffs[c]!;
      }
      shareBuffers[s]![byteIdx] = y;
    }
  }

  return shareBuffers.map((buf, idx) => ({
    shareEpoch,
    shareIndex: idx + 1,
    threshold,
    totalShares,
    custodianId: custodians[idx]!,
    dataHex: buf.toString('hex'),
    secretFingerprintSha256,
  }));
}

/**
 * Reconstructs the secret from >= K valid distinct Shamir shares using Lagrange interpolation at x=0.
 */
export function shamirReconstructSecret(shares: ShamirRecoveryShare[]): Buffer {
  if (shares.length < 2) {
    throw new Error('Threshold recovery rejected: at least 2 distinct shares are required.');
  }
  const expectedThreshold = shares[0]!.threshold;
  const expectedEpoch = shares[0]!.shareEpoch;
  if (shares.length < expectedThreshold) {
    throw new Error(`Insufficient recovery quorum: received ${shares.length} share(s), need ${expectedThreshold}.`);
  }
  const uniqueIndices = new Set<number>();
  const uniqueCustodians = new Set<string>();
  for (const sh of shares) {
    if (sh.shareEpoch !== expectedEpoch) {
      throw new Error('Recovery shares belong to mismatched share epochs.');
    }
    if (uniqueIndices.has(sh.shareIndex) || uniqueCustodians.has(sh.custodianId)) {
      throw new Error('Duplicate share index or custodian submitted; shares must be independently controlled.');
    }
    uniqueIndices.add(sh.shareIndex);
    uniqueCustodians.add(sh.custodianId);
  }

  const subset = shares.slice(0, expectedThreshold);
  const rawBufs = subset.map((s) => Buffer.from(s.dataHex, 'hex'));
  const len = rawBufs[0]!.length;
  if (rawBufs.some((b) => b.length !== len)) {
    throw new Error('Recovery share byte lengths do not match.');
  }

  const secret = Buffer.alloc(len);
  for (let byteIdx = 0; byteIdx < len; byteIdx++) {
    let val = 0;
    for (let i = 0; i < subset.length; i++) {
      const xi = subset[i]!.shareIndex;
      const yi = rawBufs[i]![byteIdx]!;
      let num = 1;
      let den = 1;
      for (let j = 0; j < subset.length; j++) {
        if (i === j) continue;
        const xj = subset[j]!.shareIndex;
        num = gfMul(num, xj); // (0 ^ xj) = xj
        den = gfMul(den, xi ^ xj);
      }
      val ^= gfMul(yi, gfDiv(num, den));
    }
    secret[byteIdx] = val;
  }

  const computedFp = crypto.createHash('sha256').update(secret).digest('hex');
  if (computedFp !== subset[0]!.secretFingerprintSha256) {
    throw new Error('Reconstructed recovery secret failed cryptographic fingerprint check (corrupted/forged share).');
  }
  return secret;
}

// ============================================================================
// Module 5 & 8: DACP Node Authority, Push+Pull Ledger & Interrupt Engine
// ============================================================================

export interface DacpAuthorityGrant {
  grantId: string;
  issuerDeviceId: string;
  issuerPublicKeyId: string;
  recipientDeviceId: string;
  recipientPublicKeyId: string;
  role: DacpRole;
  scopeBitmask: number;
  delegationDepth: number; // 0 = direct from owner/admin, 1 = max delegated; >1 forbidden
  issuedAtMs: number;
  expiresAtMs: number;
  revoked: boolean;
  revokedReason?: string;
}

export interface DacpPendingIntent {
  intentId: string;
  actorPublicKeyId: string;
  requiredScope: number;
  status: 'pending' | 'completed' | 'cancelled_by_revocation';
}

export interface DacpRecoveryCeremonyState {
  ceremonyId: string;
  initiatedAtMs: number;
  threshold: number;
  submittedShares: ShamirRecoveryShare[];
  status: 'in_progress' | 'completed' | 'aborted';
  targetCompromisedPublicKeyId?: string;
}

const DACP_LEDGER_NS = 'dacp_revocation_ledger';

export class DacpNodeEngine {
  readonly identity: DacpKeyPair;
  private phase: DacpLifecyclePhase = 'phase1_first_contact';
  private readonly knownDevices = new Map<string, { deviceId: string; publicKeyPem: string; publicKeyId: string; lastAdvSeq: number; verifiedIdentity: boolean; physicalTrustAnchored: boolean }>();
  private readonly grants = new Map<string, DacpAuthorityGrant>();
  private readonly ledger: AuthorityRevocationRecord[] = [];
  private readonly ledgerBySeq = new Map<number, AuthorityRevocationRecord>();
  private readonly revokedScopesByKeyId = new Map<string, number>();
  private readonly permanentlyRevokedKeyIds = new Set<string>();
  private readonly pendingIntents = new Map<string, DacpPendingIntent>();
  private readonly pushOutbox: AuthorityRevocationRecord[] = [];
  private readonly auditLog: Array<{ timestamp: string; event: string; details: Record<string, unknown> }> = [];
  private authorityUncertain = false;
  private authorityUncertaintyReason?: string;
  private lastLedgerSyncAtMs = Date.now();
  private maxOfflineStaleWindowMs = 300_000;
  private recoverySecretFingerprint?: string;
  private recoveryThreshold = 2;
  private recoveryShareEpoch = 0;
  private activeRecoveryCeremony: DacpRecoveryCeremonyState | null = null;
  private ownerPublicKeyId?: string;
  private readonly storage: StorageAdapter;
  private readonly onRevocationInterrupt?: (evt: {
    revokedPublicKeyId: string;
    scopeBitmask: number;
    cancelledIntentIds: string[];
    invalidatedGrantIds: string[];
    arr: AuthorityRevocationRecord;
  }) => Promise<void> | void;

  constructor(options: {
    label?: string;
    identity?: DacpKeyPair;
    storage?: StorageAdapter;
    maxOfflineStaleWindowMs?: number;
    onRevocationInterrupt?: DacpNodeEngine['onRevocationInterrupt'];
  } = {}) {
    this.identity = options.identity ?? createDacpKeyPair(options.label ?? 'node');
    this.storage = options.storage ?? new MemoryStorageAdapter();
    if (options.maxOfflineStaleWindowMs !== undefined) {
      this.maxOfflineStaleWindowMs = options.maxOfflineStaleWindowMs;
    }
    this.onRevocationInterrupt = options.onRevocationInterrupt;
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<AuthorityRevocationRecord>(DACP_LEDGER_NS);
    saved.sort((a, b) => a.sequenceNumber - b.sequenceNumber);
    for (const r of saved) {
      this.ledger.push(r);
      this.ledgerBySeq.set(r.sequenceNumber, r);
      const prev = this.revokedScopesByKeyId.get(r.revokedPublicKeyId) ?? 0;
      this.revokedScopesByKeyId.set(r.revokedPublicKeyId, (prev | r.authorityScopeBitmask) >>> 0);
      if ((r.authorityScopeBitmask & DACP_SCOPE.GLOBAL_IDENTITY) !== 0) {
        this.permanentlyRevokedKeyIds.add(r.revokedPublicKeyId);
      }
    }
  }

  getPhase(): DacpLifecyclePhase {
    return this.phase;
  }

  isAuthorityUncertain(): { uncertain: boolean; reason?: string } {
    return { uncertain: this.authorityUncertain, reason: this.authorityUncertaintyReason };
  }

  private logEvent(event: string, details: Record<string, unknown>): void {
    this.auditLog.unshift({ timestamp: new Date().toISOString(), event, details });
    if (this.auditLog.length > 200) this.auditLog.splice(200);
  }

  // Phase 1: Multichannel Discovery (grants ZERO authority)
  receiveDiscoveryAdvertisement(
    adv: SignedDiscoveryAdvertisement,
    nowMs = Date.now()
  ): { accepted: boolean; manifest?: DacpCapabilityManifest; reason?: string } {
    if (adv.protocolVersion !== DACP_SPEC_VERSION) {
      return { accepted: false, reason: 'Unsupported advertisement protocol version.' };
    }
    if (nowMs > adv.expiresAtMs) {
      return { accepted: false, reason: 'Discovery advertisement expired.' };
    }
    const tlv = Buffer.from(adv.manifestTlvBase64, 'base64');
    const decoded = decodeCapabilityManifestTlv(tlv);
    if (!decoded.valid || !decoded.manifest) {
      return { accepted: false, reason: decoded.reason ?? 'Malformed manifest.' };
    }
    const signingData = Buffer.concat([
      Buffer.from(`DACP_ADV_V1|${adv.transport}|${adv.deviceId}|${adv.sequenceNumber}|${adv.expiresAtMs}|`, 'utf8'),
      tlv,
    ]);
    if (!verifyBytes(adv.publicKeyPem, signingData, Buffer.from(adv.signatureHex, 'hex'))) {
      return { accepted: false, reason: 'Invalid discovery advertisement signature.' };
    }
    const existing = this.knownDevices.get(adv.deviceId);
    if (existing && adv.sequenceNumber <= existing.lastAdvSeq) {
      return { accepted: false, reason: 'Stale or replayed discovery advertisement sequence number.' };
    }
    const keyId = deriveKeyId(adv.publicKeyPem);
    this.knownDevices.set(adv.deviceId, {
      deviceId: adv.deviceId,
      publicKeyPem: adv.publicKeyPem,
      publicKeyId: keyId,
      lastAdvSeq: adv.sequenceNumber,
      verifiedIdentity: existing?.verifiedIdentity ?? false,
      physicalTrustAnchored: existing?.physicalTrustAnchored ?? false,
    });
    this.logEvent('phase1_discovery_received', { deviceId: adv.deviceId, transport: adv.transport, authorityGranted: false });
    return { accepted: true, manifest: decoded.manifest };
  }

  // Phase 2: Cryptographic Identity Challenge-Response (grants ZERO authority)
  verifyPeerIdentity(
    challenge: DacpAuthChallenge,
    proof: DacpChallengeProof,
    nowMs = Date.now()
  ): { verified: boolean; reason?: string } {
    const check = verifyDacpChallengeProof(challenge, proof, nowMs);
    if (!check.valid || !check.publicKeyId) {
      return { verified: false, reason: check.reason };
    }
    if (this.permanentlyRevokedKeyIds.has(check.publicKeyId)) {
      return { verified: false, reason: 'Peer identity is globally revoked.' };
    }
    const existing = this.knownDevices.get(proof.responderDeviceId);
    this.knownDevices.set(proof.responderDeviceId, {
      deviceId: proof.responderDeviceId,
      publicKeyPem: proof.publicKeyPem,
      publicKeyId: check.publicKeyId,
      lastAdvSeq: existing?.lastAdvSeq ?? 0,
      verifiedIdentity: true,
      physicalTrustAnchored: existing?.physicalTrustAnchored ?? false,
    });
    if (this.phase === 'phase1_first_contact') this.phase = 'phase2_identity_verification';
    return { verified: true };
  }

  // Phase 3: Physical Trust Anchor with Relay Mitigation
  establishPhysicalTrust(deviceId: string, evidence: PhysicalTrustAnchorEvidence): {
    trusted: boolean;
    relaySuspected: boolean;
    reason: string;
  } {
    const dev = this.knownDevices.get(deviceId);
    if (!dev || !dev.verifiedIdentity) {
      return { trusted: false, relaySuspected: false, reason: 'Identity verification must succeed before physical trust anchoring.' };
    }
    const check = verifyPhysicalTrustAnchor(evidence);
    if (!check.trusted) {
      this.logEvent('phase3_physical_trust_rejected', { deviceId, relaySuspected: check.relaySuspected, reason: check.reason });
      return check;
    }
    dev.physicalTrustAnchored = true;
    this.phase = 'phase3_physical_trust';
    return check;
  }

  // Phase 4: Owner / Administrator Authority Establishment
  establishOwnerAuthority(ownerIdentity: DacpKeyPair): DacpAuthorityGrant {
    if (this.permanentlyRevokedKeyIds.has(ownerIdentity.publicKeyId)) {
      throw new Error('Cannot establish authority for a previously revoked identity (Invariant 12).');
    }
    const dev = this.knownDevices.get(ownerIdentity.deviceId);
    if (!dev || !dev.verifiedIdentity || !dev.physicalTrustAnchored) {
      throw new Error('Physical trust anchor and identity verification are required before establishing owner authority.');
    }
    this.ownerPublicKeyId = ownerIdentity.publicKeyId;
    const grant: DacpAuthorityGrant = {
      grantId: `gr_${crypto.randomBytes(6).toString('hex')}`,
      issuerDeviceId: this.identity.deviceId,
      issuerPublicKeyId: this.identity.publicKeyId,
      recipientDeviceId: ownerIdentity.deviceId,
      recipientPublicKeyId: ownerIdentity.publicKeyId,
      role: 'owner',
      scopeBitmask:
        DACP_SCOPE.SENSING |
        DACP_SCOPE.ACTUATION |
        DACP_SCOPE.COMMUNICATION |
        DACP_SCOPE.ADMINISTRATIVE,
      delegationDepth: 0,
      issuedAtMs: Date.now(),
      expiresAtMs: Date.now() + 86_400_000 * 365,
      revoked: false,
    };
    this.grants.set(grant.grantId, grant);
    this.phase = 'phase4_authority_establishment';
    this.logEvent('phase4_owner_established', { ownerDeviceId: ownerIdentity.deviceId });
    return grant;
  }

  // Phase 5: Scoped Authority Grant & Delegation (Depth strictly capped at 1)
  grantAuthority(params: {
    issuerPublicKeyId: string;
    recipientDeviceId: string;
    recipientPublicKeyId: string;
    role: DacpRole;
    scopeBitmask: number;
    ttlMs?: number;
  }): { granted: boolean; grant?: DacpAuthorityGrant; reason?: string } {
    if (this.permanentlyRevokedKeyIds.has(params.recipientPublicKeyId)) {
      return { granted: false, reason: 'Recipient identity is permanently revoked and cannot be silently restored.' };
    }
    if (this.isScopeRevoked(params.issuerPublicKeyId, DACP_SCOPE.ADMINISTRATIVE)) {
      return { granted: false, reason: 'Issuing authority has been revoked.' };
    }

    const issuerGrant = Array.from(this.grants.values()).find(
      (g) =>
        g.recipientPublicKeyId === params.issuerPublicKeyId &&
        !g.revoked &&
        Date.now() <= g.expiresAtMs &&
        (g.scopeBitmask & DACP_SCOPE.ADMINISTRATIVE) !== 0
    );

    if (!issuerGrant) {
      return { granted: false, reason: 'Issuer lacks active administrative authority to delegate permissions.' };
    }

    const nextDepth = issuerGrant.delegationDepth + 1;
    if (nextDepth > DACP_MAX_DELEGATION_DEPTH) {
      this.logEvent('delegation_depth_rejected', {
        issuerPublicKeyId: params.issuerPublicKeyId,
        attemptedDepth: nextDepth,
      });
      return {
        granted: false,
        reason: `Delegation depth exceeded (${nextDepth} > max ${DACP_MAX_DELEGATION_DEPTH}). Autonomous/delegated devices cannot sub-delegate authority.`,
      };
    }

    const effectiveScope = (params.scopeBitmask & issuerGrant.scopeBitmask) >>> 0;
    const grant: DacpAuthorityGrant = {
      grantId: `gr_${crypto.randomBytes(6).toString('hex')}`,
      issuerDeviceId: issuerGrant.recipientDeviceId,
      issuerPublicKeyId: params.issuerPublicKeyId,
      recipientDeviceId: params.recipientDeviceId,
      recipientPublicKeyId: params.recipientPublicKeyId,
      role: params.role,
      scopeBitmask: effectiveScope,
      delegationDepth: nextDepth,
      issuedAtMs: Date.now(),
      expiresAtMs: Date.now() + Math.max(5_000, params.ttlMs ?? 3_600_000),
      revoked: false,
    };
    this.grants.set(grant.grantId, grant);
    if (this.phase === 'phase4_authority_establishment') this.phase = 'phase6_operational_execution';
    return { granted: true, grant };
  }

  registerPendingIntent(intent: DacpPendingIntent): void {
    this.pendingIntents.set(intent.intentId, intent);
  }

  getPendingIntent(intentId: string): DacpPendingIntent | undefined {
    return this.pendingIntents.get(intentId);
  }

  // Local Enforcement (Section 6.3 + 8.4 Returning Offline Device Gate)
  authorizeLocalOperation(params: {
    actorPublicKeyId: string;
    requiredScope: number;
    highRisk?: boolean;
    nowMs?: number;
  }): { allowed: boolean; reason: string } {
    const nowMs = params.nowMs ?? Date.now();
    if (this.authorityUncertain) {
      return {
        allowed: false,
        reason: `Fail-closed: device is in uncertain authority state (${this.authorityUncertaintyReason ?? 'ledger conflict'}).`,
      };
    }
    if (params.highRisk && nowMs - this.lastLedgerSyncAtMs > this.maxOfflineStaleWindowMs) {
      return {
        allowed: false,
        reason: 'Offline device returned after extended disconnection: revocation ledger pull catch-up required before high-risk operation.',
      };
    }
    if (this.isScopeRevoked(params.actorPublicKeyId, params.requiredScope)) {
      return { allowed: false, reason: 'Actor authority has been revoked for the requested scope.' };
    }
    const matchingGrant = Array.from(this.grants.values()).find(
      (g) =>
        g.recipientPublicKeyId === params.actorPublicKeyId &&
        !g.revoked &&
        nowMs <= g.expiresAtMs &&
        (g.scopeBitmask & params.requiredScope) === params.requiredScope
    );
    if (!matchingGrant) {
      return { allowed: false, reason: 'No valid locally enforced authority grant covers this operation.' };
    }
    return { allowed: true, reason: `Authorized under local grant ${matchingGrant.grantId} (role=${matchingGrant.role}).` };
  }

  isScopeRevoked(publicKeyId: string, scopeBitmask: number): boolean {
    if (this.permanentlyRevokedKeyIds.has(publicKeyId)) return true;
    const revokedMask = this.revokedScopesByKeyId.get(publicKeyId) ?? 0;
    if ((revokedMask & DACP_SCOPE.GLOBAL_IDENTITY) !== 0) return true;
    return (revokedMask & scopeBitmask) !== 0;
  }

  getLedgerHead(): { sequenceNumber: number; checkpointHashHex: string } {
    if (this.ledger.length === 0) {
      return { sequenceNumber: 0, checkpointHashHex: '0'.repeat(64) };
    }
    const last = this.ledger[this.ledger.length - 1]!;
    return { sequenceNumber: last.sequenceNumber, checkpointHashHex: last.recordHashHex };
  }

  /**
   * Pull catch-up endpoint (Section 8.2): returns paginated missing ARRs after `afterSequence`.
   */
  pullRevocationLedger(params: { afterSequence: number; pageSize?: number }): {
    checkpointHashHex: string;
    latestSequence: number;
    records: AuthorityRevocationRecord[];
    hasMore: boolean;
  } {
    const limit = Math.max(1, Math.min(50, params.pageSize ?? 20));
    const missing = this.ledger.filter((r) => r.sequenceNumber > params.afterSequence);
    const page = missing.slice(0, limit);
    const head = this.getLedgerHead();
    return {
      checkpointHashHex: head.checkpointHashHex,
      latestSequence: head.sequenceNumber,
      records: page,
      hasMore: missing.length > limit,
    };
  }

  markLedgerSynced(nowMs = Date.now()): void {
    this.lastLedgerSyncAtMs = nowMs;
  }

  /**
   * Validates and applies an incoming ARR (Push or Pull), triggering Interrupt-Driven Revocation
   * across ANY lifecycle phase (Section 7.3, 8.3, 10 Phase 6).
   */
  async applyRevocationRecord(
    arr: AuthorityRevocationRecord,
    options: { trustedRevokerKeyIds?: string[] } = {}
  ): Promise<{
    accepted: boolean;
    duplicate?: boolean;
    conflictRaised?: boolean;
    cancelledIntentIds: string[];
    invalidatedGrantIds: string[];
    reason: string;
  }> {
    const canonical = computeArrCanonicalBytes(arr);
    const recomputedHash = crypto.createHash('sha256').update(canonical).digest('hex');
    if (recomputedHash !== arr.recordHashHex) {
      return { accepted: false, cancelledIntentIds: [], invalidatedGrantIds: [], reason: 'ARR integrity hash mismatch.' };
    }
    if (!verifyBytes(arr.issuerPublicKeyPem, canonical, Buffer.from(arr.signatureHex, 'hex'))) {
      return { accepted: false, cancelledIntentIds: [], invalidatedGrantIds: [], reason: 'Invalid ARR issuer signature.' };
    }

    // Validate issuer's authority to revoke (unprivileged/revoked devices cannot forge revocations)
    const issuerKeyId = deriveKeyId(arr.issuerPublicKeyPem);
    const issuerAuthorized =
      issuerKeyId === this.ownerPublicKeyId ||
      issuerKeyId === this.identity.publicKeyId ||
      (options.trustedRevokerKeyIds ?? []).includes(issuerKeyId) ||
      Array.from(this.grants.values()).some(
        (g) =>
          g.recipientPublicKeyId === issuerKeyId &&
          !g.revoked &&
          (g.scopeBitmask & DACP_SCOPE.ADMINISTRATIVE) !== 0
      );
    if (!issuerAuthorized) {
      return {
        accepted: false,
        cancelledIntentIds: [],
        invalidatedGrantIds: [],
        reason: 'ARR rejected: issuer lacks authority to revoke the targeted scope.',
      };
    }

    // Check duplicate or conflicting ledger history at same sequence number!
    const existingAtSeq = this.ledgerBySeq.get(arr.sequenceNumber);
    if (existingAtSeq) {
      if (existingAtSeq.recordHashHex === arr.recordHashHex) {
        return {
          accepted: false,
          duplicate: true,
          cancelledIntentIds: [],
          invalidatedGrantIds: [],
          reason: `Duplicate/replayed ARR sequence ${arr.sequenceNumber} rejected.`,
        };
      }
      // Conflicting history at same sequence number -> raise uncertain_authority fail-closed!
      this.authorityUncertain = true;
      this.authorityUncertaintyReason = `Conflicting revocation ledger history at sequence ${arr.sequenceNumber} (local=${existingAtSeq.recordHashHex.slice(0, 10)} vs remote=${arr.recordHashHex.slice(0, 10)}).`;
      this.logEvent('ledger_conflict_uncertain_authority', {
        sequenceNumber: arr.sequenceNumber,
        localHash: existingAtSeq.recordHashHex,
        remoteHash: arr.recordHashHex,
      });
      return {
        accepted: false,
        conflictRaised: true,
        cancelledIntentIds: [],
        invalidatedGrantIds: [],
        reason: this.authorityUncertaintyReason,
      };
    }

    const head = this.getLedgerHead();
    if (arr.sequenceNumber !== head.sequenceNumber + 1 || arr.previousHashHex !== head.checkpointHashHex) {
      return {
        accepted: false,
        cancelledIntentIds: [],
        invalidatedGrantIds: [],
        reason: `Out-of-order ARR sequence/checkpoint (got seq=${arr.sequenceNumber}, expected ${head.sequenceNumber + 1}).`,
      };
    }

    // 1. Update persistent local revocation ledger
    this.ledger.push(arr);
    this.ledgerBySeq.set(arr.sequenceNumber, arr);
    await this.storage.set(DACP_LEDGER_NS, `seq_${arr.sequenceNumber}`, arr);
    this.lastLedgerSyncAtMs = Date.now();

    // 2. Stop accepting affected authority (scoped or global)
    const prevMask = this.revokedScopesByKeyId.get(arr.revokedPublicKeyId) ?? 0;
    const newMask = (prevMask | arr.authorityScopeBitmask) >>> 0;
    this.revokedScopesByKeyId.set(arr.revokedPublicKeyId, newMask);
    const isGlobal = (arr.authorityScopeBitmask & DACP_SCOPE.GLOBAL_IDENTITY) !== 0;
    if (isGlobal) {
      this.permanentlyRevokedKeyIds.add(arr.revokedPublicKeyId);
    }

    // 3. Invalidate affected grants & delegated records (without invalidating unrelated scopes!)
    const invalidatedGrantIds: string[] = [];
    for (const grant of this.grants.values()) {
      const affectsRecipient = grant.recipientPublicKeyId === arr.revokedPublicKeyId;
      const affectsIssuerChain = grant.issuerPublicKeyId === arr.revokedPublicKeyId;
      if (!affectsRecipient && !affectsIssuerChain) continue;
      if (isGlobal) {
        grant.revoked = true;
        grant.revokedReason = `Global ARR seq=${arr.sequenceNumber}`;
        invalidatedGrantIds.push(grant.grantId);
      } else {
        const remaining = (grant.scopeBitmask & ~arr.authorityScopeBitmask) >>> 0;
        if (remaining !== grant.scopeBitmask) {
          grant.scopeBitmask = remaining;
          if (remaining === 0) {
            grant.revoked = true;
            grant.revokedReason = `Scoped ARR seq=${arr.sequenceNumber}`;
          }
          invalidatedGrantIds.push(grant.grantId);
        }
      }
    }

    // 4. Cancel pending affected intents immediately
    const cancelledIntentIds: string[] = [];
    for (const intent of this.pendingIntents.values()) {
      if (
        intent.status === 'pending' &&
        intent.actorPublicKeyId === arr.revokedPublicKeyId &&
        (isGlobal || (intent.requiredScope & arr.authorityScopeBitmask) !== 0)
      ) {
        intent.status = 'cancelled_by_revocation';
        cancelledIntentIds.push(intent.intentId);
      }
    }

    // 5. Queue for high-priority push propagation & invoke interrupt hook (e.g., URAL lease reclamation)
    this.pushOutbox.push(arr);
    await this.onRevocationInterrupt?.({
      revokedPublicKeyId: arr.revokedPublicKeyId,
      scopeBitmask: arr.authorityScopeBitmask,
      cancelledIntentIds,
      invalidatedGrantIds,
      arr,
    });

    this.logEvent('revocation_interrupt_applied', {
      sequenceNumber: arr.sequenceNumber,
      revokedPublicKeyId: arr.revokedPublicKeyId,
      scopeBitmask: arr.authorityScopeBitmask,
      cancelledIntentIds,
      invalidatedGrantIds,
    });

    return {
      accepted: true,
      cancelledIntentIds,
      invalidatedGrantIds,
      reason: `Applied ARR seq=${arr.sequenceNumber} and interrupted ${cancelledIntentIds.length} intent(s) & ${invalidatedGrantIds.length} grant(s).`,
    };
  }

  // Phase 7 & 8: Shamir Threshold Recovery Provisioning, Ceremony & Re-enrolment
  provisionThresholdRecovery(threshold: number, custodians: string[]): {
    shareEpoch: number;
    threshold: number;
    shares: ShamirRecoveryShare[];
    secretFingerprintSha256: string;
  } {
    const masterSecret = crypto.randomBytes(32);
    this.recoveryShareEpoch += 1;
    this.recoveryThreshold = threshold;
    this.recoverySecretFingerprint = crypto.createHash('sha256').update(masterSecret).digest('hex');
    const shares = shamirSplitSecret(masterSecret, threshold, custodians, this.recoveryShareEpoch);
    this.logEvent('recovery_shares_provisioned', {
      shareEpoch: this.recoveryShareEpoch,
      threshold,
      totalShares: custodians.length,
    });
    return {
      shareEpoch: this.recoveryShareEpoch,
      threshold,
      shares,
      secretFingerprintSha256: this.recoverySecretFingerprint,
    };
  }

  startRecoveryCeremony(ceremonyId: string, compromisedPublicKeyId: string): {
    started: boolean;
    reason: string;
  } {
    if (!this.recoverySecretFingerprint) {
      return { started: false, reason: 'Threshold recovery has not been provisioned on this device.' };
    }
    if (this.activeRecoveryCeremony && this.activeRecoveryCeremony.status === 'in_progress') {
      return {
        started: false,
        reason: `Conflicting recovery ceremony blocked: ceremony "${this.activeRecoveryCeremony.ceremonyId}" is already in progress.`,
      };
    }
    this.phase = 'phase7_recovery';
    this.activeRecoveryCeremony = {
      ceremonyId,
      initiatedAtMs: Date.now(),
      threshold: this.recoveryThreshold,
      submittedShares: [],
      status: 'in_progress',
      targetCompromisedPublicKeyId: compromisedPublicKeyId,
    };
    return { started: true, reason: `Recovery ceremony "${ceremonyId}" started (quorum=${this.recoveryThreshold}).` };
  }

  async submitRecoveryShare(ceremonyId: string, share: ShamirRecoveryShare): Promise<{
    accepted: boolean;
    recovered: boolean;
    revocationRecord?: AuthorityRevocationRecord;
    reason: string;
  }> {
    const cer = this.activeRecoveryCeremony;
    if (!cer || cer.status !== 'in_progress' || cer.ceremonyId !== ceremonyId) {
      return { accepted: false, recovered: false, reason: 'No matching active recovery ceremony.' };
    }
    if (share.shareEpoch !== this.recoveryShareEpoch) {
      return { accepted: false, recovered: false, reason: 'Share belongs to an invalidated or mismatched epoch.' };
    }
    if (cer.submittedShares.some((s) => s.custodianId === share.custodianId || s.shareIndex === share.shareIndex)) {
      return { accepted: false, recovered: false, reason: 'Duplicate custodian or share index rejected.' };
    }
    cer.submittedShares.push(share);

    if (cer.submittedShares.length < cer.threshold) {
      return {
        accepted: true,
        recovered: false,
        reason: `Share accepted (${cer.submittedShares.length}/${cer.threshold}); additional independent share required before recovery can occur.`,
      };
    }

    // Reconstruct & cryptographically verify recovery secret
    const reconstructed = shamirReconstructSecret(cer.submittedShares);
    const fp = crypto.createHash('sha256').update(reconstructed).digest('hex');
    if (fp !== this.recoverySecretFingerprint) {
      cer.status = 'aborted';
      this.activeRecoveryCeremony = null;
      return { accepted: false, recovered: false, reason: 'Reconstructed secret does not match provisioned recovery root.' };
    }

    // Issue authoritative global ARR invalidating compromised authority
    const head = this.getLedgerHead();
    const arr = createSignedArr(this.identity, {
      revokedPublicKeyId: cer.targetCompromisedPublicKeyId!,
      authorityScopeBitmask: DACP_SCOPE.GLOBAL_IDENTITY,
      sequenceNumber: head.sequenceNumber + 1,
      previousHashHex: head.checkpointHashHex,
      reasonCode: 0x0701, // Threshold recovery compromise revocation
    });
    await this.applyRevocationRecord(arr, { trustedRevokerKeyIds: [this.identity.publicKeyId] });

    cer.status = 'completed';
    this.activeRecoveryCeremony = null;
    this.phase = 'phase8_re_enrolment';
    this.logEvent('phase7_threshold_recovery_completed', {
      ceremonyId,
      revokedPublicKeyId: cer.targetCompromisedPublicKeyId,
      arrSequence: arr.sequenceNumber,
    });
    return {
      accepted: true,
      recovered: true,
      revocationRecord: arr,
      reason: `Threshold recovery quorum (${cer.threshold}) verified; compromised authority revoked globally and device transitioned to Phase 8 re-enrolment.`,
    };
  }

  /**
   * Phase 8 Re-enrolment: establishes replacement administrator while ensuring old revoked
   * credentials remain permanently revoked (Invariant 12).
   */
  reEnrollAdministrator(newAdminIdentity: DacpKeyPair): { enrolled: boolean; grant?: DacpAuthorityGrant; reason: string } {
    if (this.phase !== 'phase8_re_enrolment') {
      return { enrolled: false, reason: `Re-enrolment requires Phase 8 state (current=${this.phase}).` };
    }
    if (this.permanentlyRevokedKeyIds.has(newAdminIdentity.publicKeyId)) {
      return {
        enrolled: false,
        reason: 'Re-enrolment rejected: old revoked credentials remain permanently revoked and cannot be restored.',
      };
    }
    this.ownerPublicKeyId = newAdminIdentity.publicKeyId;
    const grant: DacpAuthorityGrant = {
      grantId: `gr_reenroll_${crypto.randomBytes(6).toString('hex')}`,
      issuerDeviceId: this.identity.deviceId,
      issuerPublicKeyId: this.identity.publicKeyId,
      recipientDeviceId: newAdminIdentity.deviceId,
      recipientPublicKeyId: newAdminIdentity.publicKeyId,
      role: 'owner',
      scopeBitmask:
        DACP_SCOPE.SENSING |
        DACP_SCOPE.ACTUATION |
        DACP_SCOPE.COMMUNICATION |
        DACP_SCOPE.ADMINISTRATIVE,
      delegationDepth: 0,
      issuedAtMs: Date.now(),
      expiresAtMs: Date.now() + 86_400_000 * 365,
      revoked: false,
    };
    this.grants.set(grant.grantId, grant);
    this.phase = 'phase6_operational_execution';
    this.logEvent('phase8_re_enrolment_completed', { newAdminDeviceId: newAdminIdentity.deviceId });
    return { enrolled: true, grant, reason: 'Replacement administrator enrolled; previous revoked credentials remain permanently invalidated.' };
  }

  getOverviewSnapshot() {
    const head = this.getLedgerHead();
    return {
      specification: 'DACP-TARR-1.0',
      protocolVersion: DACP_SPEC_VERSION,
      deviceId: this.identity.deviceId,
      publicKeyId: this.identity.publicKeyId,
      lifecyclePhase: this.phase,
      authorityUncertain: this.authorityUncertain,
      authorityUncertaintyReason: this.authorityUncertaintyReason ?? null,
      ledger: {
        length: this.ledger.length,
        latestSequence: head.sequenceNumber,
        checkpointHashHex: head.checkpointHashHex,
        pendingPushCount: this.pushOutbox.length,
        lastSyncedAt: new Date(this.lastLedgerSyncAtMs).toISOString(),
      },
      recovery: {
        provisioned: Boolean(this.recoverySecretFingerprint),
        threshold: this.recoveryThreshold,
        shareEpoch: this.recoveryShareEpoch,
        activeCeremonyId: this.activeRecoveryCeremony?.ceremonyId ?? null,
      },
      activeGrantsCount: Array.from(this.grants.values()).filter((g) => !g.revoked).length,
      permanentlyRevokedCount: this.permanentlyRevokedKeyIds.size,
      recentAuditEvents: this.auditLog.slice(0, 20),
    };
  }
}
