import crypto from 'node:crypto';
import os from 'node:os';
import { PresentationEncoding, TransportProtocol } from '../messaging/types.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import {
  CpuArchitecture,
  DeviceDomain,
  HardwareInterfaceClass,
  RuntimeOsClass,
  SignedNodeStateSnapshot,
  SignedUdcaNodeManifest,
  UDCA_SPEC_VERSION,
  UDCA_SUPPORTED_VERSIONS,
  UdcaNodeManifestPayload,
  UdcaNodeStatePayload,
} from './types.js';

const UDCA_IDENTITY_NS = 'udca_identity';
const NODE_KEYPAIR_KEY = 'local_node_ed25519';

interface PersistedNodeKeypair {
  nodeId: string;
  publicKeyPem: string;
  privateKeyPem: string;
  createdAt: string;
}

function mapProcessPlatformToOsClass(): RuntimeOsClass {
  switch (process.platform) {
    case 'linux':
      return 'linux';
    case 'darwin':
      return 'macos';
    case 'win32':
      return 'windows';
    case 'android':
      return 'android';
    default:
      return 'unknown';
  }
}

function mapProcessArchToCpuArch(): CpuArchitecture {
  switch (process.arch) {
    case 'x64':
      return 'x86_64';
    case 'arm64':
      return 'arm64';
    case 'arm':
      return 'arm32';
    case 'riscv64':
      return 'riscv64';
    case 'mips':
    case 'mipsel':
      return 'mips';
    default:
      return 'unknown';
  }
}

function detectLiveHostInterfaces(): HardwareInterfaceClass[] {
  const detected = new Set<HardwareInterfaceClass>(['local_cpu', 'filesystem_storage']);
  const netIfaces = os.networkInterfaces();
  for (const [name, entries] of Object.entries(netIfaces)) {
    const hasNonInternal = (entries ?? []).some((e) => !e.internal);
    if (!hasNonInternal) continue;
    const lower = name.toLowerCase();
    if (lower.startsWith('wl') || lower.includes('wifi')) {
      detected.add('wifi');
    } else if (lower.startsWith('wwan') || lower.includes('rmnet') || lower.includes('cell')) {
      detected.add('cellular');
    } else {
      detected.add('ethernet');
    }
  }
  return Array.from(detected);
}

/**
 * Deterministic canonical JSON serializer so Ed25519 signatures verify identically
 * across heterogeneous languages, OSes, and CPU architectures.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(',')}}`;
}

/**
 * Cryptographically verifies any UDCA SignedUdcaNodeManifest using its embedded Ed25519 public key.
 * For genesis keys (keyVersion 1 or omitted), verifies nodeId === SHA-256 fingerprint of SPKI DER.
 * For SDIM-rotated keys (keyVersion > 1), verifies pinned key equality & logicalNodeId continuity.
 */
export function verifySignedNodeManifest(
  manifest: SignedUdcaNodeManifest,
  expectedPinnedPublicKeyPem?: string
): {
  valid: boolean;
  reason?: string;
} {
  try {
    if (!manifest?.payload || !manifest.signatureBase64 || !manifest.payload.publicKeyPem) {
      return { valid: false, reason: 'Manifest is missing payload, signatureBase64, or publicKeyPem.' };
    }
    if (
      expectedPinnedPublicKeyPem &&
      manifest.payload.publicKeyPem.trim() !== expectedPinnedPublicKeyPem.trim()
    ) {
      return { valid: false, reason: 'Manifest publicKeyPem does not match pinned peer key.' };
    }

    const pubKey = crypto.createPublicKey(manifest.payload.publicKeyPem);
    const keyVersion = manifest.payload.sdim?.keyVersion ?? 1;
    if (keyVersion <= 1) {
      const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
      const expectedFingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 24);
      const expectedNodeId = `udca:node:${expectedFingerprint}`;
      if (manifest.payload.nodeId !== expectedNodeId) {
        return {
          valid: false,
          reason: `nodeId "${manifest.payload.nodeId}" does not match Ed25519 public key fingerprint "${expectedNodeId}".`,
        };
      }
    } else if (manifest.payload.sdim?.logicalNodeId !== manifest.payload.nodeId) {
      return {
        valid: false,
        reason: 'Rotated manifest logicalNodeId does not match payload.nodeId.',
      };
    }

    const canonical = canonicalizeJson(manifest.payload);
    const payloadBuf = Buffer.from(canonical, 'utf8');
    const computedSha = crypto.createHash('sha256').update(payloadBuf).digest('hex');
    if (manifest.payloadSha256 !== computedSha) {
      return { valid: false, reason: 'Manifest payloadSha256 does not match canonical payload hash.' };
    }

    const sigBuf = Buffer.from(manifest.signatureBase64, 'base64');
    const verified = crypto.verify(null, payloadBuf, pubKey, sigBuf);
    if (!verified) {
      return { valid: false, reason: 'Ed25519 cryptographic signature verification failed.' };
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, reason: `Manifest verification error: ${(err as Error).message}` };
  }
}

/**
 * Cryptographically verifies any UDCA v1.1 SignedNodeStateSnapshot using Ed25519.
 * Pins verification against an already-enrolled peer's publicKeyPem (supporting SDIM rotated keys).
 */
export function verifySignedNodeStateSnapshot(
  snapshot: SignedNodeStateSnapshot,
  expectedPublicKeyPem?: string
): { valid: boolean; reason?: string } {
  try {
    if (!snapshot?.payload || !snapshot.signatureBase64 || !snapshot.payload.publicKeyPem) {
      return { valid: false, reason: 'State snapshot missing payload, signatureBase64, or publicKeyPem.' };
    }
    if (expectedPublicKeyPem && snapshot.payload.publicKeyPem.trim() !== expectedPublicKeyPem.trim()) {
      return { valid: false, reason: 'State snapshot publicKeyPem does not match registered peer key.' };
    }

    const pubKey = crypto.createPublicKey(snapshot.payload.publicKeyPem);
    const keyVersion = snapshot.payload.sdimKeyVersion ?? 1;
    if (keyVersion <= 1) {
      const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
      const expectedFingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 24);
      const expectedNodeId = `udca:node:${expectedFingerprint}`;
      if (snapshot.payload.nodeId !== expectedNodeId) {
        return {
          valid: false,
          reason: `State snapshot nodeId "${snapshot.payload.nodeId}" does not match public key fingerprint "${expectedNodeId}".`,
        };
      }
    } else if (!expectedPublicKeyPem) {
      return {
        valid: false,
        reason: 'Rotated state snapshot (sdimKeyVersion > 1) requires pinned peer publicKeyPem.',
      };
    }

    const canonical = canonicalizeJson(snapshot.payload);
    const payloadBuf = Buffer.from(canonical, 'utf8');
    const computedSha = crypto.createHash('sha256').update(payloadBuf).digest('hex');
    if (snapshot.payloadSha256 !== computedSha) {
      return { valid: false, reason: 'State snapshot payloadSha256 mismatch (payload tampered).' };
    }

    const sigBuf = Buffer.from(snapshot.signatureBase64, 'base64');
    const verified = crypto.verify(null, payloadBuf, pubKey, sigBuf);
    if (!verified) {
      return { valid: false, reason: 'Ed25519 signature verification failed for node state snapshot.' };
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, reason: `State snapshot verification error: ${(err as Error).message}` };
  }
}

/**
 * Hardware-independent Universal Device Identity Manager backed by genuine Ed25519 keys.
 * When attached to `SdimSecurityKernel`, stores keys via encrypted AES-256-GCM vault / hardware
 * key provider and supports lossless in-place key rotation while preserving `nodeId`.
 */
export class UniversalNodeIdentityManager {
  private readonly storage: StorageAdapter;
  private readonly sdim?: SdimSecurityKernel;
  private record: PersistedNodeKeypair | null = null;

  constructor(storage?: StorageAdapter, sdim?: SdimSecurityKernel) {
    this.storage = storage ?? new MemoryStorageAdapter();
    this.sdim = sdim;
  }

  async initialize(): Promise<void> {
    if (this.sdim) {
      const legacy = await this.storage.get<PersistedNodeKeypair>(UDCA_IDENTITY_NS, NODE_KEYPAIR_KEY);
      await this.sdim.initialize(
        legacy && legacy.nodeId && legacy.publicKeyPem && legacy.privateKeyPem ? legacy : undefined
      );
      // Remove legacy plaintext key file once migrated safely into SDIM encrypted vault
      if (legacy) {
        await this.storage.delete(UDCA_IDENTITY_NS, NODE_KEYPAIR_KEY);
      }
      return;
    }

    if (this.record) return;
    const saved = await this.storage.get<PersistedNodeKeypair>(UDCA_IDENTITY_NS, NODE_KEYPAIR_KEY);
    if (saved && saved.nodeId && saved.publicKeyPem && saved.privateKeyPem) {
      this.record = saved;
      return;
    }

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
    const fingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 24);
    const created: PersistedNodeKeypair = {
      nodeId: `udca:node:${fingerprint}`,
      publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      createdAt: new Date().toISOString(),
    };
    await this.storage.set(UDCA_IDENTITY_NS, NODE_KEYPAIR_KEY, created);
    this.record = created;
  }

  private getActiveMaterial(): { nodeId: string; publicKeyPem: string; privateKeyPem: string } {
    if (this.sdim) {
      return {
        nodeId: this.sdim.getLogicalNodeId(),
        publicKeyPem: this.sdim.getActivePublicKeyPem(),
        privateKeyPem: this.sdim.getActivePrivateKeyPemForCoreBridge(),
      };
    }
    if (!this.record) {
      throw new Error('UniversalNodeIdentityManager has not been initialized.');
    }
    return this.record;
  }

  getNodeId(): string {
    return this.getActiveMaterial().nodeId;
  }

  getPublicKeyPem(): string {
    return this.getActiveMaterial().publicKeyPem;
  }

  signChallenge(nonce: string): { nodeId: string; nonce: string; signatureBase64: string; verified: boolean } {
    const mat = this.getActiveMaterial();
    const privKey = crypto.createPrivateKey(mat.privateKeyPem);
    const pubKey = crypto.createPublicKey(mat.publicKeyPem);
    const data = Buffer.from(nonce, 'utf8');
    const sig = crypto.sign(null, data, privKey);
    const verified = crypto.verify(null, data, pubKey, sig);
    return {
      nodeId: mat.nodeId,
      nonce,
      signatureBase64: sig.toString('base64'),
      verified,
    };
  }

  buildSignedManifest(context: {
    displayName?: string;
    supportedProtocolVersions?: string[];
    supportedTransports: TransportProtocol[];
    supportedEncodings: PresentationEncoding[];
    registeredSystemCount: number;
    registeredCapabilityIds: string[];
    domain?: DeviceDomain;
  }): SignedUdcaNodeManifest {
    const mat = this.getActiveMaterial();

    const payload: UdcaNodeManifestPayload = {
      udcaVersion: UDCA_SPEC_VERSION,
      nodeId: mat.nodeId,
      displayName: context.displayName ?? `SoSC Node (${os.hostname()})`,
      domain: context.domain ?? 'infrastructure',
      osClass: mapProcessPlatformToOsClass(),
      cpuArch: mapProcessArchToCpuArch(),
      supportedProtocolVersions: context.supportedProtocolVersions?.length
        ? context.supportedProtocolVersions
        : [...UDCA_SUPPORTED_VERSIONS],
      supportedTransports: context.supportedTransports,
      supportedEncodings: context.supportedEncodings,
      advertisedInterfaces: detectLiveHostInterfaces(),
      registeredSystemCount: context.registeredSystemCount,
      registeredCapabilityIds: context.registeredCapabilityIds,
      publicKeyPem: mat.publicKeyPem,
      keyAlgorithm: 'Ed25519',
      issuedAt: new Date().toISOString(),
      ...(this.sdim ? { sdim: this.sdim.buildManifestExtension() } : {}),
    };

    const canonical = canonicalizeJson(payload);
    const payloadBuf = Buffer.from(canonical, 'utf8');
    const privKey = crypto.createPrivateKey(mat.privateKeyPem);
    const sig = crypto.sign(null, payloadBuf, privKey);

    return {
      payload,
      signatureBase64: sig.toString('base64'),
      payloadSha256: crypto.createHash('sha256').update(payloadBuf).digest('hex'),
    };
  }

  signNodeState(
    payloadInput: Omit<UdcaNodeStatePayload, 'nodeId' | 'publicKeyPem' | 'udcaVersion'>
  ): SignedNodeStateSnapshot {
    const mat = this.getActiveMaterial();

    const payload: UdcaNodeStatePayload = {
      udcaVersion: UDCA_SPEC_VERSION,
      nodeId: mat.nodeId,
      publicKeyPem: mat.publicKeyPem,
      ...(this.sdim
        ? {
            sdimKeyVersion: this.sdim.getKeyVersion(),
            sdimRevocationEpoch: this.sdim.getRevocationEpoch(),
          }
        : {}),
      ...payloadInput,
    };

    const canonical = canonicalizeJson(payload);
    const payloadBuf = Buffer.from(canonical, 'utf8');
    const privKey = crypto.createPrivateKey(mat.privateKeyPem);
    const sig = crypto.sign(null, payloadBuf, privKey);

    return {
      payload,
      signatureBase64: sig.toString('base64'),
      payloadSha256: crypto.createHash('sha256').update(payloadBuf).digest('hex'),
    };
  }
}

