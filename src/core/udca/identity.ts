import crypto from 'node:crypto';
import os from 'node:os';
import { PresentationEncoding, TransportProtocol } from '../messaging/types.js';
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
 * Cryptographically verifies any UDCA SignedUdcaNodeManifest using its embedded Ed25519 public key
 * and checks that its nodeId matches the SHA-256 fingerprint of that public key.
 */
export function verifySignedNodeManifest(manifest: SignedUdcaNodeManifest): {
  valid: boolean;
  reason?: string;
} {
  try {
    if (!manifest?.payload || !manifest.signatureBase64 || !manifest.payload.publicKeyPem) {
      return { valid: false, reason: 'Manifest is missing payload, signatureBase64, or publicKeyPem.' };
    }
    const pubKey = crypto.createPublicKey(manifest.payload.publicKeyPem);
    const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
    const expectedFingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 24);
    const expectedNodeId = `udca:node:${expectedFingerprint}`;
    if (manifest.payload.nodeId !== expectedNodeId) {
      return {
        valid: false,
        reason: `nodeId "${manifest.payload.nodeId}" does not match Ed25519 public key fingerprint "${expectedNodeId}".`,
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
 * Optionally pins verification against an already-enrolled peer's publicKeyPem.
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
    const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
    const expectedFingerprint = crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 24);
    const expectedNodeId = `udca:node:${expectedFingerprint}`;
    if (snapshot.payload.nodeId !== expectedNodeId) {
      return {
        valid: false,
        reason: `State snapshot nodeId "${snapshot.payload.nodeId}" does not match public key fingerprint "${expectedNodeId}".`,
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
 */
export class UniversalNodeIdentityManager {
  private readonly storage: StorageAdapter;
  private record: PersistedNodeKeypair | null = null;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async initialize(): Promise<void> {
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

  getNodeId(): string {
    if (!this.record) {
      throw new Error('UniversalNodeIdentityManager has not been initialized.');
    }
    return this.record.nodeId;
  }

  getPublicKeyPem(): string {
    if (!this.record) {
      throw new Error('UniversalNodeIdentityManager has not been initialized.');
    }
    return this.record.publicKeyPem;
  }

  signChallenge(nonce: string): { nodeId: string; nonce: string; signatureBase64: string; verified: boolean } {
    if (!this.record) {
      throw new Error('UniversalNodeIdentityManager has not been initialized.');
    }
    const privKey = crypto.createPrivateKey(this.record.privateKeyPem);
    const pubKey = crypto.createPublicKey(this.record.publicKeyPem);
    const data = Buffer.from(nonce, 'utf8');
    const sig = crypto.sign(null, data, privKey);
    const verified = crypto.verify(null, data, pubKey, sig);
    return {
      nodeId: this.record.nodeId,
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
    if (!this.record) {
      throw new Error('UniversalNodeIdentityManager has not been initialized.');
    }

    const payload: UdcaNodeManifestPayload = {
      udcaVersion: UDCA_SPEC_VERSION,
      nodeId: this.record.nodeId,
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
      publicKeyPem: this.record.publicKeyPem,
      keyAlgorithm: 'Ed25519',
      issuedAt: new Date().toISOString(),
    };

    const canonical = canonicalizeJson(payload);
    const payloadBuf = Buffer.from(canonical, 'utf8');
    const privKey = crypto.createPrivateKey(this.record.privateKeyPem);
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
    if (!this.record) {
      throw new Error('UniversalNodeIdentityManager has not been initialized.');
    }

    const payload: UdcaNodeStatePayload = {
      udcaVersion: UDCA_SPEC_VERSION,
      nodeId: this.record.nodeId,
      publicKeyPem: this.record.publicKeyPem,
      ...payloadInput,
    };

    const canonical = canonicalizeJson(payload);
    const payloadBuf = Buffer.from(canonical, 'utf8');
    const privKey = crypto.createPrivateKey(this.record.privateKeyPem);
    const sig = crypto.sign(null, payloadBuf, privKey);

    return {
      payload,
      signatureBase64: sig.toString('base64'),
      payloadSha256: crypto.createHash('sha256').update(payloadBuf).digest('hex'),
    };
  }
}
