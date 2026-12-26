import net from 'node:net';
import { safeOutboundFetch } from '../connectors/adapters/generic-rest.js';
import { TransportProtocol } from '../messaging/types.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { verifyDomainSignedEnvelope, verifyKeyRotationRecord } from '../sdim/engine.js';
import type { SdimAssuranceTier, SdimKeyRotationRecord, SignedSdimRoamingUpdate } from '../sdim/types.js';
import { verifySignedNodeManifest } from './identity.js';
import { negotiateProtocolVersion } from './negotiator.js';
import {
  DiscoveryAdapterDescriptor,
  SignedNodeStateSnapshot,
  SignedUdcaNodeManifest,
  UDCA_SUPPORTED_VERSIONS,
  VerifiedPeerNode,
} from './types.js';

const PEERS_NS = 'udca_peers';

/**
 * Validates whether a URL is permitted when `allowPrivateLanFederation` is explicitly enabled
 * (e.g., for local Wi-Fi Android/Linux LAN federation or multi-node local test harnesses).
 * ALWAYS blocks cloud metadata endpoints (169.254.169.254, metadata.google.internal, link-local).
 */
function validateLanFederationUrl(rawUrl: string): { safe: boolean; reason?: string; parsed?: URL } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { safe: false, reason: 'Malformed peer URL.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { safe: false, reason: `Unsupported protocol "${parsed.protocol}".` };
  }
  if (parsed.username || parsed.password) {
    return { safe: false, reason: 'Embedded URL credentials are not permitted.' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !host ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host === '169.254.169.254' ||
    host.startsWith('169.254.') ||
    host.startsWith('fe80:')
  ) {
    return { safe: false, reason: `Host "${host}" is a blocked cloud metadata or link-local address.` };
  }
  if (net.isIP(host) === 4 && host === '0.0.0.0') {
    return { safe: false, reason: 'Unspecified address 0.0.0.0 is not permitted.' };
  }
  return { safe: true, parsed };
}

export async function fetchPeerEndpoint(
  url: string,
  options: {
    method?: 'GET' | 'POST';
    body?: string;
    headers?: Record<string, string>;
    timeoutMs?: number;
    allowPrivateLanFederation?: boolean;
    signal?: AbortSignal;
  } = {}
): Promise<Response> {
  const timeoutMs = options.timeoutMs ?? 6000;
  const headers = {
    Accept: 'application/json',
    ...(options.headers ?? {}),
  };

  if (options.signal?.aborted) {
    throw new Error('Request aborted via AbortSignal.');
  }

  if (options.allowPrivateLanFederation) {
    const check = validateLanFederationUrl(url);
    if (!check.safe) {
      throw new Error(check.reason ?? 'Blocked peer federation URL.');
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const onAbort = () => controller.abort();
    options.signal?.addEventListener('abort', onAbort, { once: true });
    try {
      return await fetch(url, {
        method: options.method ?? 'GET',
        headers,
        body: options.body,
        redirect: 'error',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
    }
  }

  // Strict production default: full DNS-resolved & redirect-validated SSRF defense
  if ((options.method ?? 'GET') === 'GET') {
    const { response } = await safeOutboundFetch(url, {
      headers,
      timeoutMs,
    });
    return response;
  }

  // For POST when private LAN is disabled, still validate via DNS-resolved SSRF check before POST
  const { resolveAndValidateOutboundUrl } = await import('../connectors/adapters/generic-rest.js');
  const validated = await resolveAndValidateOutboundUrl(url);
  if (!validated.safe) {
    throw new Error(validated.reason ?? 'Blocked outbound federation target.');
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onAbort = () => controller.abort();
  options.signal?.addEventListener('abort', onAbort, { once: true });
  try {
    return await fetch(url, {
      method: 'POST',
      headers,
      body: options.body,
      redirect: 'error',
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', onAbort);
  }
}

/**
 * Honest runtime discovery adapter inventory for this host container.
 * Only genuinely functional adapters are marked 'active_live'; hardware-dependent
 * radio/bus discovery adapters are explicitly reported as 'not_available'.
 */
export const DISCOVERY_ADAPTER_CATALOG: DiscoveryAdapterDescriptor[] = [
  {
    adapterId: 'disc.local_host_os',
    medium: 'in_process',
    label: 'Local Host OS & Filesystem Inspection',
    availability: 'active_live',
    reason: 'Live node:os / host interface & workspace inspection active on this node.',
  },
  {
    adapterId: 'disc.http_peer_manifest',
    medium: 'ethernet',
    label: 'HTTP/HTTPS Signed Peer Manifest & State Sync',
    availability: 'active_live',
    reason:
      'Live SSRF-hardened HTTP/HTTPS federation verifying Ed25519 manifests (/api/v1/udca/node-manifest) and signed state sync (/api/v1/udca/state).',
  },
  {
    adapterId: 'disc.direct_signed_manifest',
    medium: 'in_process',
    label: 'Direct Cryptographic Manifest Exchange',
    availability: 'active_live',
    reason: 'Accepts and verifies Ed25519-signed peer manifests offline or over any relay medium.',
  },
  {
    adapterId: 'disc.mdns_lan',
    medium: 'wifi',
    label: 'mDNS / DNS-SD LAN Discovery',
    availability: 'not_available',
    reason: 'Not available: multicast UDP discovery requires LAN multicast access outside this sandbox.',
  },
  {
    adapterId: 'disc.bluetooth_le',
    medium: 'bluetooth_le',
    label: 'Bluetooth LE GATT Discovery',
    availability: 'not_available',
    reason: 'Not available: no Bluetooth HCI hardware controller attached to this runtime.',
  },
  {
    adapterId: 'disc.usb_host',
    medium: 'usb',
    label: 'USB Host / CDC Device Enumeration',
    availability: 'not_available',
    reason: 'Not available: no host USB bus controller exposed to this runtime.',
  },
  {
    adapterId: 'disc.cellular_satellite_mesh',
    medium: 'mesh',
    label: 'Cellular / Satellite / Mesh Radio Discovery',
    availability: 'not_available',
    reason: 'Not available: requires native mobile, edge, or radio hardware agent.',
  },
];

export interface PeerFederationOptions {
  allowPrivateLanFederation?: boolean;
}

/**
 * UDCA Distributed Peer Federation Manager (v1.0 + v1.1 Live State & Health Tracking).
 * Manages genuine Ed25519-verified remote peer nodes with zero simulated peers.
 * When 0 real peers are verified, `listPeers()` is empty (`[]`) and peer count is `0`.
 */
export class PeerFederationManager {
  private readonly storage: StorageAdapter;
  private peers = new Map<string, VerifiedPeerNode>();
  private readonly onPeerCountChange?: (count: number) => void;
  readonly allowPrivateLanFederation: boolean;

  constructor(
    storage?: StorageAdapter,
    onPeerCountChange?: (count: number) => void,
    options: PeerFederationOptions = {}
  ) {
    this.storage = storage ?? new MemoryStorageAdapter();
    this.onPeerCountChange = onPeerCountChange;
    this.allowPrivateLanFederation =
      options.allowPrivateLanFederation ?? process.env.SOSC_ALLOW_PRIVATE_LAN_FEDERATION === 'true';
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<VerifiedPeerNode>(PEERS_NS);
    this.peers.clear();
    for (const peer of saved) {
      this.peers.set(peer.nodeId, peer);
    }
    this.notifyCount();
  }

  private notifyCount(): void {
    const verifiedCount = this.getVerifiedPeerCount();
    this.onPeerCountChange?.(verifiedCount);
  }

  getPeer(nodeId: string): VerifiedPeerNode | undefined {
    return this.peers.get(nodeId);
  }

  listPeers(): VerifiedPeerNode[] {
    return Array.from(this.peers.values()).sort((a, b) =>
      b.lastVerifiedAt.localeCompare(a.lastVerifiedAt)
    );
  }

  getVerifiedPeerCount(): number {
    return Array.from(this.peers.values()).filter(
      (p) => !p.revoked && (p.status === 'verified_online' || p.status === 'degraded') && p.signatureVerified
    ).length;
  }

  /**
   * Probes a live remote SoSC peer's `/api/v1/udca/node-manifest` endpoint and verifies its Ed25519 signature.
   */
  async probeRemotePeer(
    rawEndpointUrl: string,
    localNodeId: string,
    localTransports: TransportProtocol[]
  ): Promise<{
    reachable: boolean;
    endpointUrl: string;
    rttMs: number;
    manifest?: SignedUdcaNodeManifest;
    signatureVerified: boolean;
    negotiatedProtocolVersion: string | null;
    compatibleTransports: TransportProtocol[];
    error?: string;
  }> {
    const cleanBase = rawEndpointUrl.trim().replace(/\/+$/, '');
    const manifestUrl = cleanBase.endsWith('/udca/node-manifest')
      ? cleanBase
      : `${cleanBase}/api/v1/udca/node-manifest`;

    const started = Date.now();
    try {
      const response = await fetchPeerEndpoint(manifestUrl, {
        method: 'GET',
        timeoutMs: 6000,
        allowPrivateLanFederation: this.allowPrivateLanFederation,
      });
      const rttMs = Date.now() - started;

      if (!response.ok) {
        return {
          reachable: false,
          endpointUrl: manifestUrl,
          rttMs,
          signatureVerified: false,
          negotiatedProtocolVersion: null,
          compatibleTransports: [],
          error: `Remote endpoint returned HTTP ${response.status}.`,
        };
      }

      const manifest = (await response.json()) as SignedUdcaNodeManifest;
      if (manifest?.payload?.nodeId === localNodeId) {
        return {
          reachable: true,
          endpointUrl: manifestUrl,
          rttMs,
          manifest,
          signatureVerified: false,
          negotiatedProtocolVersion: null,
          compatibleTransports: [],
          error: 'Remote manifest matches this local nodeId; self-peering is rejected.',
        };
      }

      const sigCheck = verifySignedNodeManifest(manifest);
      const verCheck = negotiateProtocolVersion(
        [...UDCA_SUPPORTED_VERSIONS],
        manifest?.payload?.supportedProtocolVersions ?? []
      );
      const localSet = new Set(localTransports);
      const compatibleTransports = (manifest?.payload?.supportedTransports ?? []).filter((t) =>
        localSet.has(t)
      );

      return {
        reachable: true,
        endpointUrl: manifestUrl,
        rttMs,
        manifest,
        signatureVerified: sigCheck.valid,
        negotiatedProtocolVersion: verCheck.negotiatedVersion,
        compatibleTransports,
        error: !sigCheck.valid ? sigCheck.reason : !verCheck.compatible ? verCheck.reason : undefined,
      };
    } catch (err) {
      return {
        reachable: false,
        endpointUrl: manifestUrl,
        rttMs: Date.now() - started,
        signatureVerified: false,
        negotiatedProtocolVersion: null,
        compatibleTransports: [],
        error: (err as Error).message,
      };
    }
  }

  /**
   * Normalizes a peer endpoint URL to its base origin/path (without trailing `/api/v1/udca/node-manifest`).
   */
  static normalizePeerBaseUrl(endpointUrl?: string): string | undefined {
    if (!endpointUrl?.trim()) return undefined;
    const trimmed = endpointUrl.trim().replace(/\/+$/, '');
    return trimmed.replace(/\/api\/v1\/udca\/node-manifest$/, '');
  }

  /**
   * Registers a peer node ONLY if its Ed25519 signature verifies cryptographically
   * and its UDCA protocol version is compatible (v1.1 or backward-compatible v1.0).
   */
  async registerVerifiedPeer(params: {
    manifest: SignedUdcaNodeManifest;
    localNodeId: string;
    localTransports: TransportProtocol[];
    endpointUrl?: string;
    rttMs?: number | null;
    discoveryMethod?: VerifiedPeerNode['discoveryMethod'];
  }): Promise<VerifiedPeerNode> {
    const {
      manifest,
      localNodeId,
      localTransports,
      endpointUrl,
      rttMs = null,
      discoveryMethod = 'direct_signed_manifest',
    } = params;

    if (manifest?.payload?.nodeId === localNodeId) {
      throw new Error('Cannot register this local node as a remote peer.');
    }

    const sigCheck = verifySignedNodeManifest(manifest);
    if (!sigCheck.valid) {
      throw new Error(`Peer manifest cryptographic verification failed: ${sigCheck.reason}`);
    }

    const verCheck = negotiateProtocolVersion(
      [...UDCA_SUPPORTED_VERSIONS],
      manifest.payload.supportedProtocolVersions ?? []
    );
    if (!verCheck.compatible) {
      throw new Error(`Peer protocol version incompatible: ${verCheck.reason}`);
    }

    const localSet = new Set(localTransports);
    const compatibleTransports = (manifest.payload.supportedTransports ?? []).filter((t) =>
      localSet.has(t)
    );

    const nowIso = new Date().toISOString();
    const existing = this.peers.get(manifest.payload.nodeId);
    if (existing?.revoked) {
      throw new Error(`Peer "${manifest.payload.nodeId}" is revoked and cannot be re-enrolled.`);
    }
    const normalizedEndpoint = PeerFederationManager.normalizePeerBaseUrl(endpointUrl) ?? existing?.endpointUrl;

    const peer: VerifiedPeerNode = {
      nodeId: manifest.payload.nodeId,
      endpointUrl: normalizedEndpoint,
      manifest,
      signatureVerified: true,
      negotiatedProtocolVersion: verCheck.negotiatedVersion,
      compatibleTransports,
      rttMs,
      discoveryMethod,
      lastVerifiedAt: nowIso,
      lastHeartbeatAt: nowIso,
      consecutiveFailures: 0,
      lastError: undefined,
      lastStateSnapshot: existing?.lastStateSnapshot,
      keyVersion: manifest.payload.sdim?.keyVersion ?? existing?.keyVersion ?? 1,
      assuranceTier: manifest.payload.sdim?.assuranceTier ?? existing?.assuranceTier ?? 'tier0_software',
      hardwareBacked: manifest.payload.sdim?.hardwareBacked ?? existing?.hardwareBacked ?? false,
      locators: manifest.payload.sdim?.locators ?? existing?.locators ?? [],
      lastChallengeVerifiedAt: existing?.lastChallengeVerifiedAt,
      revoked: false,
      status: 'verified_online',
    };

    this.peers.set(peer.nodeId, peer);
    await this.storage.set(PEERS_NS, peer.nodeId, peer);
    this.notifyCount();
    return peer;
  }

  /**
   * Persists a verified peer's live signed state snapshot and updates heartbeat/status.
   */
  async recordPeerStateSnapshot(
    nodeId: string,
    snapshot: SignedNodeStateSnapshot,
    rttMs?: number | null
  ): Promise<{ peer: VerifiedPeerNode; previousStatus: VerifiedPeerNode['status']; previousSnapshot?: SignedNodeStateSnapshot }> {
    const peer = this.peers.get(nodeId);
    if (!peer) {
      throw new Error(`Peer "${nodeId}" is not registered in federation.`);
    }
    const previousStatus = peer.status;
    const previousSnapshot = peer.lastStateSnapshot;
    const nowIso = new Date().toISOString();

    peer.lastStateSnapshot = snapshot;
    peer.lastHeartbeatAt = nowIso;
    peer.lastVerifiedAt = nowIso;
    peer.consecutiveFailures = 0;
    peer.lastError = undefined;
    if (typeof rttMs === 'number') {
      peer.rttMs = rttMs;
    }
    peer.status = snapshot.payload.health === 'degraded' || snapshot.payload.health === 'overloaded'
      ? 'degraded'
      : 'verified_online';

    await this.storage.set(PEERS_NS, peer.nodeId, peer);
    this.notifyCount();
    return { peer, previousStatus, previousSnapshot };
  }

  /**
   * Records a live connectivity failure or timeout for a peer node.
   * Transitions to `unreachable` immediately when `forceUnreachable` is true or after 2 consecutive failures.
   */
  async recordPeerFailure(
    nodeId: string,
    errorMessage: string,
    forceUnreachable = false
  ): Promise<{ peer: VerifiedPeerNode; previousStatus: VerifiedPeerNode['status'] } | null> {
    const peer = this.peers.get(nodeId);
    if (!peer) return null;

    const previousStatus = peer.status;
    peer.consecutiveFailures = (peer.consecutiveFailures ?? 0) + 1;
    peer.lastError = errorMessage;
    peer.status = forceUnreachable || peer.consecutiveFailures >= 2 ? 'unreachable' : 'degraded';

    await this.storage.set(PEERS_NS, peer.nodeId, peer);
    this.notifyCount();
    return { peer, previousStatus };
  }

  async removePeer(nodeId: string): Promise<boolean> {
    const existed = this.peers.delete(nodeId);
    if (existed) {
      await this.storage.delete(PEERS_NS, nodeId);
      this.notifyCount();
    }
    return existed;
  }

  /**
   * SDIM: Applies a verified dual-signed chained KeyRotationRecord for an enrolled peer,
   * updating its pinned publicKeyPem and keyVersion while preserving logical nodeId and anti-replay state.
   */
  async applyPeerKeyRotation(record: SdimKeyRotationRecord): Promise<VerifiedPeerNode> {
    const nodeId = record?.payload?.logicalNodeId;
    if (!nodeId) {
      throw new Error('Key rotation record missing logicalNodeId.');
    }
    const peer = this.peers.get(nodeId);
    if (!peer) {
      throw new Error(`Peer "${nodeId}" is not enrolled in federation.`);
    }
    if (peer.revoked || peer.status === 'revoked') {
      throw new Error(`Peer "${nodeId}" is revoked and cannot rotate credentials.`);
    }

    const currentVersion = peer.keyVersion ?? 1;
    const pinnedHwRoot = peer.manifest.payload.sdim?.attestation?.hwRootPublicKeyPem;
    const check = verifyKeyRotationRecord(
      record,
      peer.manifest.payload.publicKeyPem,
      currentVersion,
      pinnedHwRoot
    );
    if (!check.valid) {
      throw new Error(`Key rotation verification failed: ${check.reason}`);
    }

    peer.previousPublicKeyPem = peer.manifest.payload.publicKeyPem;
    peer.manifest = {
      ...peer.manifest,
      payload: {
        ...peer.manifest.payload,
        publicKeyPem: record.payload.newPublicKeyPem,
        sdim: peer.manifest.payload.sdim
          ? { ...peer.manifest.payload.sdim, keyVersion: record.payload.toKeyVersion }
          : undefined,
      },
    };
    peer.keyVersion = record.payload.toKeyVersion;
    peer.lastVerifiedAt = new Date().toISOString();

    await this.storage.set(PEERS_NS, peer.nodeId, peer);
    return peer;
  }

  /**
   * SDIM: Marks an enrolled peer revoked fail-closed, excluding it from active federation.
   */
  async revokePeer(nodeId: string, reason: string): Promise<VerifiedPeerNode | null> {
    const peer = this.peers.get(nodeId);
    if (!peer) return null;

    peer.revoked = true;
    peer.revokedAt = new Date().toISOString();
    peer.revokedReason = reason;
    peer.status = 'revoked';

    await this.storage.set(PEERS_NS, peer.nodeId, peer);
    this.notifyCount();
    return peer;
  }

  /**
   * SDIM: Applies a signed roaming locator update from an enrolled peer so its identity
   * survives Wi-Fi/cellular/LAN IP changes without re-enrollment.
   */
  async applyPeerRoamingUpdate(update: SignedSdimRoamingUpdate): Promise<VerifiedPeerNode> {
    const nodeId = update?.payload?.nodeId;
    const peer = nodeId ? this.peers.get(nodeId) : undefined;
    if (!peer) {
      throw new Error(`Peer "${nodeId ?? 'unknown'}" is not enrolled in federation.`);
    }
    if (peer.revoked || peer.status === 'revoked') {
      throw new Error(`Peer "${peer.nodeId}" is revoked.`);
    }
    const sig = verifyDomainSignedEnvelope(update, 'sdim.fed.v1', peer.manifest.payload.publicKeyPem);
    if (!sig.valid) {
      throw new Error(`Roaming locator update verification failed: ${sig.reason}`);
    }

    peer.locators = [...update.payload.locators].sort((a, b) => b.priority - a.priority);
    const bestHttp = peer.locators.find(
      (l) => (l.transport === 'http' || l.transport === 'rest') && /^https?:\/\//i.test(l.uri)
    );
    if (bestHttp) {
      peer.endpointUrl = PeerFederationManager.normalizePeerBaseUrl(bestHttp.uri);
    }
    peer.lastVerifiedAt = new Date().toISOString();
    await this.storage.set(PEERS_NS, peer.nodeId, peer);
    return peer;
  }

  /**
   * SDIM: Records verified live challenge-response liveness & hardware assurance posture for an enrolled peer.
   */
  async recordPeerChallengeLiveness(
    nodeId: string,
    assuranceTier: SdimAssuranceTier,
    hardwareBacked: boolean
  ): Promise<VerifiedPeerNode | null> {
    const peer = this.peers.get(nodeId);
    if (!peer || peer.revoked) return null;
    peer.lastChallengeVerifiedAt = new Date().toISOString();
    peer.assuranceTier = assuranceTier;
    peer.hardwareBacked = hardwareBacked;
    await this.storage.set(PEERS_NS, peer.nodeId, peer);
    return peer;
  }
}
