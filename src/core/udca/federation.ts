import { safeOutboundFetch } from '../connectors/adapters/generic-rest.js';
import { TransportProtocol } from '../messaging/types.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { verifySignedNodeManifest } from './identity.js';
import { negotiateProtocolVersion } from './negotiator.js';
import {
  DiscoveryAdapterDescriptor,
  SignedUdcaNodeManifest,
  UDCA_SPEC_VERSION,
  VerifiedPeerNode,
} from './types.js';

const PEERS_NS = 'udca_peers';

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
    label: 'HTTP/HTTPS Signed Peer Manifest Probe',
    availability: 'active_live',
    reason: 'Live SSRF-hardened HTTPS/HTTP probe verifying Ed25519 peer manifests at /api/v1/udca/node-manifest.',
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

/**
 * UDCA Distributed Peer Federation Manager.
 * Manages genuine Ed25519-verified remote peer nodes with zero simulated peers.
 * When 0 real peers are verified, `listVerifiedPeers()` is empty (`[]`) and peer count is `0`.
 */
export class PeerFederationManager {
  private readonly storage: StorageAdapter;
  private peers = new Map<string, VerifiedPeerNode>();
  private readonly onPeerCountChange?: (count: number) => void;

  constructor(storage?: StorageAdapter, onPeerCountChange?: (count: number) => void) {
    this.storage = storage ?? new MemoryStorageAdapter();
    this.onPeerCountChange = onPeerCountChange;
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
    const verifiedCount = Array.from(this.peers.values()).filter(
      (p) => p.status === 'verified_online' && p.signatureVerified
    ).length;
    this.onPeerCountChange?.(verifiedCount);
  }

  listPeers(): VerifiedPeerNode[] {
    return Array.from(this.peers.values()).sort((a, b) =>
      b.lastVerifiedAt.localeCompare(a.lastVerifiedAt)
    );
  }

  getVerifiedPeerCount(): number {
    return Array.from(this.peers.values()).filter(
      (p) => p.status === 'verified_online' && p.signatureVerified
    ).length;
  }

  /**
   * Probes a live remote SoSC peer's `/api/v1/udca/node-manifest` endpoint using
   * DNS-resolved + redirect-validated SSRF protection and verifies its Ed25519 signature.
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
      const { response } = await safeOutboundFetch(manifestUrl, {
        headers: { Accept: 'application/json' },
        timeoutMs: 6000,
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
        [UDCA_SPEC_VERSION],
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
   * Registers a peer node ONLY if its Ed25519 signature verifies cryptographically
   * and its UDCA protocol version is compatible.
   */
  async registerVerifiedPeer(params: {
    manifest: SignedUdcaNodeManifest;
    localNodeId: string;
    localTransports: TransportProtocol[];
    endpointUrl?: string;
    rttMs?: number | null;
    discoveryMethod?: VerifiedPeerNode['discoveryMethod'];
  }): Promise<VerifiedPeerNode> {
    const { manifest, localNodeId, localTransports, endpointUrl, rttMs = null, discoveryMethod = 'direct_signed_manifest' } = params;

    if (manifest?.payload?.nodeId === localNodeId) {
      throw new Error('Cannot register this local node as a remote peer.');
    }

    const sigCheck = verifySignedNodeManifest(manifest);
    if (!sigCheck.valid) {
      throw new Error(`Peer manifest cryptographic verification failed: ${sigCheck.reason}`);
    }

    const verCheck = negotiateProtocolVersion(
      [UDCA_SPEC_VERSION],
      manifest.payload.supportedProtocolVersions ?? []
    );
    if (!verCheck.compatible) {
      throw new Error(`Peer protocol version incompatible: ${verCheck.reason}`);
    }

    const localSet = new Set(localTransports);
    const compatibleTransports = (manifest.payload.supportedTransports ?? []).filter((t) =>
      localSet.has(t)
    );

    const peer: VerifiedPeerNode = {
      nodeId: manifest.payload.nodeId,
      endpointUrl,
      manifest,
      signatureVerified: true,
      negotiatedProtocolVersion: verCheck.negotiatedVersion,
      compatibleTransports,
      rttMs,
      discoveryMethod,
      lastVerifiedAt: new Date().toISOString(),
      status: 'verified_online',
    };

    this.peers.set(peer.nodeId, peer);
    await this.storage.set(PEERS_NS, peer.nodeId, peer);
    this.notifyCount();
    return peer;
  }

  async removePeer(nodeId: string): Promise<boolean> {
    const existed = this.peers.delete(nodeId);
    if (existed) {
      await this.storage.delete(PEERS_NS, nodeId);
      this.notifyCount();
    }
    return existed;
  }
}
