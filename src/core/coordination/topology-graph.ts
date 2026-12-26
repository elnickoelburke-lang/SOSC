import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import type { UniversalDeviceCapabilityRegistry } from '../discovery/udcr.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { PeerFederationManager } from '../udca/federation.js';
import type { UniversalNodeIdentityManager } from '../udca/identity.js';
import type { LindaTupleSpace } from '../udca/distributed-extensions.js';

export type NetworkRoutingKind =
  | 'conventional_subnet'
  | 'point_to_point_rfc3021' // /31 link: both addresses are usable host endpoints (no network/broadcast assumption)
  | 'host_route_32' // /32 single-host endpoint / VPN peer route
  | 'loopback';

export type InterfaceMediaKind =
  | 'wired_ethernet'
  | 'wifi'
  | 'usb_tether'
  | 'vpn_tunnel'
  | 'virtual_bridge'
  | 'loopback';

export interface AnalyzedIpv4Route {
  interfaceName: string;
  address: string;
  netmask: string;
  prefixLength: number;
  cidr: string;
  routingKind: NetworkRoutingKind;
  mediaKind: InterfaceMediaKind;
  networkAddress: string | null;
  broadcastAddress: string | null;
  usableHostCount: number;
  peerAddress: string | null;
  gatewayIp?: string;
  internal: boolean;
  macAddress?: string;
}

export type TopologyCapabilityVerificationState =
  | 'advertised'
  | 'available'
  | 'verified'
  | 'unavailable';

/**
 * Unifies the 4 Foundational Discovery Primitives on every participant:
 * 1. Identity  2. Discovery  3. Capability Advertisement  4. Intent Relay
 */
export interface TopologyNode {
  nodeId: string;
  identity: {
    nodeId: string;
    systemId?: string;
    deviceId?: string;
    displayName: string;
    origin: 'local_host' | 'registered_system' | 'udcr_device' | 'federated_peer' | 'network_peer';
    trustLevel: 'verified' | 'provisional' | 'untrusted' | 'revoked';
    verifiedIdentity: boolean;
  };
  discovery: {
    status: 'online' | 'degraded' | 'unavailable' | 'expired';
    discoveredAt: string;
    lastSeenAt: string;
    freshnessTtlMs: number;
    expiresAt: string;
    provenance: string;
    unavailabilityReason?: string;
  };
  capabilities: Array<{
    capabilityId: string;
    operations: string[];
    state: TopologyCapabilityVerificationState;
    requiredPermissions: string[];
    resourceConstraint?: string;
    updatedAt: string;
  }>;
  intentRelay: {
    supportsRelay: boolean;
    /** Explicit relay authorization — NEVER inherited from originator or inferred from connectivity */
    relayAuthorized: boolean;
    relayAuthorizationGrantId?: string;
    relayAuthorizedBy?: string;
    relayAuthorizedAt?: string;
    supportedTransports: string[];
    supportsFormatTranslation: boolean;
    supportsStoreAndForward: boolean;
    maxConcurrentRelays: number;
  };
  communicationMethods: string[];
  resourceSummary?: {
    cpuLoadNorm?: number;
    memoryUtilizationPct?: number;
    powerSource?: 'mains' | 'battery' | 'unknown';
  };
}

export type TopologyRelationshipKind =
  | 'communication_link'
  | 'logical_group'
  | 'operational_dependency'
  | 'eligible_relay';

export type TopologyEdgeTransportKind =
  | 'in_process'
  | 'lan_ethernet'
  | 'wifi'
  | 'point_to_point_31'
  | 'host_route_32'
  | 'usb_tether'
  | 'vpn_tunnel'
  | 'ble'
  | 'serial'
  | 'industrial_bus'
  | 'cellular'
  | 'satellite'
  | 'optical_backbone'
  | 'submarine_cable'
  | 'bgp_peering'
  | 'federated_http'
  | 'dtn_store_and_forward';

export interface TopologyEdge {
  edgeId: string;
  fromNodeId: string;
  toNodeId: string;
  relationshipKind: TopologyRelationshipKind;
  epistemicOrigin: 'directly_observed' | 'inferred';
  provenance: string;
  confidence: number; // 0..1
  observedAt: string;
  freshnessTtlMs: number;
  expiresAt: string;
  transportKind: TopologyEdgeTransportKind;
  bidirectional: boolean;
  active: boolean;
  /** Whether relay forwarding across this edge is explicitly permitted (defaults to false) */
  relayPermitted: boolean;
  metrics: {
    latencyMs: number;
    bandwidthMbps: number;
    reliability: number; // 0..1 baseline observed link stability
    powerCost: number; // 0..1 relative energy cost (lower is better)
    contentionPenalty: number; // 0..1
  };
}

export interface TopologyCandidatePath {
  pathId: string;
  sourceNodeId: string;
  targetNodeId: string;
  nodeIds: string[];
  intermediateNodeIds: string[];
  edges: TopologyEdge[];
  hopCount: number;
  allEdgesDirectlyObserved: boolean;
  minConfidence: number;
  estimatedLatencyMs: number;
  bottleneckBandwidthMbps: number;
  combinedBaselineReliability: number;
  combinedPowerCost: number;
}

export interface TopologyInvalidationEvent {
  eventId: string;
  timestamp: string;
  reason: string;
  affectedNodeIds: string[];
  affectedEdgeIds: string[];
}

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val >>> 0;
}

function uint32ToIpv4(num: number): string {
  const n = num >>> 0;
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function netmaskToPrefixLength(netmask: string): number {
  const u = ipv4ToUint32(netmask);
  if (u === null) return 24;
  let bits = 0;
  let foundZero = false;
  for (let i = 31; i >= 0; i--) {
    const bit = (u >>> i) & 1;
    if (bit === 1) {
      if (foundZero) return 24; // non-contiguous mask fallback
      bits++;
    } else {
      foundZero = true;
    }
  }
  return bits;
}

function classifyInterfaceMedia(ifaceName: string, address: string, internal: boolean): InterfaceMediaKind {
  if (internal || address.startsWith('127.')) return 'loopback';
  const lower = ifaceName.toLowerCase();
  if (/^(usb|rndis|enx)/.test(lower) || address.startsWith('192.168.42.')) return 'usb_tether';
  if (/^(wg|tun|tap|ppp|tailscale|zt|utun)/.test(lower) || address.startsWith('100.')) return 'vpn_tunnel';
  if (/^(wl|wifi|ap\d|softap)/.test(lower) || address.startsWith('192.168.43.')) return 'wifi';
  if (/^(docker|br-|veth|virbr|cni|flannel)/.test(lower)) return 'virtual_bridge';
  return 'wired_ethernet';
}

/**
 * Pure IPv4 subnet & point-to-point route analyzer.
 * Explicitly handles:
 * - RFC 3021 /31 point-to-point links (2 usable endpoints, NO network/broadcast address assumption)
 * - /32 host routes (1 usable host endpoint, peer-to-peer / VPN / loopback)
 * - Conventional /0../30 subnets (network + broadcast addresses, usable hosts = 2^(32-p) - 2)
 */
export function analyzeIpv4CidrRoute(
  address: string,
  netmask: string,
  interfaceName = 'eth0',
  options?: { internal?: boolean; macAddress?: string; gatewayIp?: string }
): AnalyzedIpv4Route {
  const ipInt = ipv4ToUint32(address) ?? 0;
  const maskInt = ipv4ToUint32(netmask) ?? 0xffffff00;
  const prefixLength = netmaskToPrefixLength(netmask);
  const internal = Boolean(options?.internal || address.startsWith('127.'));
  const mediaKind = classifyInterfaceMedia(interfaceName, address, internal);

  if (internal) {
    return {
      interfaceName,
      address,
      netmask,
      prefixLength,
      cidr: `${address}/${prefixLength}`,
      routingKind: 'loopback',
      mediaKind: 'loopback',
      networkAddress: uint32ToIpv4((ipInt & maskInt) >>> 0),
      broadcastAddress: null,
      usableHostCount: 1,
      peerAddress: null,
      gatewayIp: options?.gatewayIp,
      internal: true,
      macAddress: options?.macAddress,
    };
  }

  if (prefixLength === 32) {
    return {
      interfaceName,
      address,
      netmask,
      prefixLength: 32,
      cidr: `${address}/32`,
      routingKind: 'host_route_32',
      mediaKind,
      networkAddress: null,
      broadcastAddress: null,
      usableHostCount: 1,
      peerAddress: options?.gatewayIp ?? null,
      gatewayIp: options?.gatewayIp,
      internal: false,
      macAddress: options?.macAddress,
    };
  }

  if (prefixLength === 31) {
    // RFC 3021 point-to-point link: BOTH addresses are valid host endpoints; no network or broadcast address
    const peerInt = (ipInt ^ 1) >>> 0;
    const baseInt = (ipInt & 0xfffffffe) >>> 0;
    return {
      interfaceName,
      address,
      netmask,
      prefixLength: 31,
      cidr: `${uint32ToIpv4(baseInt)}/31`,
      routingKind: 'point_to_point_rfc3021',
      mediaKind,
      networkAddress: null,
      broadcastAddress: null,
      usableHostCount: 2,
      peerAddress: uint32ToIpv4(peerInt),
      gatewayIp: options?.gatewayIp ?? uint32ToIpv4(peerInt),
      internal: false,
      macAddress: options?.macAddress,
    };
  }

  const netInt = (ipInt & maskInt) >>> 0;
  const bcastInt = (netInt | (~maskInt >>> 0)) >>> 0;
  const totalAddrs = Math.pow(2, 32 - prefixLength);
  const usableHostCount = Math.max(0, totalAddrs - 2);

  return {
    interfaceName,
    address,
    netmask,
    prefixLength,
    cidr: `${uint32ToIpv4(netInt)}/${prefixLength}`,
    routingKind: 'conventional_subnet',
    mediaKind,
    networkAddress: uint32ToIpv4(netInt),
    broadcastAddress: uint32ToIpv4(bcastInt),
    usableHostCount,
    peerAddress: null,
    gatewayIp: options?.gatewayIp,
    internal: false,
    macAddress: options?.macAddress,
  };
}

/**
 * Stage 3 & Stage 6: Self-Discovering Network Topology & Resource Relationship Graph.
 *
 * Maintains live participant identity, discovery freshness, advertised vs verified capabilities,
 * explicit relay authorization, L2/L3 interfaces (including /31 & /32 point-to-point links),
 * directly observed vs inferred edges, and automatic downstream invalidation when devices disappear.
 */
export class TopologyRelationshipGraph {
  private readonly nodes = new Map<string, TopologyNode>();
  private readonly edges = new Map<string, TopologyEdge>();
  private localRoutes: AnalyzedIpv4Route[] = [];
  private readonly invalidationListeners = new Set<(evt: TopologyInvalidationEvent) => void>();
  private readonly recentInvalidations: TopologyInvalidationEvent[] = [];

  constructor(
    private readonly deps: {
      nodeIdentity: UniversalNodeIdentityManager;
      registry: CapabilityRegistry;
      udcr: UniversalDeviceCapabilityRegistry;
      federation: PeerFederationManager;
      tupleSpace?: LindaTupleSpace;
    }
  ) {}

  onTopologyInvalidated(listener: (evt: TopologyInvalidationEvent) => void): () => void {
    this.invalidationListeners.add(listener);
    return () => this.invalidationListeners.delete(listener);
  }

  private emitInvalidation(reason: string, affectedNodeIds: string[], affectedEdgeIds: string[]): void {
    const evt: TopologyInvalidationEvent = {
      eventId: `topo_inv_${crypto.randomBytes(5).toString('hex')}`,
      timestamp: new Date().toISOString(),
      reason,
      affectedNodeIds: Array.from(new Set(affectedNodeIds)),
      affectedEdgeIds: Array.from(new Set(affectedEdgeIds)),
    };
    this.recentInvalidations.unshift(evt);
    if (this.recentInvalidations.length > 50) {
      this.recentInvalidations.splice(50);
    }
    for (const listener of this.invalidationListeners) {
      try {
        listener(evt);
      } catch {
        // Keep graph consistent even if listener throws
      }
    }
  }

  /**
   * Self-discovers live L2/L3 network interfaces, Linux routing table gateways,
   * local registered systems, UDCR devices, and enrolled federated peers.
   */
  async discoverLocalTopology(): Promise<{
    discoveredAt: string;
    localNodeId: string;
    routes: AnalyzedIpv4Route[];
    nodeCount: number;
    edgeCount: number;
  }> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const localNodeId = this.deps.nodeIdentity.getNodeId();

    // 1. Parse live Linux gateways (read-only) if present
    const gatewayByIface = new Map<string, string>();
    if (process.platform === 'linux') {
      try {
        const routeRaw = await fs.readFile('/proc/net/route', 'utf8');
        const lines = routeRaw.trim().split('\n').slice(1);
        for (const line of lines) {
          const cols = line.trim().split(/\s+/);
          if (cols.length >= 3) {
            const iface = cols[0]!;
            const gwHex = cols[2]!;
            if (/^[0-9A-Fa-f]{8}$/.test(gwHex) && gwHex !== '00000000') {
              const gwIp = [
                parseInt(gwHex.slice(6, 8), 16),
                parseInt(gwHex.slice(4, 6), 16),
                parseInt(gwHex.slice(2, 4), 16),
                parseInt(gwHex.slice(0, 2), 16),
              ].join('.');
              if (!gwIp.startsWith('169.254.')) {
                gatewayByIface.set(iface, gwIp);
              }
            }
          }
        }
      } catch {
        // Non-Linux or restricted procfs
      }
    }

    // 2. Analyze every IPv4 interface cleanly (conventional, /31 P2P, /32 host route, loopback)
    const analyzedRoutes: AnalyzedIpv4Route[] = [];
    for (const [iface, addrs] of Object.entries(os.networkInterfaces())) {
      for (const addr of addrs ?? []) {
        if (addr.family !== 'IPv4') continue;
        analyzedRoutes.push(
          analyzeIpv4CidrRoute(addr.address, addr.netmask, iface, {
            internal: addr.internal,
            macAddress: addr.mac,
            gatewayIp: gatewayByIface.get(iface),
          })
        );
      }
    }
    this.localRoutes = analyzedRoutes;

    // 3. Upsert local host node
    const totalMem = os.totalmem();
    const memPct = totalMem > 0 ? Math.round(((totalMem - os.freemem()) / totalMem) * 1000) / 10 : 30;
    const cpuNorm = (os.loadavg()[0] ?? 0) / Math.max(1, os.cpus().length);
    const localMethods = Array.from(
      new Set([
        'in_process',
        ...analyzedRoutes.filter((r) => !r.internal).map((r) => `${r.mediaKind}:${r.interfaceName}(${r.cidr})`),
      ])
    );

    const existingLocal = this.nodes.get(localNodeId);
    this.upsertNode({
      nodeId: localNodeId,
      identity: {
        nodeId: localNodeId,
        displayName: `Local SoSC Node (${os.hostname()})`,
        origin: 'local_host',
        trustLevel: 'verified',
        verifiedIdentity: true,
      },
      discovery: {
        status: 'online',
        discoveredAt: existingLocal?.discovery.discoveredAt ?? nowIso,
        lastSeenAt: nowIso,
        freshnessTtlMs: 300_000,
        expiresAt: new Date(nowMs + 300_000).toISOString(),
        provenance: 'live_node_os_inspection',
      },
      capabilities: existingLocal?.capabilities ?? [],
      intentRelay: existingLocal?.intentRelay ?? {
        supportsRelay: true,
        relayAuthorized: false,
        supportedTransports: ['in_process', 'lan_ethernet', 'federated_http', 'dtn_store_and_forward'],
        supportsFormatTranslation: true,
        supportsStoreAndForward: true,
        maxConcurrentRelays: 16,
      },
      communicationMethods: localMethods,
      resourceSummary: {
        cpuLoadNorm: Math.round(cpuNorm * 1000) / 1000,
        memoryUtilizationPct: memPct,
        powerSource: 'mains',
      },
    });

    // 4. Sync registered local USIC systems into topology graph + directly_observed local bus edges
    for (const sys of this.deps.registry.listSystems(false)) {
      const sysCaps = sys.contract.capabilities.map((c) => {
        const regCap = this.deps.registry.getCapability(sys.systemId, c.capabilityId);
        const state: TopologyCapabilityVerificationState = !sys.connected
          ? 'unavailable'
          : regCap?.verificationStatus === 'VERIFIED'
            ? 'verified'
            : 'advertised';
        const ops = sys.contract.operations.filter((o) => o.capabilityId === c.capabilityId);
        return {
          capabilityId: c.capabilityId,
          operations: ops.map((o) => o.operationId),
          state,
          requiredPermissions: Array.from(new Set(ops.flatMap((o) => o.requiredPermissions))),
          updatedAt: nowIso,
        };
      });

      const prevSys = this.nodes.get(sys.systemId);
      this.upsertNode({
        nodeId: sys.systemId,
        identity: {
          nodeId: sys.systemId,
          systemId: sys.systemId,
          displayName: sys.contract.name,
          origin: 'registered_system',
          trustLevel: sysCaps.some((c) => c.state === 'verified') ? 'verified' : 'provisional',
          verifiedIdentity: true,
        },
        discovery: {
          status: sys.connected ? 'online' : 'unavailable',
          discoveredAt: prevSys?.discovery.discoveredAt ?? nowIso,
          lastSeenAt: nowIso,
          freshnessTtlMs: 300_000,
          expiresAt: new Date(nowMs + 300_000).toISOString(),
          provenance: 'usic_capability_registry',
          unavailabilityReason: sys.connected ? undefined : 'Connector disconnected',
        },
        capabilities: sysCaps,
        intentRelay: prevSys?.intentRelay ?? {
          supportsRelay: false,
          relayAuthorized: false,
          supportedTransports: ['in_process'],
          supportsFormatTranslation: false,
          supportsStoreAndForward: false,
          maxConcurrentRelays: 0,
        },
        communicationMethods: sys.contract.endpoints.map((e) => e.uri),
      });

      this.upsertEdge({
        edgeId: `edge:${localNodeId}->${sys.systemId}`,
        fromNodeId: localNodeId,
        toNodeId: sys.systemId,
        relationshipKind: 'communication_link',
        epistemicOrigin: 'directly_observed',
        provenance: 'sosc_communication_bus_attachment',
        confidence: 1.0,
        observedAt: nowIso,
        freshnessTtlMs: 300_000,
        expiresAt: new Date(nowMs + 300_000).toISOString(),
        transportKind: 'in_process',
        bidirectional: true,
        active: sys.connected,
        relayPermitted: false,
        metrics: {
          latencyMs: 1,
          bandwidthMbps: 1000,
          reliability: 0.99,
          powerCost: 0.05,
          contentionPenalty: 0,
        },
      });
    }

    // 5. Sync UDCR discovered devices
    for (const dev of this.deps.udcr.listDevices()) {
      const online = ['connected', 'permitted', 'operational'].includes(dev.highestVerifiedStage);
      const prevDev = this.nodes.get(dev.deviceId);
      this.upsertNode({
        nodeId: dev.deviceId,
        identity: {
          nodeId: dev.deviceId,
          deviceId: dev.deviceId,
          displayName: dev.displayName,
          origin: 'udcr_device',
          trustLevel: online ? 'verified' : 'provisional',
          verifiedIdentity: online,
        },
        discovery: {
          status: online ? 'online' : 'degraded',
          discoveredAt: prevDev?.discovery.discoveredAt ?? nowIso,
          lastSeenAt: nowIso,
          freshnessTtlMs: 300_000,
          expiresAt: new Date(nowMs + 300_000).toISOString(),
          provenance: `udcr:${dev.highestVerifiedStage}`,
        },
        capabilities: (dev.availableCapabilities ?? []).map((capabilityId) => ({
          capabilityId,
          operations: [],
          state:
            dev.highestVerifiedStage === 'operational' || dev.highestVerifiedStage === 'permitted'
              ? 'verified'
              : dev.highestVerifiedStage === 'connected'
                ? 'available'
                : 'advertised',
          requiredPermissions: [],
          updatedAt: nowIso,
        })),
        intentRelay: prevDev?.intentRelay ?? {
          supportsRelay: false,
          relayAuthorized: false,
          supportedTransports: [...(dev.availableInterfaces ?? [])],
          supportsFormatTranslation: false,
          supportsStoreAndForward: false,
          maxConcurrentRelays: 0,
        },
        communicationMethods: [...(dev.availableInterfaces ?? []), ...(dev.supportedProtocols ?? [])],
      });

      const devInterfaces = dev.availableInterfaces ?? [];
      this.upsertEdge({
        edgeId: `edge:${localNodeId}->${dev.deviceId}`,
        fromNodeId: localNodeId,
        toNodeId: dev.deviceId,
        relationshipKind: 'communication_link',
        epistemicOrigin: online ? 'directly_observed' : 'inferred',
        provenance: `udcr_stage:${dev.highestVerifiedStage}`,
        confidence: online ? 0.95 : 0.45,
        observedAt: nowIso,
        freshnessTtlMs: 300_000,
        expiresAt: new Date(nowMs + 300_000).toISOString(),
        transportKind: devInterfaces.includes('serial')
          ? 'serial'
          : devInterfaces.includes('ble') || devInterfaces.includes('bluetooth_classic')
            ? 'ble'
            : 'lan_ethernet',
        bidirectional: true,
        active: online,
        relayPermitted: false,
        metrics: {
          latencyMs: 12,
          bandwidthMbps: 100,
          reliability: online ? 0.92 : 0.5,
          powerCost: 0.25,
          contentionPenalty: 0,
        },
      });
    }

    // 6. Sync federated peers
    for (const peer of this.deps.federation.listPeers()) {
      const revoked = Boolean(peer.revoked || peer.status === 'revoked');
      const online = !revoked && peer.status === 'verified_online';
      const prevPeer = this.nodes.get(peer.nodeId);
      const caps = (peer.lastStateSnapshot?.payload.capabilities ?? []).map((c) => ({
        capabilityId: c.capabilityId,
        operations: [],
        state: (c.verificationStatus === 'VERIFIED' ? 'verified' : 'advertised') as TopologyCapabilityVerificationState,
        requiredPermissions: [],
        updatedAt: nowIso,
      }));

      this.upsertNode({
        nodeId: peer.nodeId,
        identity: {
          nodeId: peer.nodeId,
          displayName: peer.manifest.payload.displayName,
          origin: 'federated_peer',
          trustLevel: revoked ? 'revoked' : peer.signatureVerified ? 'verified' : 'provisional',
          verifiedIdentity: Boolean(peer.signatureVerified && !revoked),
        },
        discovery: {
          status: revoked || peer.status === 'unreachable' ? 'unavailable' : online ? 'online' : 'degraded',
          discoveredAt: prevPeer?.discovery.discoveredAt ?? nowIso,
          lastSeenAt: nowIso,
          freshnessTtlMs: 180_000,
          expiresAt: new Date(nowMs + 180_000).toISOString(),
          provenance: 'udca_peer_federation',
          unavailabilityReason: revoked ? 'Peer revoked' : peer.status === 'unreachable' ? 'Peer unreachable' : undefined,
        },
        capabilities: caps,
        intentRelay: prevPeer?.intentRelay ?? {
          supportsRelay: true,
          relayAuthorized: false,
          supportedTransports: ['federated_http'],
          supportsFormatTranslation: false,
          supportsStoreAndForward: false,
          maxConcurrentRelays: 4,
        },
        communicationMethods: peer.endpointUrl ? [peer.endpointUrl] : [],
      });

      this.upsertEdge({
        edgeId: `edge:${localNodeId}->${peer.nodeId}`,
        fromNodeId: localNodeId,
        toNodeId: peer.nodeId,
        relationshipKind: 'communication_link',
        epistemicOrigin: online ? 'directly_observed' : 'inferred',
        provenance: 'udca_federation_heartbeat',
        confidence: online ? 0.96 : 0.4,
        observedAt: nowIso,
        freshnessTtlMs: 180_000,
        expiresAt: new Date(nowMs + 180_000).toISOString(),
        transportKind: 'federated_http',
        bidirectional: true,
        active: online,
        relayPermitted: false,
        metrics: {
          latencyMs: Math.max(1, peer.rttMs ?? 25),
          bandwidthMbps: 200,
          reliability: Math.max(0.1, 1 - (peer.consecutiveFailures ?? 0) * 0.2),
          powerCost: 0.2,
          contentionPenalty: 0,
        },
      });
    }

    this.pruneExpired(nowMs);

    return {
      discoveredAt: nowIso,
      localNodeId,
      routes: [...this.localRoutes],
      nodeCount: this.nodes.size,
      edgeCount: this.edges.size,
    };
  }

  upsertNode(node: TopologyNode): TopologyNode {
    const clone: TopologyNode = {
      ...node,
      identity: { ...node.identity },
      discovery: { ...node.discovery },
      capabilities: node.capabilities.map((c) => ({
        ...c,
        operations: [...c.operations],
        requiredPermissions: [...c.requiredPermissions],
      })),
      intentRelay: {
        ...node.intentRelay,
        supportedTransports: [...node.intentRelay.supportedTransports],
      },
      communicationMethods: [...node.communicationMethods],
      resourceSummary: node.resourceSummary ? { ...node.resourceSummary } : undefined,
    };
    this.nodes.set(clone.nodeId, clone);
    return clone;
  }

  /**
   * Stage 3: Advertise a capability on a discovered participant (state = 'advertised', NEVER auto-verified).
   */
  async advertiseCapability(params: {
    nodeId: string;
    capabilityId: string;
    operations?: string[];
    requiredPermissions?: string[];
    resourceConstraint?: string;
    ttlMs?: number;
  }): Promise<TopologyNode> {
    const node = this.nodes.get(params.nodeId);
    if (!node) {
      throw new Error(`Topology node "${params.nodeId}" not found.`);
    }
    const nowIso = new Date().toISOString();
    const existing = node.capabilities.find((c) => c.capabilityId === params.capabilityId);
    if (existing) {
      existing.operations = Array.from(new Set([...existing.operations, ...(params.operations ?? [])]));
      existing.requiredPermissions = Array.from(
        new Set([...existing.requiredPermissions, ...(params.requiredPermissions ?? [])])
      );
      if (params.resourceConstraint) existing.resourceConstraint = params.resourceConstraint;
      if (existing.state === 'unavailable') existing.state = 'advertised';
      existing.updatedAt = nowIso;
    } else {
      node.capabilities.push({
        capabilityId: params.capabilityId,
        operations: [...(params.operations ?? [])],
        state: 'advertised',
        requiredPermissions: [...(params.requiredPermissions ?? [])],
        resourceConstraint: params.resourceConstraint,
        updatedAt: nowIso,
      });
    }
    node.discovery.lastSeenAt = nowIso;
    if (params.ttlMs) {
      node.discovery.freshnessTtlMs = params.ttlMs;
      node.discovery.expiresAt = new Date(Date.now() + params.ttlMs).toISOString();
    }

    if (this.deps.tupleSpace) {
      await this.deps.tupleSpace.out(
        'capability_announcements',
        {
          nodeId: params.nodeId,
          capabilityId: params.capabilityId,
          state: existing?.state ?? 'advertised',
          operations: params.operations ?? [],
        },
        params.nodeId,
        Math.max(10, Math.round((params.ttlMs ?? node.discovery.freshnessTtlMs) / 1000)),
        {
          ownerId: params.nodeId,
          idempotencyKey: `cap_adv:${params.nodeId}:${params.capabilityId}`,
        }
      );
    }

    return node;
  }

  /**
   * Stage 3: Explicitly promote a capability to 'verified' after live probe/evidence.
   */
  verifyCapabilityOnNode(nodeId: string, capabilityId: string): TopologyNode {
    const node = this.nodes.get(nodeId);
    if (!node) throw new Error(`Topology node "${nodeId}" not found.`);
    const cap = node.capabilities.find((c) => c.capabilityId === capabilityId);
    if (!cap) throw new Error(`Capability "${capabilityId}" is not advertised on node "${nodeId}".`);
    cap.state = 'verified';
    cap.updatedAt = new Date().toISOString();
    return node;
  }

  /**
   * Stage 8: Explicitly authorize an intermediate node for intent relay (NEVER implicit from connectivity).
   */
  grantRelayAuthorization(params: {
    nodeId: string;
    grantId: string;
    authorizedBy: string;
    permitOnConnectedEdges?: boolean;
  }): TopologyNode {
    const node = this.nodes.get(params.nodeId);
    if (!node) throw new Error(`Topology node "${params.nodeId}" not found.`);
    if (!node.intentRelay.supportsRelay) {
      throw new Error(`Node "${params.nodeId}" does not advertise intent relay support.`);
    }
    node.intentRelay.relayAuthorized = true;
    node.intentRelay.relayAuthorizationGrantId = params.grantId;
    node.intentRelay.relayAuthorizedBy = params.authorizedBy;
    node.intentRelay.relayAuthorizedAt = new Date().toISOString();
    if (params.permitOnConnectedEdges) {
      for (const edge of this.edges.values()) {
        if (edge.fromNodeId === params.nodeId || edge.toNodeId === params.nodeId) {
          edge.relayPermitted = true;
        }
      }
    }
    return node;
  }

  revokeRelayAuthorization(nodeId: string, reason: string): void {
    const node = this.nodes.get(nodeId);
    if (!node) return;
    node.intentRelay.relayAuthorized = false;
    node.intentRelay.relayAuthorizationGrantId = undefined;
    const affectedEdges: string[] = [];
    for (const edge of this.edges.values()) {
      if (edge.fromNodeId === nodeId || edge.toNodeId === nodeId) {
        edge.relayPermitted = false;
        affectedEdges.push(edge.edgeId);
      }
    }
    this.emitInvalidation(`Relay authorization revoked for ${nodeId}: ${reason}`, [nodeId], affectedEdges);
  }

  upsertEdge(edge: TopologyEdge): TopologyEdge {
    const clone: TopologyEdge = {
      ...edge,
      metrics: { ...edge.metrics },
    };
    this.edges.set(clone.edgeId, clone);
    return clone;
  }

  /**
   * Stage 3 & Stage 6: Immediately marks a participant unavailable/disappeared, deactivates incident edges,
   * and fires invalidation events so no stale execution or path assumptions survive.
   */
  markNodeUnavailable(nodeId: string, reason: string): TopologyInvalidationEvent {
    const node = this.nodes.get(nodeId);
    const affectedEdges: string[] = [];
    if (node) {
      node.discovery.status = 'unavailable';
      node.discovery.unavailabilityReason = reason;
      for (const cap of node.capabilities) {
        cap.state = 'unavailable';
      }
    }
    for (const edge of this.edges.values()) {
      if (edge.fromNodeId === nodeId || edge.toNodeId === nodeId) {
        edge.active = false;
        affectedEdges.push(edge.edgeId);
      }
    }
    this.emitInvalidation(`Node "${nodeId}" unavailable: ${reason}`, [nodeId], affectedEdges);
    return this.recentInvalidations[0]!;
  }

  /**
   * Prunes/expires stale nodes and edges whose freshness TTL has elapsed.
   */
  pruneExpired(nowMs = Date.now()): { expiredNodeIds: string[]; expiredEdgeIds: string[] } {
    const expiredNodeIds: string[] = [];
    const expiredEdgeIds: string[] = [];

    for (const node of this.nodes.values()) {
      if (node.discovery.status === 'online' || node.discovery.status === 'degraded') {
        if (nowMs > Date.parse(node.discovery.expiresAt)) {
          node.discovery.status = 'expired';
          node.discovery.unavailabilityReason = 'Discovery TTL expired without refresh.';
          for (const cap of node.capabilities) {
            cap.state = 'unavailable';
          }
          expiredNodeIds.push(node.nodeId);
        }
      }
    }

    for (const edge of this.edges.values()) {
      const fromUnavailable = expiredNodeIds.includes(edge.fromNodeId);
      const toUnavailable = expiredNodeIds.includes(edge.toNodeId);
      if (edge.active && (nowMs > Date.parse(edge.expiresAt) || fromUnavailable || toUnavailable)) {
        edge.active = false;
        expiredEdgeIds.push(edge.edgeId);
      }
    }

    if (expiredNodeIds.length > 0 || expiredEdgeIds.length > 0) {
      this.emitInvalidation(
        `Expired ${expiredNodeIds.length} node(s) and ${expiredEdgeIds.length} edge(s) after freshness TTL elapsed.`,
        expiredNodeIds,
        expiredEdgeIds
      );
    }

    return { expiredNodeIds, expiredEdgeIds };
  }

  getNode(nodeId: string): TopologyNode | undefined {
    this.pruneExpired();
    return this.nodes.get(nodeId);
  }

  listNodes(): TopologyNode[] {
    this.pruneExpired();
    return Array.from(this.nodes.values());
  }

  listEdges(): TopologyEdge[] {
    this.pruneExpired();
    return Array.from(this.edges.values());
  }

  listLocalRoutes(): AnalyzedIpv4Route[] {
    return [...this.localRoutes];
  }

  /**
   * Finds loop-free simple paths from sourceNodeId to targetNodeId across active edges,
   * bounded by maxHops (default 4) with strict visited-node cycle prevention.
   */
  findPaths(
    sourceNodeId: string,
    targetNodeId: string,
    options?: {
      maxHops?: number;
      allowInferred?: boolean;
      excludeNodeIds?: string[];
      excludeEdgeIds?: string[];
    }
  ): TopologyCandidatePath[] {
    this.pruneExpired();
    const maxHops = Math.max(1, Math.min(8, options?.maxHops ?? 4));
    const allowInferred = options?.allowInferred ?? true;
    const excludeNodes = new Set(options?.excludeNodeIds ?? []);
    const excludeEdges = new Set(options?.excludeEdgeIds ?? []);

    if (sourceNodeId === targetNodeId) {
      return [];
    }

    const source = this.nodes.get(sourceNodeId);
    const target = this.nodes.get(targetNodeId);
    if (!source || !target) return [];
    if (source.discovery.status === 'unavailable' || source.discovery.status === 'expired') return [];
    if (target.discovery.status === 'unavailable' || target.discovery.status === 'expired') return [];
    if (excludeNodes.has(sourceNodeId) || excludeNodes.has(targetNodeId)) return [];

    // Build adjacency list over active non-excluded edges
    const adj = new Map<string, Array<{ nextNodeId: string; edge: TopologyEdge }>>();
    for (const edge of this.edges.values()) {
      if (!edge.active) continue;
      if (excludeEdges.has(edge.edgeId)) continue;
      if (!allowInferred && edge.epistemicOrigin === 'inferred') continue;
      if (
        edge.relationshipKind !== 'communication_link' &&
        edge.relationshipKind !== 'eligible_relay'
      ) {
        continue;
      }

      const listA = adj.get(edge.fromNodeId) ?? [];
      listA.push({ nextNodeId: edge.toNodeId, edge });
      adj.set(edge.fromNodeId, listA);

      if (edge.bidirectional) {
        const listB = adj.get(edge.toNodeId) ?? [];
        listB.push({ nextNodeId: edge.fromNodeId, edge });
        adj.set(edge.toNodeId, listB);
      }
    }

    const results: TopologyCandidatePath[] = [];
    const visited = new Set<string>([sourceNodeId]);

    const dfs = (current: string, pathNodes: string[], pathEdges: TopologyEdge[]): void => {
      if (pathEdges.length > maxHops) return;
      if (current === targetNodeId && pathEdges.length > 0) {
        const pathId = `path:${pathNodes.join('->')}[${pathEdges.map((e) => e.edgeId).join('|')}]`;
        const intermediateNodeIds = pathNodes.slice(1, -1);
        const estimatedLatencyMs = pathEdges.reduce((sum, e) => sum + e.metrics.latencyMs, 0);
        const bottleneckBandwidthMbps = Math.min(...pathEdges.map((e) => e.metrics.bandwidthMbps));
        const combinedBaselineReliability = pathEdges.reduce((prod, e) => prod * e.metrics.reliability, 1);
        const combinedPowerCost = pathEdges.reduce((sum, e) => sum + e.metrics.powerCost, 0) / pathEdges.length;
        const minConfidence = Math.min(...pathEdges.map((e) => e.confidence));
        const allEdgesDirectlyObserved = pathEdges.every((e) => e.epistemicOrigin === 'directly_observed');

        results.push({
          pathId,
          sourceNodeId,
          targetNodeId,
          nodeIds: [...pathNodes],
          intermediateNodeIds,
          edges: [...pathEdges],
          hopCount: pathEdges.length,
          allEdgesDirectlyObserved,
          minConfidence: Math.round(minConfidence * 1000) / 1000,
          estimatedLatencyMs: Math.round(estimatedLatencyMs * 100) / 100,
          bottleneckBandwidthMbps: Math.round(bottleneckBandwidthMbps * 100) / 100,
          combinedBaselineReliability: Math.round(combinedBaselineReliability * 10000) / 10000,
          combinedPowerCost: Math.round(combinedPowerCost * 1000) / 1000,
        });
        return;
      }

      if (pathEdges.length === maxHops) return;

      for (const { nextNodeId, edge } of adj.get(current) ?? []) {
        if (visited.has(nextNodeId)) continue; // strict loop prevention
        if (excludeNodes.has(nextNodeId)) continue;
        const nextNode = this.nodes.get(nextNodeId);
        if (!nextNode || nextNode.discovery.status === 'unavailable' || nextNode.discovery.status === 'expired') {
          continue;
        }
        visited.add(nextNodeId);
        pathNodes.push(nextNodeId);
        pathEdges.push(edge);
        dfs(nextNodeId, pathNodes, pathEdges);
        pathEdges.pop();
        pathNodes.pop();
        visited.delete(nextNodeId);
      }
    };

    dfs(sourceNodeId, [sourceNodeId], []);
    return results;
  }

  getSnapshot() {
    const nodes = this.listNodes();
    const edges = this.listEdges();
    return {
      capturedAt: new Date().toISOString(),
      summary: {
        totalNodes: nodes.length,
        onlineNodes: nodes.filter((n) => n.discovery.status === 'online').length,
        unavailableOrExpiredNodes: nodes.filter(
          (n) => n.discovery.status === 'unavailable' || n.discovery.status === 'expired'
        ).length,
        relayAuthorizedNodes: nodes.filter((n) => n.intentRelay.relayAuthorized).length,
        totalEdges: edges.length,
        activeEdges: edges.filter((e) => e.active).length,
        directlyObservedEdges: edges.filter((e) => e.epistemicOrigin === 'directly_observed').length,
        inferredEdges: edges.filter((e) => e.epistemicOrigin === 'inferred').length,
        localRoutesCount: this.localRoutes.length,
        pointToPointRoutesCount: this.localRoutes.filter(
          (r) => r.routingKind === 'point_to_point_rfc3021' || r.routingKind === 'host_route_32'
        ).length,
      },
      localRoutes: [...this.localRoutes],
      nodes,
      edges,
      recentInvalidations: this.recentInvalidations.slice(0, 15),
    };
  }
}
