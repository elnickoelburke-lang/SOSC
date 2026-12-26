/**
 * Global Connectivity Atlas — Core Types & Five-Tier Epistemic Model.
 *
 * Architectural invariants:
 * 1. Strict 5-tier epistemic separation:
 *    - Tier 1: known_infrastructure   (published public datasets: BGP, RIR, PeeringDB, cables)
 *    - Tier 2: inferred_relationship  (derived AS relationships, AS-path adjacency, shared IXPs)
 *    - Tier 3: observed_connectivity  (empirical RIPE Atlas or policy-permitted reachability probes)
 *    - Tier 4: verified_capability    (verified via UDCR, UPF, SDIM, or USIC contracts)
 *    - Tier 5: authorized_resource    (verified capability/relay holding an active SecurityEngine grant + URAL eligibility)
 * 2. Public intelligence (Tiers 1-3) is strictly advisory and NEVER grants execution authority or relay rights.
 * 3. Public measurement probes are strictly separated from Participating SoSC Relay Nodes.
 * 4. Medium-agnostic model: internet infrastructure baseline plus local, wireless, industrial, cellular, satellite, and DTN links.
 */

export type AtlasEpistemicTier =
  | 'known_infrastructure'
  | 'inferred_relationship'
  | 'observed_connectivity'
  | 'verified_capability'
  | 'authorized_resource';

export const ATLAS_EPISTEMIC_TIER_RANK: Readonly<Record<AtlasEpistemicTier, number>> = {
  known_infrastructure: 1,
  inferred_relationship: 2,
  observed_connectivity: 3,
  verified_capability: 4,
  authorized_resource: 5,
};

export const ATLAS_PUBLIC_INTELLIGENCE_TIERS: ReadonlySet<AtlasEpistemicTier> = new Set([
  'known_infrastructure',
  'inferred_relationship',
  'observed_connectivity',
]);

export const ATLAS_EXECUTABLE_TIERS: ReadonlySet<AtlasEpistemicTier> = new Set([
  'verified_capability',
  'authorized_resource',
]);

export type AtlasMediumKind =
  | 'bgp_peering'
  | 'ixp_fabric'
  | 'optical_backbone'
  | 'submarine_cable'
  | 'wired_ethernet'
  | 'wifi'
  | 'bluetooth_ble'
  | 'usb'
  | 'serial_industrial'
  | 'cellular'
  | 'satellite'
  | 'vpn_tunnel'
  | 'dtn_store_and_forward'
  | 'in_process';

export type AtlasNodeKind =
  | 'asn'
  | 'ip_prefix'
  | 'ixp'
  | 'facility'
  | 'submarine_cable'
  | 'gateway'
  | 'measurement_probe'
  | 'sosc_node'
  | 'device_endpoint';

export type AtlasEdgeRelationshipKind =
  | 'bgp_customer_provider'
  | 'bgp_peer_to_peer'
  | 'bgp_sibling'
  | 'bgp_as_path_adjacency'
  | 'prefix_originated_by'
  | 'ixp_member'
  | 'facility_present'
  | 'submarine_landing'
  | 'backbone_segment'
  | 'observed_connectivity_hop'
  | 'local_physical_link'
  | 'authorized_relay_corridor';

export type AtlasSourceKind =
  | 'bgp_ris'
  | 'caida_as_rel'
  | 'peeringdb'
  | 'rir_allocation'
  | 'submarine_cable_map'
  | 'ripe_atlas'
  | 'local_topology'
  | 'udcr_verification'
  | 'upf_verification'
  | 'sdim_security_grant';

export interface AtlasProvenanceRecord {
  sourceKind: AtlasSourceKind;
  sourceRef: string;
  observedAt: string;
  ingestedAt: string;
  ttlSeconds: number;
  expiresAt: string;
  confidence: number; // 0..1
  note?: string;
}

export interface AtlasGeoHint {
  countryCode?: string;
  city?: string;
  region?: string;
  latitude?: number;
  longitude?: number;
}

export interface AtlasNode {
  nodeId: string;
  entityKind: AtlasNodeKind;
  label: string;
  epistemicTier: AtlasEpistemicTier;
  asn?: number;
  cidr?: string;
  ipVersion?: 4 | 6;
  organization?: string;
  geo?: AtlasGeoHint;
  mediaCapabilities: AtlasMediumKind[];
  protocolIds: string[];
  verifiedCapabilities: string[];
  /** True ONLY for public measurement infrastructure (e.g., RIPE Atlas probes). Public probes can NEVER be relays. */
  isPublicMeasurementProbe: boolean;
  /** True ONLY when backed by an active ParticipatingRelayRecord + live SecurityEngine grant. */
  isParticipatingRelay: boolean;
  provenance: AtlasProvenanceRecord;
  attributes: Record<string, string | number | boolean>;
  createdAt: string;
  updatedAt: string;
}

export interface AtlasEdge {
  edgeId: string;
  fromNodeId: string;
  toNodeId: string;
  relationshipKind: AtlasEdgeRelationshipKind;
  epistemicTier: AtlasEpistemicTier;
  medium: AtlasMediumKind;
  bidirectional: boolean;
  latencyMs?: number;
  bandwidthMbps?: number;
  packetLossPct?: number;
  mtu?: number;
  intermittentDtn: boolean;
  /** Explicitly true ONLY for edges bound to an authorized participating relay or verified direct local link */
  relayEligible: boolean;
  provenance: AtlasProvenanceRecord;
  attributes: Record<string, string | number | boolean>;
  createdAt: string;
  updatedAt: string;
}

export interface AtlasMeasurementObservation {
  observationId: string;
  measurementKind: 'ping' | 'traceroute' | 'dns' | 'reachability_probe';
  sourceNodeId: string;
  targetRef: string;
  targetNodeId?: string;
  probeId?: string;
  /** Explicitly documents that only connectivity metadata (RTT/hops/reachability) was recorded, never traffic payloads */
  trafficPayloadInspected: false;
  reachable: boolean;
  rttMs?: number;
  minRttMs?: number;
  maxRttMs?: number;
  packetLossPct?: number;
  hopAddresses?: string[];
  medium: AtlasMediumKind;
  observedAt: string;
  expiresAt: string;
  sourceRef: string;
}

export interface ParticipatingRelayRecord {
  relayId: string;
  nodeId: string;
  systemId: string;
  displayName: string;
  epistemicTier: 'authorized_resource' | 'verified_capability';
  status: 'active' | 'revoked' | 'suspended';
  sdimVerified: boolean;
  securityGrantId: string;
  uralResourceKey: string;
  allowedMedia: AtlasMediumKind[];
  supportedProtocols: string[];
  maxConcurrentRelays: number;
  maxBandwidthMbps: number;
  supportsStoreAndForward: boolean;
  geo?: AtlasGeoHint;
  asn?: number;
  authorizedBy: string;
  authorizedAt: string;
  revokedAt?: string;
  revocationReason?: string;
  updatedAt: string;
}

export interface RegisterParticipatingRelayInput {
  nodeId: string;
  systemId: string;
  displayName: string;
  actorId: string;
  allowedMedia: AtlasMediumKind[];
  supportedProtocols?: string[];
  maxConcurrentRelays?: number;
  maxBandwidthMbps?: number;
  supportsStoreAndForward?: boolean;
  geo?: AtlasGeoHint;
  asn?: number;
}

export interface RegisterParticipatingRelayResult {
  registered: boolean;
  relay?: ParticipatingRelayRecord;
  errorCode?:
    | 'PUBLIC_PROBE_CANNOT_BE_RELAY'
    | 'IDENTITY_NOT_VERIFIED'
    | 'PERMISSION_DENIED'
    | 'INVALID_INPUT';
  reason: string;
}

export interface AtlasCorridorSegment {
  edgeId: string;
  fromNodeId: string;
  toNodeId: string;
  medium: AtlasMediumKind;
  relationshipKind: AtlasEdgeRelationshipKind;
  epistemicTier: AtlasEpistemicTier;
  estimatedLatencyMs: number;
  intermittentDtn: boolean;
}

export interface AtlasCorridorCandidate {
  corridorId: string;
  classification: 'public_macro_advisory' | 'authorized_executable_corridor';
  /** Strictly false for Tiers 1-3 public intelligence corridors; true ONLY for Tier 4-5 verified & authorized corridors */
  executable: boolean;
  advisoryOnly: boolean;
  nodeIds: string[];
  intermediateRelayNodeIds: string[];
  segments: AtlasCorridorSegment[];
  mediaUsed: AtlasMediumKind[];
  lowestEpistemicTier: AtlasEpistemicTier;
  hopCount: number;
  estimatedLatencyMs: number;
  requiresDtnStoreAndForward: boolean;
  summary: string;
}

export interface AtlasCorridorPlanRequest {
  sourceNodeId: string;
  targetNodeId: string;
  actorId?: string;
  maxHops?: number;
  allowedMedia?: AtlasMediumKind[];
  excludedNodeIds?: string[];
  allowDtnStoreAndForward?: boolean;
  requireAuthorizedRelaysForExecution?: boolean;
}

export interface AtlasCorridorPlanResult {
  planId: string;
  plannedAt: string;
  sourceNodeId: string;
  targetNodeId: string;
  /** Advisory macro path across Tiers 1-5 (never executable on its own if it crosses Tier 1-3 nodes) */
  publicMacroCorridor: AtlasCorridorCandidate | null;
  /** Executable corridor strictly constrained to verified/authorized participating SoSC nodes & active relays */
  authorizedExecutableCorridor: AtlasCorridorCandidate | null;
  rejectedRelayCandidates: Array<{
    nodeId: string;
    epistemicTier?: AtlasEpistemicTier;
    reason: string;
  }>;
  summary: string;
}

export interface AtlasPrefixLookupResult {
  query: string;
  normalizedIp?: string;
  ipVersion?: 4 | 6;
  matchedPrefixes: Array<{
    node: AtlasNode;
    prefixLength: number;
    originAsns: AtlasNode[];
    ixps: AtlasNode[];
    facilities: AtlasNode[];
    upstreamProviders: number[];
    peers: number[];
    recentObservations: AtlasMeasurementObservation[];
  }>;
  longestPrefixMatch: AtlasNode | null;
}

export interface AtlasAsnLookupResult {
  asn: number;
  node: AtlasNode | null;
  originatedPrefixes: AtlasNode[];
  providers: number[];
  customers: number[];
  peers: number[];
  ixps: AtlasNode[];
  facilities: AtlasNode[];
  participatingRelays: ParticipatingRelayRecord[];
  recentObservations: AtlasMeasurementObservation[];
}

export interface AtlasIngestionSummary {
  runId: string;
  sourceKind: AtlasSourceKind;
  sourceRef: string;
  ingestedAt: string;
  nodesAddedOrUpdated: number;
  edgesAddedOrUpdated: number;
  observationsRecorded: number;
  protectedHigherTierSkips: number;
  warnings: string[];
}

export interface AtlasOverview {
  generatedAt: string;
  totalNodes: number;
  totalEdges: number;
  totalObservations: number;
  nodesByTier: Record<AtlasEpistemicTier, number>;
  nodesByKind: Partial<Record<AtlasNodeKind, number>>;
  edgesByMedium: Partial<Record<AtlasMediumKind, number>>;
  publicMeasurementProbeCount: number;
  activeParticipatingRelayCount: number;
  revokedParticipatingRelayCount: number;
  recentIngestionRuns: AtlasIngestionSummary[];
}

export interface AtlasLiveFetchPolicy {
  enabled: boolean;
  allowedHosts: string[];
  maxResponseBytes: number;
  timeoutMs: number;
}
