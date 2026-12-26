import crypto from 'node:crypto';
import type { CentralApplicationBrain } from '../brain/central-brain.js';
import type { TopologyEdgeTransportKind, TopologyRelationshipGraph } from '../coordination/topology-graph.js';
import type { UniversalDeviceCapabilityRegistry } from '../discovery/udcr.js';
import type { CrdtHlcConvergenceEngine } from '../hybrid/crdt-hlc-engine.js';
import type { UnifiedExperientialKnowledgeGraph } from '../intelligence/knowledge-graph.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import type { StorageAdapter } from '../storage/storage.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { UniversalProtocolFabric } from '../upf/fabric.js';
import {
  asnNodeId,
  cidrContainsIp,
  DEFAULT_ATLAS_LIVE_FETCH_POLICY,
  fetchPublicAtlasFeed,
  parseCaidaAsRelationships,
  parsePeeringDbSnapshot,
  parseRipeAtlasMeasurements,
  parseRipeRisBgpSnapshot,
  parseRirPrefixAllocations,
  parseSubmarineCableTopology,
  type CaidaAsRelEntryInput,
  type ParsedAtlasBatch,
  type PeeringDbSnapshotInput,
  type RipeAtlasMeasurementInput,
  type RipeRisBgpEntryInput,
  type RirPrefixAllocationInput,
  type SubmarineCableInput,
} from './public-intel-ingestors.js';
import { AtlasRelayRegistry } from './relay-registry.js';
import {
  ATLAS_EPISTEMIC_TIER_RANK,
  ATLAS_PUBLIC_INTELLIGENCE_TIERS,
  type AtlasAsnLookupResult,
  type AtlasCorridorCandidate,
  type AtlasCorridorPlanRequest,
  type AtlasCorridorPlanResult,
  type AtlasCorridorSegment,
  type AtlasEdge,
  type AtlasEpistemicTier,
  type AtlasGeoHint,
  type AtlasIngestionSummary,
  type AtlasLiveFetchPolicy,
  type AtlasLookupOptions,
  type AtlasMeasurementObservation,
  type AtlasMediumKind,
  type AtlasNode,
  type AtlasOverview,
  type AtlasPrefixLookupResult,
  type AtlasPruneOptions,
  type AtlasPruneResult,
  type ParticipatingRelayRecord,
  type RegisterParticipatingRelayInput,
  type RegisterParticipatingRelayResult,
} from './types.js';

const ATLAS_NODES_NS = 'sosc_atlas_nodes';
const ATLAS_EDGES_NS = 'sosc_atlas_edges';
const ATLAS_OBSERVATIONS_NS = 'sosc_atlas_observations';
const ATLAS_RUNS_NS = 'sosc_atlas_ingestion_runs';

const MAX_OBSERVATIONS_STORED = 2000;
const MAX_INGESTION_RUNS_STORED = 100;

function safeAtlasStorageKey(prefix: string, rawId: string): string {
  const hash = crypto.createHash('sha256').update(rawId).digest('hex').slice(0, 24);
  const slug = rawId.replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 40).replace(/^_+|_+$/g, '');
  return `${prefix}:${slug || 'item'}_${hash}`;
}

export interface GlobalConnectivityAtlasDeps {
  storage: StorageAdapter;
  security: SecurityEngine;
  sdim?: SdimSecurityKernel;
  arbitrator: ResourceArbitrator;
  brain: CentralApplicationBrain;
  topology: TopologyRelationshipGraph;
  registry: CapabilityRegistry;
  udcr: UniversalDeviceCapabilityRegistry;
  upf: UniversalProtocolFabric;
  knowledgeGraph: UnifiedExperientialKnowledgeGraph;
  crdtHlc?: CrdtHlcConvergenceEngine;
  nodeIdProvider: () => string;
  liveFetchPolicy?: Partial<AtlasLiveFetchPolicy>;
}

function mapTopologyTransportToAtlasMedium(kind: TopologyEdgeTransportKind): AtlasMediumKind {
  switch (kind) {
    case 'lan_ethernet':
    case 'point_to_point_31':
    case 'host_route_32':
      return 'wired_ethernet';
    case 'wifi':
      return 'wifi';
    case 'usb_tether':
      return 'usb';
    case 'vpn_tunnel':
      return 'vpn_tunnel';
    case 'ble':
      return 'bluetooth_ble';
    case 'serial':
    case 'industrial_bus':
      return 'serial_industrial';
    case 'cellular':
      return 'cellular';
    case 'satellite':
      return 'satellite';
    case 'optical_backbone':
      return 'optical_backbone';
    case 'submarine_cable':
      return 'submarine_cable';
    case 'bgp_peering':
      return 'bgp_peering';
    case 'dtn_store_and_forward':
      return 'dtn_store_and_forward';
    case 'federated_http':
      return 'wired_ethernet';
    case 'in_process':
    default:
      return 'in_process';
  }
}

function defaultLatencyForMedium(medium: AtlasMediumKind): number {
  switch (medium) {
    case 'in_process':
      return 1;
    case 'usb':
    case 'wired_ethernet':
    case 'ixp_fabric':
      return 2;
    case 'wifi':
    case 'bluetooth_ble':
    case 'serial_industrial':
      return 8;
    case 'optical_backbone':
      return 15;
    case 'bgp_peering':
    case 'vpn_tunnel':
      return 25;
    case 'cellular':
      return 45;
    case 'submarine_cable':
      return 65;
    case 'satellite':
      return 250;
    case 'dtn_store_and_forward':
      return 500;
  }
}

/**
 * Global Connectivity Atlas Engine.
 *
 * Builds SoSC's medium-agnostic connectivity knowledge map starting from published
 * global internet infrastructure intelligence (BGP/RIPE RIS, CAIDA AS-Rel, PeeringDB,
 * RIR prefix allocations, submarine cables, RIPE Atlas observations), progressively
 * enriched with locally verified device/protocol capabilities (UDCR/UPF) and strictly
 * authorized Participating SoSC Relay Nodes.
 */
export class GlobalConnectivityAtlasEngine {
  private nodes = new Map<string, AtlasNode>();
  private edges = new Map<string, AtlasEdge>();
  private observations: AtlasMeasurementObservation[] = [];
  private ingestionRuns: AtlasIngestionSummary[] = [];
  private readonly liveFetchPolicy: AtlasLiveFetchPolicy;
  public readonly relayRegistry: AtlasRelayRegistry;

  constructor(private readonly deps: GlobalConnectivityAtlasDeps) {
    this.liveFetchPolicy = {
      ...DEFAULT_ATLAS_LIVE_FETCH_POLICY,
      ...(deps.liveFetchPolicy ?? {}),
      allowedHosts: deps.liveFetchPolicy?.allowedHosts ?? [...DEFAULT_ATLAS_LIVE_FETCH_POLICY.allowedHosts],
    };
    this.relayRegistry = new AtlasRelayRegistry({
      storage: deps.storage,
      security: deps.security,
      sdim: deps.sdim,
      arbitrator: deps.arbitrator,
      topology: deps.topology,
      brain: deps.brain,
      nodeIdProvider: deps.nodeIdProvider,
      isPublicProbeChecker: (nodeId) => this.nodes.get(nodeId)?.isPublicMeasurementProbe === true,
    });
  }

  private isTimestampExpired(expiresAt: string | undefined, nowMs: number): boolean {
    if (!expiresAt) return true;
    const expMs = Date.parse(expiresAt);
    return Number.isNaN(expMs) || expMs <= nowMs;
  }

  private evaluateRecordFreshness(
    tier: AtlasEpistemicTier,
    expiresAt: string | undefined,
    nowMs: number,
    includeStalePublicBaseline: boolean
  ): { allowed: boolean; expired: boolean; stale: boolean } {
    const expired = this.isTimestampExpired(expiresAt, nowMs);
    if (!expired) {
      return { allowed: true, expired: false, stale: false };
    }
    // Tier 4-5 records are ALWAYS excluded fail-closed once expired.
    if (!ATLAS_PUBLIC_INTELLIGENCE_TIERS.has(tier)) {
      return { allowed: false, expired: true, stale: true };
    }
    // Tier 1-3 public baseline records are excluded by default unless explicitly opted in.
    if (includeStalePublicBaseline) {
      return { allowed: true, expired: true, stale: true };
    }
    return { allowed: false, expired: true, stale: true };
  }

  /**
   * Deterministically prunes expired Atlas nodes, edges, observations, and any resulting dangling edges
   * from both in-memory indexes and persisted StorageAdapter namespaces.
   */
  async pruneExpiredRecords(options?: AtlasPruneOptions): Promise<AtlasPruneResult> {
    const nowMs = options?.nowMs ?? Date.now();
    const prunePublic = options?.prunePublicBaseline ?? true;
    const pruneVerified = options?.pruneVerifiedRecords ?? true;
    const prunedAt = new Date(nowMs).toISOString();

    const prunedNodeIds: string[] = [];
    const prunedEdgeIds: string[] = [];
    const prunedObservationIds: string[] = [];
    let danglingEdgesPruned = 0;

    const shouldPruneTier = (tier: AtlasEpistemicTier): boolean =>
      ATLAS_PUBLIC_INTELLIGENCE_TIERS.has(tier) ? prunePublic : pruneVerified;

    for (const [nodeId, node] of Array.from(this.nodes.entries())) {
      if (shouldPruneTier(node.epistemicTier) && this.isTimestampExpired(node.provenance?.expiresAt, nowMs)) {
        this.nodes.delete(nodeId);
        await this.deps.storage.delete(ATLAS_NODES_NS, safeAtlasStorageKey('node', nodeId));
        prunedNodeIds.push(nodeId);
      }
    }

    for (const [edgeId, edge] of Array.from(this.edges.entries())) {
      const dangling = !this.nodes.has(edge.fromNodeId) || !this.nodes.has(edge.toNodeId);
      const expired =
        shouldPruneTier(edge.epistemicTier) && this.isTimestampExpired(edge.provenance?.expiresAt, nowMs);
      if (dangling || expired) {
        this.edges.delete(edgeId);
        await this.deps.storage.delete(ATLAS_EDGES_NS, safeAtlasStorageKey('edge', edgeId));
        prunedEdgeIds.push(edgeId);
        if (dangling && !expired) {
          danglingEdgesPruned++;
        }
      }
    }

    if (prunePublic) {
      const retained: AtlasMeasurementObservation[] = [];
      for (const obs of this.observations) {
        if (this.isTimestampExpired(obs.expiresAt, nowMs)) {
          await this.deps.storage.delete(ATLAS_OBSERVATIONS_NS, obs.observationId);
          prunedObservationIds.push(obs.observationId);
        } else {
          retained.push(obs);
        }
      }
      this.observations = retained;
    }

    prunedNodeIds.sort();
    prunedEdgeIds.sort();
    prunedObservationIds.sort();

    if (prunedNodeIds.length > 0 || prunedEdgeIds.length > 0 || prunedObservationIds.length > 0) {
      await this.syncSummaryToCrdt();
    }

    return {
      prunedAt,
      prunedNodeIds,
      prunedEdgeIds,
      prunedObservationIds,
      danglingEdgesPruned,
    };
  }

  async hydrate(): Promise<void> {
    await this.relayRegistry.hydrate();
    const [savedNodes, savedEdges, savedObs, savedRuns] = await Promise.all([
      this.deps.storage.list<AtlasNode>(ATLAS_NODES_NS),
      this.deps.storage.list<AtlasEdge>(ATLAS_EDGES_NS),
      this.deps.storage.list<AtlasMeasurementObservation>(ATLAS_OBSERVATIONS_NS),
      this.deps.storage.list<AtlasIngestionSummary>(ATLAS_RUNS_NS),
    ]);
    this.nodes.clear();
    for (const n of savedNodes) {
      if (n?.nodeId) this.nodes.set(n.nodeId, n);
    }
    this.edges.clear();
    for (const e of savedEdges) {
      if (e?.edgeId) this.edges.set(e.edgeId, e);
    }
    this.observations = savedObs
      .filter((o) => Boolean(o?.observationId))
      .sort((a, b) => a.observedAt.localeCompare(b.observedAt))
      .slice(-MAX_OBSERVATIONS_STORED);
    this.ingestionRuns = savedRuns
      .filter((r) => Boolean(r?.runId))
      .sort((a, b) => a.ingestedAt.localeCompare(b.ingestedAt))
      .slice(-MAX_INGESTION_RUNS_STORED);
  }

  // ---------------------------------------------------------------------------
  // Public Intelligence Ingestion (Strictly Clamped to Tiers 1-3)
  // ---------------------------------------------------------------------------

  async ingestRipeRisBgp(entries: RipeRisBgpEntryInput[], sourceRef?: string): Promise<AtlasIngestionSummary> {
    return this.ingestPublicBatch(parseRipeRisBgpSnapshot(entries, sourceRef));
  }

  async ingestCaidaAsRelationships(
    input: string | CaidaAsRelEntryInput[],
    sourceRef?: string
  ): Promise<AtlasIngestionSummary> {
    return this.ingestPublicBatch(parseCaidaAsRelationships(input, sourceRef));
  }

  async ingestPeeringDb(snapshot: PeeringDbSnapshotInput, sourceRef?: string): Promise<AtlasIngestionSummary> {
    return this.ingestPublicBatch(parsePeeringDbSnapshot(snapshot, sourceRef));
  }

  async ingestRirAllocations(
    allocations: RirPrefixAllocationInput[],
    sourceRef?: string
  ): Promise<AtlasIngestionSummary> {
    return this.ingestPublicBatch(parseRirPrefixAllocations(allocations, sourceRef));
  }

  async ingestSubmarineCables(cables: SubmarineCableInput[], sourceRef?: string): Promise<AtlasIngestionSummary> {
    return this.ingestPublicBatch(parseSubmarineCableTopology(cables, sourceRef));
  }

  async ingestRipeAtlasMeasurements(
    measurements: RipeAtlasMeasurementInput[],
    sourceRef?: string
  ): Promise<AtlasIngestionSummary> {
    return this.ingestPublicBatch(parseRipeAtlasMeasurements(measurements, sourceRef));
  }

  /**
   * Optional SSRF-guarded live HTTP fetch for approved public network intelligence feeds.
   * Disabled by default; blocks RFC1918/loopback/metadata/non-allowlisted hosts fail-closed.
   */
  async fetchPublicFeedText(
    rawUrl: string,
    overridePolicy?: Partial<AtlasLiveFetchPolicy>,
    fetchImpl?: typeof fetch
  ): Promise<{ ok: boolean; bodyText?: string; error?: string }> {
    const mergedPolicy: AtlasLiveFetchPolicy = {
      ...this.liveFetchPolicy,
      ...(overridePolicy ?? {}),
      allowedHosts: overridePolicy?.allowedHosts ?? this.liveFetchPolicy.allowedHosts,
    };
    return fetchPublicAtlasFeed(rawUrl, mergedPolicy, fetchImpl);
  }

  /**
   * Core ingestion pipeline enforcing strict epistemic isolation:
   * - Public intelligence batches can NEVER write Tier 4 (verified_capability) or Tier 5 (authorized_resource).
   * - Public intelligence can NEVER set isParticipatingRelay=true or relayEligible=true.
   * - Public intelligence can NEVER overwrite or downgrade existing higher-tier verified/authorized records.
   */
  async ingestPublicBatch(batch: ParsedAtlasBatch): Promise<AtlasIngestionSummary> {
    const runId = `atlas_run_${crypto.randomBytes(6).toString('hex')}`;
    const ingestedAt = new Date().toISOString();
    let nodesAddedOrUpdated = 0;
    let edgesAddedOrUpdated = 0;
    let observationsRecorded = 0;
    let protectedHigherTierSkips = 0;
    const warnings = [...batch.warnings];

    for (const incoming of batch.nodes) {
      // Epistemic hard clamp: public intelligence can NEVER assert Tier 4/5 or relay participation
      if (!ATLAS_PUBLIC_INTELLIGENCE_TIERS.has(incoming.epistemicTier) || incoming.isParticipatingRelay) {
        warnings.push(
          `Blocked illegal tier/relay promotion in public feed "${batch.sourceKind}" for node "${incoming.nodeId}".`
        );
        protectedHigherTierSkips++;
        continue;
      }

      const existing = this.nodes.get(incoming.nodeId);
      if (existing) {
        const existingRank = ATLAS_EPISTEMIC_TIER_RANK[existing.epistemicTier];
        const incomingRank = ATLAS_EPISTEMIC_TIER_RANK[incoming.epistemicTier];
        if (existingRank > incomingRank) {
          // Preserve higher-tier record while non-destructively merging missing geo/org/media hints
          const preserved: AtlasNode = {
            ...existing,
            organization: existing.organization ?? incoming.organization,
            geo: existing.geo ?? incoming.geo,
            mediaCapabilities: Array.from(new Set([...existing.mediaCapabilities, ...incoming.mediaCapabilities])),
            protocolIds: Array.from(new Set([...existing.protocolIds, ...incoming.protocolIds])),
            attributes: { ...incoming.attributes, ...existing.attributes },
            updatedAt: ingestedAt,
          };
          this.nodes.set(preserved.nodeId, preserved);
          await this.deps.storage.set(ATLAS_NODES_NS, safeAtlasStorageKey('node', preserved.nodeId), preserved);
          protectedHigherTierSkips++;
          continue;
        }

        const merged: AtlasNode = {
          ...existing,
          ...incoming,
          // Never erase verified capabilities or relay status via public ingestion
          verifiedCapabilities: [...existing.verifiedCapabilities],
          isParticipatingRelay: existing.isParticipatingRelay,
          isPublicMeasurementProbe: existing.isPublicMeasurementProbe || incoming.isPublicMeasurementProbe,
          mediaCapabilities: Array.from(new Set([...existing.mediaCapabilities, ...incoming.mediaCapabilities])),
          protocolIds: Array.from(new Set([...existing.protocolIds, ...incoming.protocolIds])),
          organization: incoming.organization ?? existing.organization,
          geo: incoming.geo ?? existing.geo,
          attributes: { ...existing.attributes, ...incoming.attributes },
          createdAt: existing.createdAt,
          updatedAt: ingestedAt,
        };
        this.nodes.set(merged.nodeId, merged);
        await this.deps.storage.set(ATLAS_NODES_NS, safeAtlasStorageKey('node', merged.nodeId), merged);
        nodesAddedOrUpdated++;
      } else {
        const cleanNode: AtlasNode = {
          ...incoming,
          verifiedCapabilities: [],
          isParticipatingRelay: false,
        };
        this.nodes.set(cleanNode.nodeId, cleanNode);
        await this.deps.storage.set(ATLAS_NODES_NS, safeAtlasStorageKey('node', cleanNode.nodeId), cleanNode);
        nodesAddedOrUpdated++;
      }
    }

    for (const incomingEdge of batch.edges) {
      if (!ATLAS_PUBLIC_INTELLIGENCE_TIERS.has(incomingEdge.epistemicTier) || incomingEdge.relayEligible) {
        warnings.push(
          `Blocked illegal tier/relayEligible flag in public feed "${batch.sourceKind}" for edge "${incomingEdge.edgeId}".`
        );
        protectedHigherTierSkips++;
        continue;
      }

      const existing = this.edges.get(incomingEdge.edgeId);
      if (existing) {
        const existingRank = ATLAS_EPISTEMIC_TIER_RANK[existing.epistemicTier];
        const incomingRank = ATLAS_EPISTEMIC_TIER_RANK[incomingEdge.epistemicTier];
        if (existingRank > incomingRank) {
          protectedHigherTierSkips++;
          continue;
        }
      }

      const cleanEdge: AtlasEdge = {
        ...incomingEdge,
        relayEligible: false,
        createdAt: existing?.createdAt ?? incomingEdge.createdAt,
        updatedAt: ingestedAt,
      };
      this.edges.set(cleanEdge.edgeId, cleanEdge);
      await this.deps.storage.set(ATLAS_EDGES_NS, safeAtlasStorageKey('edge', cleanEdge.edgeId), cleanEdge);
      edgesAddedOrUpdated++;
    }

    for (const obs of batch.observations) {
      const normalizedObs: AtlasMeasurementObservation = {
        ...obs,
        trafficPayloadInspected: false,
      };
      const existingIdx = this.observations.findIndex((o) => o.observationId === normalizedObs.observationId);
      if (existingIdx >= 0) {
        this.observations[existingIdx] = normalizedObs;
      } else {
        this.observations.push(normalizedObs);
      }
      await this.deps.storage.set(ATLAS_OBSERVATIONS_NS, normalizedObs.observationId, normalizedObs);
      observationsRecorded++;

      // Link observed reachability into KnowledgeGraph strictly as advisory 'observed' intelligence
      await this.deps.knowledgeGraph.upsertNode({
        nodeId: `atlas_obs:${normalizedObs.sourceNodeId}`,
        kind: 'discovery',
        label: `Atlas Observation Source ${normalizedObs.sourceNodeId}`,
        sourceSubsystem: 'global_connectivity_atlas',
        provenance: 'observed',
        confidence: normalizedObs.reachable ? 0.85 : 0.65,
        tags: ['atlas', 'observed_connectivity', normalizedObs.medium],
        attributes: {
          reachable: normalizedObs.reachable,
          rttMs: normalizedObs.rttMs ?? -1,
          trafficPayloadInspected: false,
        },
      });
    }

    if (this.observations.length > MAX_OBSERVATIONS_STORED) {
      this.observations = this.observations.slice(-MAX_OBSERVATIONS_STORED);
    }

    const summary: AtlasIngestionSummary = {
      runId,
      sourceKind: batch.sourceKind,
      sourceRef: batch.sourceRef,
      ingestedAt,
      nodesAddedOrUpdated,
      edgesAddedOrUpdated,
      observationsRecorded,
      protectedHigherTierSkips,
      warnings,
    };
    this.ingestionRuns.push(summary);
    if (this.ingestionRuns.length > MAX_INGESTION_RUNS_STORED) {
      this.ingestionRuns = this.ingestionRuns.slice(-MAX_INGESTION_RUNS_STORED);
    }
    await this.deps.storage.set(ATLAS_RUNS_NS, runId, summary);

    await this.syncSummaryToCrdt();
    return summary;
  }

  // ---------------------------------------------------------------------------
  // Medium-Agnostic Physical / Local / Wireless / Satellite / DTN Segments
  // ---------------------------------------------------------------------------

  async registerMediumSegment(params: {
    fromNodeId: string;
    fromLabel?: string;
    fromEntityKind?: AtlasNode['entityKind'];
    toNodeId: string;
    toLabel?: string;
    toEntityKind?: AtlasNode['entityKind'];
    medium: AtlasMediumKind;
    epistemicTier: 'observed_connectivity' | 'verified_capability';
    latencyMs?: number;
    bandwidthMbps?: number;
    mtu?: number;
    intermittentDtn?: boolean;
    bidirectional?: boolean;
    protocolIds?: string[];
    verifiedCapabilities?: string[];
    sourceRef?: string;
    geo?: AtlasGeoHint;
  }): Promise<{ fromNode: AtlasNode; toNode: AtlasNode; edge: AtlasEdge }> {
    const now = new Date().toISOString();
    const prov = {
      sourceKind: params.epistemicTier === 'verified_capability' ? ('udcr_verification' as const) : ('local_topology' as const),
      sourceRef: params.sourceRef ?? `atlas:medium:${params.medium}`,
      observedAt: now,
      ingestedAt: now,
      ttlSeconds: 86400,
      expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
      confidence: params.epistemicTier === 'verified_capability' ? 0.95 : 0.85,
    };

    const ensureNode = async (
      nodeId: string,
      label?: string,
      entityKind: AtlasNode['entityKind'] = 'sosc_node'
    ): Promise<AtlasNode> => {
      const existing = this.nodes.get(nodeId);
      const existingRank = existing ? ATLAS_EPISTEMIC_TIER_RANK[existing.epistemicTier] : 0;
      const incomingRank = ATLAS_EPISTEMIC_TIER_RANK[params.epistemicTier];
      const nextTier: AtlasEpistemicTier =
        existing && existingRank > incomingRank ? existing.epistemicTier : params.epistemicTier;
      const node: AtlasNode = {
        nodeId,
        entityKind: existing?.entityKind ?? entityKind,
        label: existing?.label ?? label ?? nodeId,
        epistemicTier: nextTier,
        asn: existing?.asn,
        cidr: existing?.cidr,
        ipVersion: existing?.ipVersion,
        organization: existing?.organization,
        geo: existing?.geo ?? params.geo,
        mediaCapabilities: Array.from(new Set([...(existing?.mediaCapabilities ?? []), params.medium])),
        protocolIds: Array.from(new Set([...(existing?.protocolIds ?? []), ...(params.protocolIds ?? [])])),
        verifiedCapabilities:
          params.epistemicTier === 'verified_capability'
            ? Array.from(new Set([...(existing?.verifiedCapabilities ?? []), ...(params.verifiedCapabilities ?? [])]))
            : [...(existing?.verifiedCapabilities ?? [])],
        isPublicMeasurementProbe: existing?.isPublicMeasurementProbe ?? false,
        isParticipatingRelay: existing?.isParticipatingRelay ?? false,
        provenance: existing && existingRank > incomingRank ? existing.provenance : prov,
        attributes: { ...(existing?.attributes ?? {}), lastMedium: params.medium },
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
      this.nodes.set(nodeId, node);
      await this.deps.storage.set(ATLAS_NODES_NS, safeAtlasStorageKey('node', nodeId), node);
      return node;
    };

    const fromNode = await ensureNode(params.fromNodeId, params.fromLabel, params.fromEntityKind ?? 'sosc_node');
    const toNode = await ensureNode(params.toNodeId, params.toLabel, params.toEntityKind ?? 'device_endpoint');

    const edgeId = `edge:medium:${params.medium}:${fromNode.nodeId}->${toNode.nodeId}`;
    const existingEdge = this.edges.get(edgeId);
    const edge: AtlasEdge = {
      edgeId,
      fromNodeId: fromNode.nodeId,
      toNodeId: toNode.nodeId,
      relationshipKind:
        params.epistemicTier === 'verified_capability' ? 'local_physical_link' : 'observed_connectivity_hop',
      epistemicTier:
        existingEdge && ATLAS_EPISTEMIC_TIER_RANK[existingEdge.epistemicTier] > ATLAS_EPISTEMIC_TIER_RANK[params.epistemicTier]
          ? existingEdge.epistemicTier
          : params.epistemicTier,
      medium: params.medium,
      bidirectional: params.bidirectional ?? true,
      latencyMs: params.latencyMs ?? defaultLatencyForMedium(params.medium),
      bandwidthMbps: params.bandwidthMbps,
      mtu: params.mtu,
      intermittentDtn: Boolean(params.intermittentDtn || params.medium === 'dtn_store_and_forward'),
      relayEligible: existingEdge?.relayEligible ?? false,
      provenance: prov,
      attributes: { medium: params.medium },
      createdAt: existingEdge?.createdAt ?? now,
      updatedAt: now,
    };
    this.edges.set(edgeId, edge);
    await this.deps.storage.set(ATLAS_EDGES_NS, safeAtlasStorageKey('edge', edgeId), edge);

    return { fromNode, toNode, edge };
  }

  // ---------------------------------------------------------------------------
  // Tier 4 Verified Platform Sync (UDCR, UPF, CapabilityRegistry, Topology)
  // ---------------------------------------------------------------------------

  async syncVerifiedPlatformCapabilities(): Promise<{
    syncedNodes: number;
    syncedEdges: number;
    verifiedProtocols: number;
  }> {
    const now = new Date().toISOString();
    const localNodeId = this.deps.nodeIdProvider();
    const upfProtocols = this.deps.upf.listAdapters().map((a) => a.protocolId);
    let syncedNodes = 0;
    let syncedEdges = 0;

    // 1. Sync local TopologyRelationshipGraph nodes & edges
    for (const topoNode of this.deps.topology.listNodes()) {
      const verifiedCaps = topoNode.capabilities
        .filter((c) => c.state === 'verified')
        .map((c) => c.capabilityId);
      const activeRelay = this.relayRegistry.getRelay(topoNode.nodeId);
      const isAuthorizedRelay = Boolean(activeRelay && activeRelay.status === 'active');
      const epistemicTier: AtlasEpistemicTier = isAuthorizedRelay
        ? 'authorized_resource'
        : topoNode.identity.verifiedIdentity || verifiedCaps.length > 0
          ? 'verified_capability'
          : 'observed_connectivity';

      const prov = {
        sourceKind:
          epistemicTier === 'authorized_resource'
            ? ('sdim_security_grant' as const)
            : epistemicTier === 'verified_capability'
              ? ('udcr_verification' as const)
              : ('local_topology' as const),
        sourceRef: `topology:${topoNode.identity.origin}`,
        observedAt: topoNode.discovery.lastSeenAt,
        ingestedAt: now,
        ttlSeconds: Math.max(60, Math.round(topoNode.discovery.freshnessTtlMs / 1000)),
        expiresAt: topoNode.discovery.expiresAt,
        confidence: epistemicTier === 'authorized_resource' ? 0.99 : 0.92,
      };

      const existing = this.nodes.get(topoNode.nodeId);
      const node: AtlasNode = {
        nodeId: topoNode.nodeId,
        entityKind: topoNode.identity.origin === 'udcr_device' ? 'device_endpoint' : 'sosc_node',
        label: topoNode.identity.displayName,
        epistemicTier,
        asn: existing?.asn,
        geo: existing?.geo,
        mediaCapabilities: Array.from(
          new Set([
            ...(existing?.mediaCapabilities ?? []),
            ...(topoNode.nodeId === localNodeId ? (['wired_ethernet', 'in_process'] as AtlasMediumKind[]) : []),
          ])
        ),
        protocolIds: Array.from(
          new Set([...(existing?.protocolIds ?? []), ...(topoNode.nodeId === localNodeId ? upfProtocols : [])])
        ),
        verifiedCapabilities: Array.from(new Set([...(existing?.verifiedCapabilities ?? []), ...verifiedCaps])),
        isPublicMeasurementProbe: false,
        isParticipatingRelay: isAuthorizedRelay,
        provenance: prov,
        attributes: {
          ...(existing?.attributes ?? {}),
          topologyOrigin: topoNode.identity.origin,
          trustLevel: topoNode.identity.trustLevel,
        },
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
      this.nodes.set(node.nodeId, node);
      await this.deps.storage.set(ATLAS_NODES_NS, safeAtlasStorageKey('node', node.nodeId), node);
      syncedNodes++;
    }

    for (const topoEdge of this.deps.topology.listEdges()) {
      if (!topoEdge.active) continue;
      const medium = mapTopologyTransportToAtlasMedium(topoEdge.transportKind);
      const edgeId = `edge:topo:${topoEdge.edgeId}`;
      const existing = this.edges.get(edgeId);
      const edge: AtlasEdge = {
        edgeId,
        fromNodeId: topoEdge.fromNodeId,
        toNodeId: topoEdge.toNodeId,
        relationshipKind: topoEdge.relayPermitted ? 'authorized_relay_corridor' : 'local_physical_link',
        epistemicTier: topoEdge.relayPermitted
          ? 'authorized_resource'
          : topoEdge.epistemicOrigin === 'directly_observed'
            ? 'verified_capability'
            : 'observed_connectivity',
        medium,
        bidirectional: topoEdge.bidirectional,
        latencyMs: topoEdge.metrics.latencyMs,
        bandwidthMbps: topoEdge.metrics.bandwidthMbps,
        intermittentDtn: medium === 'dtn_store_and_forward',
        relayEligible: topoEdge.relayPermitted,
        provenance: {
          sourceKind: topoEdge.relayPermitted ? 'sdim_security_grant' : 'local_topology',
          sourceRef: topoEdge.provenance,
          observedAt: topoEdge.observedAt,
          ingestedAt: now,
          ttlSeconds: Math.max(60, Math.round(topoEdge.freshnessTtlMs / 1000)),
          expiresAt: topoEdge.expiresAt,
          confidence: topoEdge.confidence,
        },
        attributes: { topologyEdgeId: topoEdge.edgeId, transportKind: topoEdge.transportKind },
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
      this.edges.set(edgeId, edge);
      await this.deps.storage.set(ATLAS_EDGES_NS, safeAtlasStorageKey('edge', edgeId), edge);
      syncedEdges++;
    }

    // 2. Sync verified UDCR devices (only connected/operational devices reach Tier 4 verified_capability)
    for (const dev of this.deps.udcr.listDevices()) {
      const nodeId = `udcr:${dev.deviceId}`;
      const existing = this.nodes.get(nodeId);
      const isOperationalOrConnected =
        dev.highestVerifiedStage === 'operational' || dev.highestVerifiedStage === 'connected';
      const mappedMedia: AtlasMediumKind[] = [];
      for (const iface of dev.availableInterfaces) {
        if (iface === 'usb' || iface === 'usb_tether' || iface === 'hid') mappedMedia.push('usb');
        else if (iface === 'ble' || iface === 'bluetooth_classic') mappedMedia.push('bluetooth_ble');
        else if (iface === 'serial') mappedMedia.push('serial_industrial');
        else if (iface === 'wifi' || iface === 'wireless_adb') mappedMedia.push('wifi');
        else mappedMedia.push('wired_ethernet');
      }
      if (mappedMedia.length === 0) mappedMedia.push('wired_ethernet');
      const node: AtlasNode = {
        nodeId,
        entityKind: 'device_endpoint',
        label: dev.displayName,
        epistemicTier: isOperationalOrConnected ? 'verified_capability' : 'observed_connectivity',
        mediaCapabilities: Array.from(new Set([...(existing?.mediaCapabilities ?? []), ...mappedMedia])),
        protocolIds: Array.from(new Set([...(existing?.protocolIds ?? []), ...dev.supportedProtocols])),
        verifiedCapabilities: isOperationalOrConnected
          ? Array.from(new Set([...(existing?.verifiedCapabilities ?? []), ...dev.availableCapabilities]))
          : [...(existing?.verifiedCapabilities ?? [])],
        isPublicMeasurementProbe: false,
        isParticipatingRelay: false,
        provenance: {
          sourceKind: isOperationalOrConnected ? 'udcr_verification' : 'local_topology',
          sourceRef: `udcr:${dev.discoverySource}`,
          observedAt: dev.lastSeenAt,
          ingestedAt: now,
          ttlSeconds: 86400,
          expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
          confidence: Math.max(0.5, Math.min(1, dev.confidenceScore || 0.9)),
        },
        attributes: {
          highestVerifiedStage: dev.highestVerifiedStage,
          compatibilityStatus: dev.compatibilityStatus,
        },
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
      this.nodes.set(nodeId, node);
      await this.deps.storage.set(ATLAS_NODES_NS, safeAtlasStorageKey('node', nodeId), node);
      syncedNodes++;
    }

    await this.syncSummaryToCrdt();
    return { syncedNodes, syncedEdges, verifiedProtocols: upfProtocols.length };
  }

  // ---------------------------------------------------------------------------
  // Participating SoSC Relay Management (Strictly Tier 5 + SecurityEngine + URAL)
  // ---------------------------------------------------------------------------

  async registerParticipatingRelay(
    input: RegisterParticipatingRelayInput
  ): Promise<RegisterParticipatingRelayResult> {
    const result = await this.relayRegistry.registerParticipatingRelay(input);
    if (!result.registered || !result.relay) {
      return result;
    }

    const relay = result.relay;
    const now = new Date().toISOString();
    const existing = this.nodes.get(relay.nodeId);
    const updatedNode: AtlasNode = {
      nodeId: relay.nodeId,
      entityKind: 'sosc_node',
      label: relay.displayName,
      epistemicTier: 'authorized_resource',
      asn: relay.asn ?? existing?.asn,
      geo: relay.geo ?? existing?.geo,
      mediaCapabilities: Array.from(new Set([...(existing?.mediaCapabilities ?? []), ...relay.allowedMedia])),
      protocolIds: Array.from(new Set([...(existing?.protocolIds ?? []), ...relay.supportedProtocols])),
      verifiedCapabilities: Array.from(new Set([...(existing?.verifiedCapabilities ?? []), 'cap.atlas.relay'])),
      isPublicMeasurementProbe: false,
      isParticipatingRelay: true,
      provenance: {
        sourceKind: 'sdim_security_grant',
        sourceRef: `security_grant:${relay.securityGrantId}`,
        observedAt: relay.authorizedAt,
        ingestedAt: now,
        ttlSeconds: 86400,
        expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
        confidence: 1.0,
        note: `Authorized participating SoSC relay under URAL resource ${relay.uralResourceKey}`,
      },
      attributes: {
        ...(existing?.attributes ?? {}),
        systemId: relay.systemId,
        uralResourceKey: relay.uralResourceKey,
        securityGrantId: relay.securityGrantId,
      },
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };
    this.nodes.set(updatedNode.nodeId, updatedNode);
    await this.deps.storage.set(ATLAS_NODES_NS, safeAtlasStorageKey('node', updatedNode.nodeId), updatedNode);

    // Mark incident edges to/from this participating relay as relayEligible ONLY when connected to another Tier 4-5 node
    for (const edge of this.edges.values()) {
      if (edge.fromNodeId === relay.nodeId || edge.toNodeId === relay.nodeId) {
        const otherId = edge.fromNodeId === relay.nodeId ? edge.toNodeId : edge.fromNodeId;
        const otherNode = this.nodes.get(otherId);
        if (
          otherNode &&
          !otherNode.isPublicMeasurementProbe &&
          ATLAS_EPISTEMIC_TIER_RANK[otherNode.epistemicTier] >= ATLAS_EPISTEMIC_TIER_RANK.verified_capability
        ) {
          edge.relayEligible = true;
          edge.epistemicTier = 'authorized_resource';
          edge.relationshipKind = 'authorized_relay_corridor';
          edge.updatedAt = now;
          await this.deps.storage.set(ATLAS_EDGES_NS, safeAtlasStorageKey('edge', edge.edgeId), edge);
        }
      }
    }

    // Mirror verified relay fact into KnowledgeGraph (advisory index)
    await this.deps.knowledgeGraph.upsertNode({
      nodeId: `atlas_relay:${relay.nodeId}`,
      kind: 'system',
      label: `Atlas Participating Relay ${relay.displayName}`,
      sourceSubsystem: 'global_connectivity_atlas',
      provenance: 'verified',
      confidence: 0.99,
      tags: ['atlas', 'participating_relay', ...relay.allowedMedia],
      attributes: {
        systemId: relay.systemId,
        uralResourceKey: relay.uralResourceKey,
        maxConcurrentRelays: relay.maxConcurrentRelays,
      },
    });

    await this.syncSummaryToCrdt();
    return result;
  }

  /**
   * Called on direct operator revocation OR SecurityEngine/DACP revocation interrupts.
   * Immediately strips Tier 5 status and reclaims URAL leases while preserving Tiers 1-3 public infrastructure.
   */
  async handleRevocation(
    targetNodeOrSystemId: string,
    actorId: string,
    reason: string
  ): Promise<ParticipatingRelayRecord[]> {
    const revoked = await this.relayRegistry.revokeParticipatingRelay(targetNodeOrSystemId, actorId, reason);
    const now = new Date().toISOString();

    for (const relay of revoked) {
      const node = this.nodes.get(relay.nodeId);
      if (node) {
        node.isParticipatingRelay = false;
        node.epistemicTier = 'verified_capability';
        node.updatedAt = now;
        await this.deps.storage.set(ATLAS_NODES_NS, safeAtlasStorageKey('node', node.nodeId), node);
      }
      for (const edge of this.edges.values()) {
        if (edge.fromNodeId === relay.nodeId || edge.toNodeId === relay.nodeId) {
          edge.relayEligible = false;
          if (edge.epistemicTier === 'authorized_resource') {
            edge.epistemicTier = 'verified_capability';
            edge.relationshipKind = 'local_physical_link';
          }
          edge.updatedAt = now;
          await this.deps.storage.set(ATLAS_EDGES_NS, safeAtlasStorageKey('edge', edge.edgeId), edge);
        }
      }
    }

    if (revoked.length > 0) {
      await this.syncSummaryToCrdt();
    }
    return revoked;
  }

  // ---------------------------------------------------------------------------
  // Queries: Prefix Longest-Prefix Match, ASN Lookup, Overview
  // ---------------------------------------------------------------------------

  lookupPrefix(query: string, options?: AtlasLookupOptions): AtlasPrefixLookupResult {
    const trimmed = query.trim();
    const nowMs = options?.nowMs ?? Date.now();
    const includeStalePublic = options?.includeStalePublicBaseline === true;
    const matched: AtlasPrefixLookupResult['matchedPrefixes'] = [];
    const staleRecordIds = new Set<string>();
    let ipVersion: 4 | 6 | undefined;

    const getVisibleNode = (nodeId: string): { node: AtlasNode; stale: boolean } | null => {
      const n = this.nodes.get(nodeId);
      if (!n) return null;
      const check = this.evaluateRecordFreshness(n.epistemicTier, n.provenance?.expiresAt, nowMs, includeStalePublic);
      if (!check.allowed) return null;
      if (check.stale) staleRecordIds.add(n.nodeId);
      return { node: n, stale: check.stale };
    };

    const isVisibleEdge = (e: AtlasEdge): { allowed: boolean; stale: boolean } => {
      const check = this.evaluateRecordFreshness(e.epistemicTier, e.provenance?.expiresAt, nowMs, includeStalePublic);
      if (check.allowed && check.stale) staleRecordIds.add(e.edgeId);
      return { allowed: check.allowed, stale: check.stale };
    };

    for (const node of this.nodes.values()) {
      if (node.entityKind !== 'ip_prefix' || !node.cidr) continue;
      const nodeFresh = this.evaluateRecordFreshness(
        node.epistemicTier,
        node.provenance?.expiresAt,
        nowMs,
        includeStalePublic
      );
      if (!nodeFresh.allowed) continue;
      const check = cidrContainsIp(node.cidr, trimmed);
      if (!check.matches) continue;
      ipVersion = node.ipVersion;
      let prefixStale = nodeFresh.stale;
      if (nodeFresh.stale) staleRecordIds.add(node.nodeId);

      const originAsnIds = new Set<string>();
      if (node.asn) originAsnIds.add(asnNodeId(node.asn));
      for (const e of this.edges.values()) {
        if (e.relationshipKind === 'prefix_originated_by' && e.fromNodeId === node.nodeId) {
          const ef = isVisibleEdge(e);
          if (!ef.allowed) continue;
          if (ef.stale) prefixStale = true;
          originAsnIds.add(e.toNodeId);
        }
      }

      const originAsns: AtlasNode[] = [];
      const ixpsMap = new Map<string, AtlasNode>();
      const facsMap = new Map<string, AtlasNode>();
      const providers = new Set<number>();
      const peers = new Set<number>();

      for (const aId of originAsnIds) {
        const asnVisible = getVisibleNode(aId);
        if (asnVisible) {
          originAsns.push(asnVisible.node);
          if (asnVisible.stale) prefixStale = true;
        }
        for (const e of this.edges.values()) {
          const ef = isVisibleEdge(e);
          if (!ef.allowed) continue;
          if (e.relationshipKind === 'ixp_member' && e.fromNodeId === aId) {
            const ixp = getVisibleNode(e.toNodeId);
            if (ixp) {
              ixpsMap.set(ixp.node.nodeId, ixp.node);
              if (ixp.stale || ef.stale) prefixStale = true;
            }
          } else if (e.relationshipKind === 'facility_present' && e.fromNodeId === aId) {
            const fac = getVisibleNode(e.toNodeId);
            if (fac) {
              facsMap.set(fac.node.nodeId, fac.node);
              if (fac.stale || ef.stale) prefixStale = true;
            }
          } else if (e.relationshipKind === 'bgp_customer_provider' && e.toNodeId === aId) {
            const prov = getVisibleNode(e.fromNodeId);
            if (prov?.node.asn) {
              providers.add(prov.node.asn);
              if (prov.stale || ef.stale) prefixStale = true;
            }
          } else if (
            (e.relationshipKind === 'bgp_peer_to_peer' || e.relationshipKind === 'bgp_as_path_adjacency') &&
            (e.fromNodeId === aId || e.toNodeId === aId)
          ) {
            const peerNodeId = e.fromNodeId === aId ? e.toNodeId : e.fromNodeId;
            const peer = getVisibleNode(peerNodeId);
            if (peer?.node.asn) {
              peers.add(peer.node.asn);
              if (peer.stale || ef.stale) prefixStale = true;
            }
          }
        }
      }

      const recentObservations = this.observations
        .filter((o) => {
          const obsExpired = this.isTimestampExpired(o.expiresAt, nowMs);
          if (obsExpired && !includeStalePublic) return false;
          const matchesTarget =
            o.targetNodeId === node.nodeId ||
            o.targetRef === trimmed ||
            (node.cidr ? cidrContainsIp(node.cidr, o.targetRef).matches : false);
          if (matchesTarget && obsExpired) {
            prefixStale = true;
            staleRecordIds.add(o.observationId);
          }
          return matchesTarget;
        })
        .slice(-10);

      matched.push({
        node,
        prefixLength: check.prefixLength,
        stale: prefixStale,
        originAsns,
        ixps: Array.from(ixpsMap.values()),
        facilities: Array.from(facsMap.values()),
        upstreamProviders: Array.from(providers),
        peers: Array.from(peers),
        recentObservations,
      });
    }

    matched.sort((a, b) => b.prefixLength - a.prefixLength);
    const staleIds = Array.from(staleRecordIds).sort();
    return {
      query: trimmed,
      normalizedIp: trimmed.includes('/') ? trimmed.slice(0, trimmed.indexOf('/')) : trimmed,
      ipVersion,
      stale: staleIds.length > 0,
      staleRecordIds: staleIds,
      matchedPrefixes: matched,
      longestPrefixMatch: matched[0]?.node ?? null,
    };
  }

  lookupAsn(asn: number, options?: AtlasLookupOptions): AtlasAsnLookupResult {
    const cleanAsn = Math.trunc(Number(asn));
    const aId = asnNodeId(cleanAsn);
    const nowMs = options?.nowMs ?? Date.now();
    const includeStalePublic = options?.includeStalePublicBaseline === true;
    const staleRecordIds = new Set<string>();

    const getVisibleNode = (nodeId: string): AtlasNode | null => {
      const n = this.nodes.get(nodeId);
      if (!n) return null;
      const check = this.evaluateRecordFreshness(n.epistemicTier, n.provenance?.expiresAt, nowMs, includeStalePublic);
      if (!check.allowed) return null;
      if (check.stale) staleRecordIds.add(n.nodeId);
      return n;
    };

    const node = getVisibleNode(aId);
    const originatedPrefixes: AtlasNode[] = [];
    const providers = new Set<number>();
    const customers = new Set<number>();
    const peers = new Set<number>();
    const ixpsMap = new Map<string, AtlasNode>();
    const facsMap = new Map<string, AtlasNode>();

    for (const e of this.edges.values()) {
      const edgeFresh = this.evaluateRecordFreshness(
        e.epistemicTier,
        e.provenance?.expiresAt,
        nowMs,
        includeStalePublic
      );
      if (!edgeFresh.allowed) continue;

      if (e.relationshipKind === 'prefix_originated_by' && e.toNodeId === aId) {
        const p = getVisibleNode(e.fromNodeId);
        if (p) {
          originatedPrefixes.push(p);
          if (edgeFresh.stale) staleRecordIds.add(e.edgeId);
        }
      } else if (e.relationshipKind === 'bgp_customer_provider') {
        if (e.toNodeId === aId) {
          const pAsn = getVisibleNode(e.fromNodeId)?.asn;
          if (pAsn) {
            providers.add(pAsn);
            if (edgeFresh.stale) staleRecordIds.add(e.edgeId);
          }
        } else if (e.fromNodeId === aId) {
          const cAsn = getVisibleNode(e.toNodeId)?.asn;
          if (cAsn) {
            customers.add(cAsn);
            if (edgeFresh.stale) staleRecordIds.add(e.edgeId);
          }
        }
      } else if (
        (e.relationshipKind === 'bgp_peer_to_peer' || e.relationshipKind === 'bgp_as_path_adjacency') &&
        (e.fromNodeId === aId || e.toNodeId === aId)
      ) {
        const peerId = e.fromNodeId === aId ? e.toNodeId : e.fromNodeId;
        const peerAsn = getVisibleNode(peerId)?.asn;
        if (peerAsn) {
          peers.add(peerAsn);
          if (edgeFresh.stale) staleRecordIds.add(e.edgeId);
        }
      } else if (e.relationshipKind === 'ixp_member' && e.fromNodeId === aId) {
        const ixp = getVisibleNode(e.toNodeId);
        if (ixp) {
          ixpsMap.set(ixp.nodeId, ixp);
          if (edgeFresh.stale) staleRecordIds.add(e.edgeId);
        }
      } else if (e.relationshipKind === 'facility_present' && e.fromNodeId === aId) {
        const fac = getVisibleNode(e.toNodeId);
        if (fac) {
          facsMap.set(fac.nodeId, fac);
          if (edgeFresh.stale) staleRecordIds.add(e.edgeId);
        }
      }
    }

    const participatingRelays = this.relayRegistry
      .listRelays(false)
      .filter((r) => {
        if (r.asn !== cleanAsn) return false;
        const relayNode = this.nodes.get(r.nodeId);
        if (relayNode && this.isTimestampExpired(relayNode.provenance?.expiresAt, nowMs)) {
          return false;
        }
        return true;
      });

    const recentObservations = this.observations
      .filter((o) => {
        const obsExpired = this.isTimestampExpired(o.expiresAt, nowMs);
        if (obsExpired && !includeStalePublic) return false;
        const srcNode = this.nodes.get(o.sourceNodeId);
        const matchesAsn = srcNode?.asn === cleanAsn || o.targetNodeId === aId;
        if (matchesAsn && obsExpired) staleRecordIds.add(o.observationId);
        return matchesAsn;
      })
      .slice(-10);

    const staleIds = Array.from(staleRecordIds).sort();
    return {
      asn: cleanAsn,
      node,
      stale: staleIds.length > 0,
      staleRecordIds: staleIds,
      originatedPrefixes,
      providers: Array.from(providers),
      customers: Array.from(customers),
      peers: Array.from(peers),
      ixps: Array.from(ixpsMap.values()),
      facilities: Array.from(facsMap.values()),
      participatingRelays,
      recentObservations,
    };
  }

  // ---------------------------------------------------------------------------
  // Medium-Agnostic Corridor Planning (Strict Advisory vs Executable Separation)
  // ---------------------------------------------------------------------------

  async planCorridors(req: AtlasCorridorPlanRequest): Promise<AtlasCorridorPlanResult> {
    const planId = `corridor_plan_${crypto.randomBytes(6).toString('hex')}`;
    const nowMs = req.nowMs ?? Date.now();
    const plannedAt = new Date(nowMs).toISOString();
    const maxHops = Math.max(1, Math.min(10, req.maxHops ?? 6));
    const allowedMedia = req.allowedMedia ? new Set(req.allowedMedia) : null;
    const excluded = new Set(req.excludedNodeIds ?? []);
    const allowDtn = req.allowDtnStoreAndForward ?? true;
    const includeStalePublic = req.includeStalePublicBaseline === true;

    const rejectedRelayCandidates: AtlasCorridorPlanResult['rejectedRelayCandidates'] = [];
    const seenRejected = new Set<string>();
    const noteRejected = (nodeId: string, reason: string, epistemicTier?: AtlasEpistemicTier) => {
      if (seenRejected.has(nodeId)) return;
      seenRejected.add(nodeId);
      rejectedRelayCandidates.push({ nodeId, epistemicTier, reason });
    };

    // 1. Public Macro Advisory Corridor (Tiers 1-5; strictly executable=false; respects expiry & optional stale T1-T3 opt-in)
    const publicMacroCorridor = this.findShortestCorridor({
      sourceNodeId: req.sourceNodeId,
      targetNodeId: req.targetNodeId,
      maxHops,
      allowedMedia,
      excluded,
      allowDtn,
      executableMode: false,
      nowMs,
      includeStalePublicBaseline: includeStalePublic,
    });

    // 2. Authorized Executable Corridor (STRICTLY non-expired Tiers 4-5 + live verified active participating relays at EVERY intermediate hop!)
    const authorizedRelaySet = new Set<string>();
    for (const node of this.nodes.values()) {
      if (node.nodeId === req.sourceNodeId || node.nodeId === req.targetNodeId) continue;
      if (this.isTimestampExpired(node.provenance?.expiresAt, nowMs)) {
        if (
          publicMacroCorridor?.nodeIds.includes(node.nodeId) ||
          this.relayRegistry.getRelay(node.nodeId) ||
          ATLAS_EPISTEMIC_TIER_RANK[node.epistemicTier] >= ATLAS_EPISTEMIC_TIER_RANK.verified_capability
        ) {
          noteRejected(
            node.nodeId,
            `Relay candidate "${node.nodeId}" provenance expired at ${node.provenance?.expiresAt ?? 'unknown'} (excluded fail-closed).`,
            node.epistemicTier
          );
        }
        continue;
      }
      const elig = await this.relayRegistry.verifyRelayEligibility(node.nodeId);
      if (elig.eligible) {
        authorizedRelaySet.add(node.nodeId);
      } else if (
        publicMacroCorridor?.nodeIds.includes(node.nodeId) ||
        node.isPublicMeasurementProbe ||
        this.relayRegistry.getRelay(node.nodeId)
      ) {
        noteRejected(node.nodeId, elig.reason, node.epistemicTier);
      }
    }

    const sourceNode = this.nodes.get(req.sourceNodeId);
    const targetNode = this.nodes.get(req.targetNodeId);
    let authorizedExecutableCorridor: AtlasCorridorCandidate | null = null;

    const sourceExpired = sourceNode ? this.isTimestampExpired(sourceNode.provenance?.expiresAt, nowMs) : true;
    const targetExpired = targetNode ? this.isTimestampExpired(targetNode.provenance?.expiresAt, nowMs) : true;

    const endpointsVerified =
      sourceNode &&
      targetNode &&
      !sourceExpired &&
      !targetExpired &&
      !sourceNode.isPublicMeasurementProbe &&
      !targetNode.isPublicMeasurementProbe &&
      ATLAS_EPISTEMIC_TIER_RANK[sourceNode.epistemicTier] >= ATLAS_EPISTEMIC_TIER_RANK.verified_capability &&
      ATLAS_EPISTEMIC_TIER_RANK[targetNode.epistemicTier] >= ATLAS_EPISTEMIC_TIER_RANK.verified_capability;

    if (endpointsVerified) {
      authorizedExecutableCorridor = this.findShortestCorridor({
        sourceNodeId: req.sourceNodeId,
        targetNodeId: req.targetNodeId,
        maxHops,
        allowedMedia,
        excluded,
        allowDtn,
        executableMode: true,
        authorizedRelaySet,
        nowMs,
        includeStalePublicBaseline: false, // NEVER admit stale records into executable corridors
      });
    } else {
      if (sourceNode && sourceExpired) {
        noteRejected(
          sourceNode.nodeId,
          `Source endpoint "${sourceNode.nodeId}" provenance expired at ${sourceNode.provenance?.expiresAt ?? 'unknown'} (excluded fail-closed from executable corridor).`,
          sourceNode.epistemicTier
        );
      } else if (
        sourceNode &&
        ATLAS_EPISTEMIC_TIER_RANK[sourceNode.epistemicTier] < ATLAS_EPISTEMIC_TIER_RANK.verified_capability
      ) {
        noteRejected(
          sourceNode.nodeId,
          `Source endpoint "${sourceNode.nodeId}" is at epistemic tier "${sourceNode.epistemicTier}" (requires verified_capability or authorized_resource).`,
          sourceNode.epistemicTier
        );
      }
      if (targetNode && targetExpired) {
        noteRejected(
          targetNode.nodeId,
          `Target endpoint "${targetNode.nodeId}" provenance expired at ${targetNode.provenance?.expiresAt ?? 'unknown'} (excluded fail-closed from executable corridor).`,
          targetNode.epistemicTier
        );
      } else if (
        targetNode &&
        ATLAS_EPISTEMIC_TIER_RANK[targetNode.epistemicTier] < ATLAS_EPISTEMIC_TIER_RANK.verified_capability
      ) {
        noteRejected(
          targetNode.nodeId,
          `Target endpoint "${targetNode.nodeId}" is at epistemic tier "${targetNode.epistemicTier}" (requires verified_capability or authorized_resource).`,
          targetNode.epistemicTier
        );
      }
    }

    const summary = authorizedExecutableCorridor
      ? `Found authorized executable corridor (${authorizedExecutableCorridor.hopCount} hop(s), media=[${authorizedExecutableCorridor.mediaUsed.join(', ')}]) and advisory macro view.`
      : publicMacroCorridor
        ? `Found advisory public macro corridor (${publicMacroCorridor.hopCount} hop(s)${publicMacroCorridor.stale ? ', STALE baseline opt-in' : ''}), but NO authorized executable corridor exists across active participating SoSC relays.`
        : `No connectivity corridor found between "${req.sourceNodeId}" and "${req.targetNodeId}".`;

    return {
      planId,
      plannedAt,
      sourceNodeId: req.sourceNodeId,
      targetNodeId: req.targetNodeId,
      publicMacroCorridor,
      authorizedExecutableCorridor,
      rejectedRelayCandidates,
      summary,
    };
  }

  private findShortestCorridor(params: {
    sourceNodeId: string;
    targetNodeId: string;
    maxHops: number;
    allowedMedia: Set<AtlasMediumKind> | null;
    excluded: Set<string>;
    allowDtn: boolean;
    executableMode: boolean;
    authorizedRelaySet?: Set<string>;
    nowMs: number;
    includeStalePublicBaseline: boolean;
  }): AtlasCorridorCandidate | null {
    const srcNode = this.nodes.get(params.sourceNodeId);
    const dstNode = this.nodes.get(params.targetNodeId);
    if (!srcNode || !dstNode) {
      return null;
    }

    const allowStale = !params.executableMode && params.includeStalePublicBaseline;
    const isNodeUsable = (node: AtlasNode): { allowed: boolean; stale: boolean } => {
      if (params.executableMode) {
        if (this.isTimestampExpired(node.provenance?.expiresAt, params.nowMs)) {
          return { allowed: false, stale: true };
        }
        return { allowed: true, stale: false };
      }
      const check = this.evaluateRecordFreshness(
        node.epistemicTier,
        node.provenance?.expiresAt,
        params.nowMs,
        allowStale
      );
      return { allowed: check.allowed, stale: check.stale };
    };

    const srcFresh = isNodeUsable(srcNode);
    const dstFresh = isNodeUsable(dstNode);
    if (!srcFresh.allowed || !dstFresh.allowed) {
      return null;
    }

    // Build adjacency list respecting direction, media filters, expiry, and epistemic/relay mode
    const adj = new Map<string, Array<{ nextId: string; edge: AtlasEdge; cost: number; edgeStale: boolean; nextNodeStale: boolean }>>();
    const addAdj = (from: string, to: string, edge: AtlasEdge) => {
      if (params.excluded.has(to) && to !== params.targetNodeId) return;
      if (params.allowedMedia && !params.allowedMedia.has(edge.medium)) return;
      if (!params.allowDtn && edge.intermittentDtn) return;

      const fromNode = this.nodes.get(from);
      const toNode = this.nodes.get(to);
      if (!fromNode || !toNode) return;

      const fromFresh = isNodeUsable(fromNode);
      const toFresh = isNodeUsable(toNode);
      if (!fromFresh.allowed || !toFresh.allowed) return;

      const edgeFresh = params.executableMode
        ? { allowed: !this.isTimestampExpired(edge.provenance?.expiresAt, params.nowMs), stale: false }
        : this.evaluateRecordFreshness(edge.epistemicTier, edge.provenance?.expiresAt, params.nowMs, allowStale);
      if (!edgeFresh.allowed) return;

      if (params.executableMode) {
        // Strict Tier 4-5 + active participating relay check on every intermediate node
        const edgeTierRank = ATLAS_EPISTEMIC_TIER_RANK[edge.epistemicTier];
        if (edgeTierRank < ATLAS_EPISTEMIC_TIER_RANK.verified_capability) return;
        if (to !== params.targetNodeId && !params.authorizedRelaySet?.has(to)) return;
        if (from !== params.sourceNodeId && !params.authorizedRelaySet?.has(from)) return;
      }

      const latency = edge.latencyMs ?? defaultLatencyForMedium(edge.medium);
      const dtnPenalty = edge.intermittentDtn ? 250 : 0;
      const cost = Math.max(1, latency + dtnPenalty);
      const bucket = adj.get(from) ?? [];
      bucket.push({ nextId: to, edge, cost, edgeStale: edgeFresh.stale, nextNodeStale: toFresh.stale });
      adj.set(from, bucket);
    };

    for (const edge of this.edges.values()) {
      addAdj(edge.fromNodeId, edge.toNodeId, edge);
      if (edge.bidirectional) {
        addAdj(edge.toNodeId, edge.fromNodeId, edge);
      }
    }

    // Bounded Dijkstra (state: nodeId, hops)
    interface QueueItem {
      nodeId: string;
      cost: number;
      hops: number;
      nodeIds: string[];
      segments: AtlasCorridorSegment[];
      staleIds: string[];
    }

    const initialStale = srcFresh.stale ? [srcNode.nodeId] : [];
    const queue: QueueItem[] = [
      {
        nodeId: params.sourceNodeId,
        cost: 0,
        hops: 0,
        nodeIds: [params.sourceNodeId],
        segments: [],
        staleIds: initialStale,
      },
    ];
    const bestCost = new Map<string, number>();

    let bestResult: QueueItem | null = null;

    while (queue.length > 0) {
      queue.sort((a, b) => a.cost - b.cost);
      const current = queue.shift()!;

      if (current.nodeId === params.targetNodeId) {
        bestResult = current;
        break;
      }
      if (current.hops >= params.maxHops) continue;

      const stateKey = `${current.nodeId}:${current.hops}`;
      const prevBest = bestCost.get(stateKey);
      if (prevBest !== undefined && prevBest <= current.cost) continue;
      bestCost.set(stateKey, current.cost);

      for (const step of adj.get(current.nodeId) ?? []) {
        if (current.nodeIds.includes(step.nextId)) continue; // strict loop prevention
        const seg: AtlasCorridorSegment = {
          edgeId: step.edge.edgeId,
          fromNodeId: current.nodeId,
          toNodeId: step.nextId,
          medium: step.edge.medium,
          relationshipKind: step.edge.relationshipKind,
          epistemicTier: step.edge.epistemicTier,
          estimatedLatencyMs: step.edge.latencyMs ?? defaultLatencyForMedium(step.edge.medium),
          intermittentDtn: step.edge.intermittentDtn,
        };
        const nextStale = [...current.staleIds];
        if (step.edgeStale) nextStale.push(step.edge.edgeId);
        if (step.nextNodeStale) nextStale.push(step.nextId);
        queue.push({
          nodeId: step.nextId,
          cost: current.cost + step.cost,
          hops: current.hops + 1,
          nodeIds: [...current.nodeIds, step.nextId],
          segments: [...current.segments, seg],
          staleIds: nextStale,
        });
      }
    }

    if (!bestResult) return null;

    const allTiers: AtlasEpistemicTier[] = [];
    for (const id of bestResult.nodeIds) {
      const n = this.nodes.get(id);
      if (n) allTiers.push(n.epistemicTier);
    }
    for (const s of bestResult.segments) {
      allTiers.push(s.epistemicTier);
    }
    let lowestTier: AtlasEpistemicTier = 'authorized_resource';
    for (const t of allTiers) {
      if (ATLAS_EPISTEMIC_TIER_RANK[t] < ATLAS_EPISTEMIC_TIER_RANK[lowestTier]) {
        lowestTier = t;
      }
    }

    const mediaUsed = Array.from(new Set(bestResult.segments.map((s) => s.medium)));
    const intermediateRelayNodeIds = bestResult.nodeIds.slice(1, -1);
    const requiresDtnStoreAndForward = bestResult.segments.some((s) => s.intermittentDtn);
    const uniqueStaleIds = Array.from(new Set(bestResult.staleIds)).sort();
    const isStale = uniqueStaleIds.length > 0;

    return {
      corridorId: `corr_${crypto.randomBytes(6).toString('hex')}`,
      classification: params.executableMode ? 'authorized_executable_corridor' : 'public_macro_advisory',
      executable: params.executableMode,
      advisoryOnly: !params.executableMode,
      stale: isStale,
      staleRecordIds: isStale ? uniqueStaleIds : undefined,
      nodeIds: bestResult.nodeIds,
      intermediateRelayNodeIds,
      segments: bestResult.segments,
      mediaUsed,
      lowestEpistemicTier: lowestTier,
      hopCount: bestResult.segments.length,
      estimatedLatencyMs: bestResult.segments.reduce((acc, s) => acc + s.estimatedLatencyMs, 0),
      requiresDtnStoreAndForward,
      summary: params.executableMode
        ? `Authorized executable corridor (${bestResult.segments.length} hop(s), relays=[${intermediateRelayNodeIds.join(', ') || 'direct'}], media=[${mediaUsed.join(', ')}]).`
        : `Advisory public macro corridor (${bestResult.segments.length} hop(s), lowestTier=${lowestTier}, media=[${mediaUsed.join(', ')}]${isStale ? ', STALE public baseline opt-in' : ''}). Not directly executable.`,
    };
  }

  getNode(nodeId: string): AtlasNode | undefined {
    return this.nodes.get(nodeId);
  }

  listNodes(filter?: { tier?: AtlasEpistemicTier; entityKind?: AtlasNode['entityKind'] }): AtlasNode[] {
    let out = Array.from(this.nodes.values());
    if (filter?.tier) out = out.filter((n) => n.epistemicTier === filter.tier);
    if (filter?.entityKind) out = out.filter((n) => n.entityKind === filter.entityKind);
    return out;
  }

  listEdges(): AtlasEdge[] {
    return Array.from(this.edges.values());
  }

  getOverview(): AtlasOverview {
    const nodesByTier: Record<AtlasEpistemicTier, number> = {
      known_infrastructure: 0,
      inferred_relationship: 0,
      observed_connectivity: 0,
      verified_capability: 0,
      authorized_resource: 0,
    };
    const nodesByKind: Partial<Record<AtlasNode['entityKind'], number>> = {};
    const edgesByMedium: Partial<Record<AtlasMediumKind, number>> = {};
    let publicMeasurementProbeCount = 0;

    for (const n of this.nodes.values()) {
      nodesByTier[n.epistemicTier]++;
      nodesByKind[n.entityKind] = (nodesByKind[n.entityKind] ?? 0) + 1;
      if (n.isPublicMeasurementProbe) publicMeasurementProbeCount++;
    }
    for (const e of this.edges.values()) {
      edgesByMedium[e.medium] = (edgesByMedium[e.medium] ?? 0) + 1;
    }

    const relays = this.relayRegistry.listRelays(true);
    return {
      generatedAt: new Date().toISOString(),
      totalNodes: this.nodes.size,
      totalEdges: this.edges.size,
      totalObservations: this.observations.length,
      nodesByTier,
      nodesByKind,
      edgesByMedium,
      publicMeasurementProbeCount,
      activeParticipatingRelayCount: relays.filter((r) => r.status === 'active').length,
      revokedParticipatingRelayCount: relays.filter((r) => r.status === 'revoked').length,
      recentIngestionRuns: this.ingestionRuns.slice(-15),
    };
  }

  /**
   * Publishes non-exclusive Atlas read-only summary metadata into canonical CrdtHlcConvergenceEngine.
   * Never touches exclusive hardware lock keys.
   */
  private async syncSummaryToCrdt(): Promise<void> {
    if (!this.deps.crdtHlc) return;
    try {
      await this.deps.crdtHlc.setRegister('atlas:summary:node_count', this.nodes.size);
      await this.deps.crdtHlc.setRegister('atlas:summary:edge_count', this.edges.size);
      await this.deps.crdtHlc.setRegister(
        'atlas:summary:active_relays',
        this.relayRegistry.listRelays(false).length
      );
    } catch {
      // Best-effort advisory CRDT summary sync
    }
  }
}
