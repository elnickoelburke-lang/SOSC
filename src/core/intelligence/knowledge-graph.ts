import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import type { SemanticRegistryCompressionService, SrceReconstructionResult } from '../ubde/srce-registry.js';
import type { UniversalBinaryEngine } from '../ubde/engine.js';
import type { UniversalDeviceDiscoveryEngine } from '../udide/orchestrator.js';
import { sanitizeNonSecretConfig } from '../udide/operational-memory.js';
import type { CentralApplicationBrain } from '../brain/central-brain.js';

const KG_NODES_NS = 'sosc_kg_nodes';
const KG_EDGES_NS = 'sosc_kg_edges';
const KG_CONTRADICTIONS_NS = 'sosc_kg_contradictions';
const KG_INFERENCE_RUNS_NS = 'sosc_kg_inference_runs';

// ============================================================================
// UNIFIED EXPERIENTIAL KNOWLEDGE GRAPH (STAGE 2)
// ============================================================================
// Bridges SRCE, ULER, UTKI, UBDE discoveries, SAIE learning, Operational Memory,
// Connection Intelligence, and CAB through typed multi-hop relationships.
//
// Core Guarantees:
// 1. Strict Provenance Hierarchy: 'verified' > 'observed' > 'inferred'.
//    Inferred or observed facts can NEVER overwrite or downgrade verified facts.
// 2. Contradiction Preservation: Conflicting assertions are explicitly stored
//    in `contradictions` and linked via `contradicts` edges while keeping BOTH
//    assertions intact for audit and operator review.
// 3. Deterministic Symbolic Inference: Multi-hop explainable rules with full
//    derivation chains and provenance='inferred'.
// 4. Lossless SRCE Reconstruction: Delegates to SRCE Level-4 SHA-256 verified
//    evidence so semantic indexing never destroys raw specifications or bytes.
// 5. Advisory-Only Authority Boundary: Consumers (CAB, UECTE, Connection
//    Intelligence) receive strictly advisory intelligence; the Knowledge Graph
//    can NEVER grant permissions or bypass SecurityEngine or URAL.
// ============================================================================

export type KnowledgeProvenance = 'observed' | 'inferred' | 'verified';

const PROVENANCE_RANK: Record<KnowledgeProvenance, number> = {
  inferred: 1,
  observed: 2,
  verified: 3,
};

export type KnowledgeGraphNodeKind =
  | 'device'
  | 'system'
  | 'transport'
  | 'protocol'
  | 'encoding'
  | 'concept'
  | 'capability'
  | 'operation'
  | 'discovery'
  | 'learning_signal'
  | 'outcome'
  | 'policy_boundary';

export type KnowledgeGraphEdgePredicate =
  | 'supports_transport'
  | 'verified_over'
  | 'uses_protocol'
  | 'uses_encoding'
  | 'shares_concept'
  | 'exposes_capability'
  | 'depends_on'
  | 'compatible_with'
  | 'supports_encoding'
  | 'reachable_for_capability'
  | 'learned_reliability'
  | 'degraded_path_advisory'
  | 'executed_outcome'
  | 'contradicts'
  | 'derived_from'
  | 'governed_by';

export interface KnowledgeGraphNode {
  nodeId: string;
  kind: KnowledgeGraphNodeKind;
  label: string;
  sourceSubsystem: string;
  provenance: KnowledgeProvenance;
  confidence: number; // 0..1
  tags: string[];
  attributes: Record<string, string | number | boolean>;
  srceEntryId?: string;
  createdAt: string;
  updatedAt: string;
}

export interface KnowledgeGraphEdge {
  edgeId: string;
  sourceNodeId: string;
  targetNodeId: string;
  predicate: KnowledgeGraphEdgePredicate;
  /** Optional semantic slot key used for contradiction detection (e.g. 'endianness', 'transport_readiness') */
  assertionKey?: string;
  /** Optional canonical value asserted on this relationship for contradiction detection */
  assertionValue?: string;
  provenance: KnowledgeProvenance;
  confidence: number; // 0..1
  sourceSubsystem: string;
  advisoryOnly: boolean;
  inferenceRuleId?: string;
  derivedFromEdgeIds?: string[];
  evidenceSummary: string;
  createdAt: string;
  updatedAt: string;
}

export interface KnowledgeContradiction {
  contradictionId: string;
  subjectNodeId: string;
  predicate: KnowledgeGraphEdgePredicate;
  assertionKey: string;
  existingEdgeId: string;
  existingProvenance: KnowledgeProvenance;
  existingValue: string;
  conflictingEdgeId: string;
  conflictingProvenance: KnowledgeProvenance;
  conflictingValue: string;
  /** True when a lower-tier assertion attempted to contradict a verified fact (verified fact preserved!) */
  verifiedFactProtected: boolean;
  resolutionStatus: 'open_preserved' | 'operator_resolved';
  detectedAt: string;
  summary: string;
}

export interface SymbolicInferenceRun {
  runId: string;
  executedAt: string;
  durationMs: number;
  rulesEvaluated: string[];
  inferredEdgesCreated: number;
  inferredEdgesUpdated: number;
  contradictionsDetected: number;
  summary: string;
}

export interface KnowledgeGraphMultiHopPath {
  hopCount: number;
  nodeIds: string[];
  edgeIds: string[];
  predicates: KnowledgeGraphEdgePredicate[];
  provenances: KnowledgeProvenance[];
  minConfidence: number;
  containsInferredHop: boolean;
  explanation: string;
}

export interface KnowledgeGraphAdvisory {
  targetSystemId: string;
  capabilityId?: string;
  advisoryOnly: true;
  canBypassSecurityEngine: false;
  canBypassUral: false;
  verifiedTransports: Array<{
    transportNodeId: string;
    label: string;
    confidence: number;
    attributes: Record<string, string | number | boolean>;
  }>;
  supportedEncodings: string[];
  compatibleProtocols: string[];
  degradedWarnings: string[];
  openContradictions: KnowledgeContradiction[];
  learnedReliabilityScore: number | null;
}

export interface KnowledgeGraphDeps {
  storage: StorageAdapter;
  srce: SemanticRegistryCompressionService;
  ubde: UniversalBinaryEngine;
  udide: UniversalDeviceDiscoveryEngine;
  saie: AdaptiveIntelligenceEngine;
  registry: CapabilityRegistry;
  brain: CentralApplicationBrain;
}

export interface ConnectionFactSnapshot {
  systemId: string;
  transportId: string;
  transportKind: string;
  endpoint: string;
  status: 'advertised' | 'discovered' | 'available' | 'verified' | 'degraded' | 'failed' | 'revoked';
  latencyMs?: number;
  protocol?: string;
}

export class UnifiedExperientialKnowledgeGraph {
  private readonly deps: KnowledgeGraphDeps;
  private readonly nodes = new Map<string, KnowledgeGraphNode>();
  private readonly edges = new Map<string, KnowledgeGraphEdge>();
  private readonly contradictions = new Map<string, KnowledgeContradiction>();
  private readonly inferenceRuns: SymbolicInferenceRun[] = [];
  private connectionFactProvider?: () => ConnectionFactSnapshot[];

  constructor(deps: KnowledgeGraphDeps) {
    this.deps = deps;
  }

  setConnectionFactProvider(provider: () => ConnectionFactSnapshot[]): void {
    this.connectionFactProvider = provider;
  }

  async hydrate(): Promise<void> {
    const [savedNodes, savedEdges, savedContradictions, savedRuns] = await Promise.all([
      this.deps.storage.list<KnowledgeGraphNode>(KG_NODES_NS),
      this.deps.storage.list<KnowledgeGraphEdge>(KG_EDGES_NS),
      this.deps.storage.list<KnowledgeContradiction>(KG_CONTRADICTIONS_NS),
      this.deps.storage.list<SymbolicInferenceRun>(KG_INFERENCE_RUNS_NS),
    ]);

    this.nodes.clear();
    for (const n of savedNodes) {
      if (n?.nodeId) this.nodes.set(n.nodeId, n);
    }
    this.edges.clear();
    for (const e of savedEdges) {
      if (e?.edgeId) this.edges.set(e.edgeId, e);
    }
    this.contradictions.clear();
    for (const c of savedContradictions) {
      if (c?.contradictionId) this.contradictions.set(c.contradictionId, c);
    }
    this.inferenceRuns.length = 0;
    const sortedRuns = savedRuns
      .filter((r) => Boolean(r?.runId))
      .sort((a, b) => a.executedAt.localeCompare(b.executedAt));
    this.inferenceRuns.push(...sortedRuns.slice(-50));
  }

  // ---------------------------------------------------------------------------
  // Node & Edge Assertions with Strict Provenance Protection & Contradictions
  // ---------------------------------------------------------------------------

  async upsertNode(input: {
    nodeId: string;
    kind: KnowledgeGraphNodeKind;
    label: string;
    sourceSubsystem: string;
    provenance: KnowledgeProvenance;
    confidence?: number;
    tags?: string[];
    attributes?: Record<string, unknown>;
    srceEntryId?: string;
  }): Promise<{ node: KnowledgeGraphNode; verifiedProtected: boolean }> {
    const nodeId = input.nodeId.trim();
    if (!nodeId) {
      throw new Error('KnowledgeGraphNode requires a non-empty nodeId.');
    }

    const now = new Date().toISOString();
    const { clean: cleanAttrs } = sanitizeNonSecretConfig(input.attributes);
    const clampedConfidence = Math.max(0, Math.min(1, input.confidence ?? (input.provenance === 'verified' ? 0.98 : input.provenance === 'observed' ? 0.78 : 0.65)));
    const existing = this.nodes.get(nodeId);

    if (existing) {
      const existingRank = PROVENANCE_RANK[existing.provenance];
      const incomingRank = PROVENANCE_RANK[input.provenance];

      // STRICT INVARIANT: lower-provenance writes NEVER downgrade or overwrite verified node properties!
      if (existing.provenance === 'verified' && incomingRank < existingRank) {
        const mergedTags = Array.from(new Set([...existing.tags, ...(input.tags ?? [])]));
        const preserved: KnowledgeGraphNode = {
          ...existing,
          tags: mergedTags,
          // Only add missing non-conflicting attributes; NEVER overwrite existing verified attributes
          attributes: { ...cleanAttrs, ...existing.attributes },
          srceEntryId: existing.srceEntryId ?? input.srceEntryId,
          updatedAt: now,
        };
        this.nodes.set(nodeId, preserved);
        await this.deps.storage.set(KG_NODES_NS, nodeId, preserved);
        return { node: preserved, verifiedProtected: true };
      }

      const nextProvenance = incomingRank >= existingRank ? input.provenance : existing.provenance;
      const merged: KnowledgeGraphNode = {
        ...existing,
        kind: existing.provenance === 'verified' ? existing.kind : input.kind,
        label: incomingRank >= existingRank ? input.label.trim() || existing.label : existing.label,
        sourceSubsystem: incomingRank >= existingRank ? input.sourceSubsystem : existing.sourceSubsystem,
        provenance: nextProvenance,
        confidence:
          nextProvenance === 'verified'
            ? Math.max(existing.confidence, clampedConfidence)
            : Math.round(((existing.confidence + clampedConfidence) / 2) * 1000) / 1000,
        tags: Array.from(new Set([...existing.tags, ...(input.tags ?? [])])),
        attributes:
          incomingRank >= existingRank
            ? { ...existing.attributes, ...cleanAttrs }
            : { ...cleanAttrs, ...existing.attributes },
        srceEntryId: input.srceEntryId ?? existing.srceEntryId,
        updatedAt: now,
      };
      this.nodes.set(nodeId, merged);
      await this.deps.storage.set(KG_NODES_NS, nodeId, merged);
      return { node: merged, verifiedProtected: false };
    }

    const created: KnowledgeGraphNode = {
      nodeId,
      kind: input.kind,
      label: input.label.trim() || nodeId,
      sourceSubsystem: input.sourceSubsystem,
      provenance: input.provenance,
      confidence: clampedConfidence,
      tags: Array.from(new Set(input.tags ?? [])),
      attributes: cleanAttrs,
      srceEntryId: input.srceEntryId,
      createdAt: now,
      updatedAt: now,
    };
    this.nodes.set(nodeId, created);
    await this.deps.storage.set(KG_NODES_NS, nodeId, created);
    return { node: created, verifiedProtected: false };
  }

  /**
   * Asserts a typed relationship in the Unified Knowledge Graph.
   * - If an existing edge has the same (sourceNodeId, predicate, assertionKey) with a
   *   DIFFERENT assertionValue (or conflicting targetNodeId for the same semantic slot),
   *   the engine NEVER silently overwrites the existing fact!
   * - Instead, verified facts stay untouched, the conflicting assertion is stored separately,
   *   a `KnowledgeContradiction` record is persisted, and a `contradicts` edge links them.
   */
  async assertEdge(input: {
    sourceNodeId: string;
    targetNodeId: string;
    predicate: KnowledgeGraphEdgePredicate;
    provenance: KnowledgeProvenance;
    sourceSubsystem: string;
    evidenceSummary: string;
    confidence?: number;
    assertionKey?: string;
    assertionValue?: string;
    advisoryOnly?: boolean;
    inferenceRuleId?: string;
    derivedFromEdgeIds?: string[];
  }): Promise<{
    edge: KnowledgeGraphEdge;
    created: boolean;
    verifiedProtected: boolean;
    contradiction?: KnowledgeContradiction;
  }> {
    const sourceNodeId = input.sourceNodeId.trim();
    const targetNodeId = input.targetNodeId.trim();
    if (!sourceNodeId || !targetNodeId) {
      throw new Error('KnowledgeGraphEdge requires sourceNodeId and targetNodeId.');
    }

    const now = new Date().toISOString();
    const confidence = Math.max(
      0,
      Math.min(1, input.confidence ?? (input.provenance === 'verified' ? 0.98 : input.provenance === 'observed' ? 0.78 : 0.68))
    );
    const advisoryOnly = input.advisoryOnly ?? true;

    // 1. Check for contradiction on the same (sourceNodeId, predicate, assertionKey)
    if (input.assertionKey && input.assertionValue !== undefined) {
      const normalizedKey = input.assertionKey.trim();
      const normalizedVal = input.assertionValue.trim();

      const conflictingExisting = Array.from(this.edges.values()).find(
        (e) =>
          e.sourceNodeId === sourceNodeId &&
          e.predicate === input.predicate &&
          e.assertionKey === normalizedKey &&
          e.assertionValue !== undefined &&
          e.assertionValue !== normalizedVal
      );

      if (conflictingExisting) {
        const verifiedProtected =
          conflictingExisting.provenance === 'verified' &&
          PROVENANCE_RANK[input.provenance] < PROVENANCE_RANK[conflictingExisting.provenance];

        // Store the conflicting assertion under a distinct deterministic ID so BOTH facts are preserved!
        const conflictEdgeId = this.buildEdgeId(
          sourceNodeId,
          input.predicate,
          targetNodeId,
          `${normalizedKey}:${normalizedVal}`
        );

        const conflictEdge: KnowledgeGraphEdge = {
          edgeId: conflictEdgeId,
          sourceNodeId,
          targetNodeId,
          predicate: input.predicate,
          assertionKey: normalizedKey,
          assertionValue: normalizedVal,
          provenance: input.provenance,
          confidence,
          sourceSubsystem: input.sourceSubsystem,
          advisoryOnly: true,
          inferenceRuleId: input.inferenceRuleId,
          derivedFromEdgeIds: input.derivedFromEdgeIds,
          evidenceSummary: input.evidenceSummary,
          createdAt: this.edges.get(conflictEdgeId)?.createdAt ?? now,
          updatedAt: now,
        };
        this.edges.set(conflictEdgeId, conflictEdge);
        await this.deps.storage.set(KG_EDGES_NS, conflictEdgeId, conflictEdge);

        const contradictionId = `contra_${crypto
          .createHash('sha256')
          .update(`${sourceNodeId}|${input.predicate}|${normalizedKey}|${[conflictingExisting.assertionValue, normalizedVal].sort().join('|')}`)
          .digest('hex')
          .slice(0, 16)}`;

        const contradiction: KnowledgeContradiction = {
          contradictionId,
          subjectNodeId: sourceNodeId,
          predicate: input.predicate,
          assertionKey: normalizedKey,
          existingEdgeId: conflictingExisting.edgeId,
          existingProvenance: conflictingExisting.provenance,
          existingValue: conflictingExisting.assertionValue ?? '',
          conflictingEdgeId: conflictEdgeId,
          conflictingProvenance: input.provenance,
          conflictingValue: normalizedVal,
          verifiedFactProtected: verifiedProtected,
          resolutionStatus: 'open_preserved',
          detectedAt: this.contradictions.get(contradictionId)?.detectedAt ?? now,
          summary: verifiedProtected
            ? `Preserved verified "${normalizedKey}=${conflictingExisting.assertionValue}" on ${sourceNodeId}; recorded conflicting ${input.provenance} assertion "${normalizedVal}" without overwriting verified truth.`
            : `Recorded contradiction on ${sourceNodeId} (${normalizedKey}): "${conflictingExisting.assertionValue}" (${conflictingExisting.provenance}) vs "${normalizedVal}" (${input.provenance}).`,
        };
        this.contradictions.set(contradictionId, contradiction);
        await this.deps.storage.set(KG_CONTRADICTIONS_NS, contradictionId, contradiction);

        // Link the contradiction explicitly in the graph when targets differ
        if (conflictingExisting.targetNodeId !== targetNodeId) {
          const contraEdgeId = this.buildEdgeId(
            conflictingExisting.targetNodeId,
            'contradicts',
            targetNodeId,
            contradictionId
          );
          const contraEdge: KnowledgeGraphEdge = {
            edgeId: contraEdgeId,
            sourceNodeId: conflictingExisting.targetNodeId,
            targetNodeId,
            predicate: 'contradicts',
            assertionKey: normalizedKey,
            assertionValue: contradictionId,
            provenance: 'observed',
            confidence: 1,
            sourceSubsystem: 'knowledge_graph',
            advisoryOnly: true,
            evidenceSummary: contradiction.summary,
            createdAt: now,
            updatedAt: now,
          };
          this.edges.set(contraEdgeId, contraEdge);
          await this.deps.storage.set(KG_EDGES_NS, contraEdgeId, contraEdge);
        }

        // Return the preserved verified edge if protected, otherwise the newly recorded edge, WITH the contradiction attached
        return {
          edge: verifiedProtected ? conflictingExisting : conflictEdge,
          created: true,
          verifiedProtected,
          contradiction,
        };
      }
    }

    // 2. Normal idempotent upsert (respecting strict provenance monotonicity)
    const edgeId = this.buildEdgeId(
      sourceNodeId,
      input.predicate,
      targetNodeId,
      input.assertionKey ? `${input.assertionKey}:${input.assertionValue ?? ''}` : undefined
    );
    const existing = this.edges.get(edgeId);

    if (existing) {
      const existingRank = PROVENANCE_RANK[existing.provenance];
      const incomingRank = PROVENANCE_RANK[input.provenance];
      if (existing.provenance === 'verified' && incomingRank < existingRank) {
        return { edge: existing, created: false, verifiedProtected: true };
      }

      const updated: KnowledgeGraphEdge = {
        ...existing,
        provenance: incomingRank >= existingRank ? input.provenance : existing.provenance,
        confidence:
          incomingRank > existingRank
            ? confidence
            : Math.max(existing.confidence, confidence),
        sourceSubsystem: incomingRank >= existingRank ? input.sourceSubsystem : existing.sourceSubsystem,
        evidenceSummary: incomingRank >= existingRank ? input.evidenceSummary : existing.evidenceSummary,
        inferenceRuleId: input.inferenceRuleId ?? existing.inferenceRuleId,
        derivedFromEdgeIds: input.derivedFromEdgeIds ?? existing.derivedFromEdgeIds,
        updatedAt: now,
      };
      this.edges.set(edgeId, updated);
      await this.deps.storage.set(KG_EDGES_NS, edgeId, updated);
      return { edge: updated, created: false, verifiedProtected: false };
    }

    const created: KnowledgeGraphEdge = {
      edgeId,
      sourceNodeId,
      targetNodeId,
      predicate: input.predicate,
      assertionKey: input.assertionKey?.trim(),
      assertionValue: input.assertionValue?.trim(),
      provenance: input.provenance,
      confidence,
      sourceSubsystem: input.sourceSubsystem,
      advisoryOnly,
      inferenceRuleId: input.inferenceRuleId,
      derivedFromEdgeIds: input.derivedFromEdgeIds,
      evidenceSummary: input.evidenceSummary,
      createdAt: now,
      updatedAt: now,
    };
    this.edges.set(edgeId, created);
    await this.deps.storage.set(KG_EDGES_NS, edgeId, created);
    return { edge: created, created: true, verifiedProtected: false };
  }

  // ---------------------------------------------------------------------------
  // Unified Subsystem Synchronization (SRCE, ULER, UTKI, UBDE, SAIE, OpMem, CAB)
  // ---------------------------------------------------------------------------

  async syncFromSubsystems(): Promise<{
    syncedAt: string;
    nodesCount: number;
    edgesCount: number;
    contradictionsCount: number;
    sourcesSynced: string[];
  }> {
    const sourcesSynced: string[] = [];

    // 1. Policy Boundary anchor node (explicitly models non-bypassable SecurityEngine + URAL)
    await this.upsertNode({
      nodeId: 'policy:security_engine_ural',
      kind: 'policy_boundary',
      label: 'SecurityEngine + URAL Mandatory Authority Boundary',
      sourceSubsystem: 'security_engine',
      provenance: 'verified',
      confidence: 1.0,
      tags: ['authority', 'fail_closed', 'non_bypassable'],
      attributes: {
        enforcesAuthorization: true,
        enforcesResourceLeases: true,
        advisoryBypassAllowed: false,
      },
    });

    // 2. SRCE Shared Semantic Concepts & Multi-Resolution Registry Entries
    const concepts = this.deps.srce.listConcepts();
    for (const c of concepts) {
      await this.upsertNode({
        nodeId: `concept:${c.conceptId}`,
        kind: 'concept',
        label: c.name,
        sourceSubsystem: 'srce',
        provenance: 'verified',
        confidence: 0.99,
        tags: ['srce', c.category],
        attributes: {
          category: c.category,
          referenceCount: c.referenceCount,
          ...c.structuralTraits,
        },
      });
    }

    const srceEntries = this.deps.srce.listEntries();
    for (const entry of srceEntries) {
      const nodeKind: KnowledgeGraphNodeKind =
        entry.domain === 'protocol_spec'
          ? 'protocol'
          : entry.domain === 'encoding_spec'
            ? 'encoding'
            : entry.domain === 'device_capability'
              ? 'system'
              : 'discovery';
      const nodeId =
        entry.domain === 'device_capability' && entry.sourceRef?.startsWith('usic.registry:')
          ? `system:${entry.sourceRef.slice('usic.registry:'.length)}`
          : `srce:${entry.entryId}`;

      await this.upsertNode({
        nodeId,
        kind: nodeKind,
        label: entry.title,
        sourceSubsystem: 'srce',
        provenance: entry.domain === 'binary_discovery' ? 'observed' : 'verified',
        confidence: entry.domain === 'binary_discovery' ? 0.82 : 0.96,
        tags: ['srce', entry.domain, ...entry.tags],
        attributes: {
          domain: entry.domain,
          compressionStrategy: entry.compressionMetrics.strategyChosen,
          rawBytes: entry.compressionMetrics.rawTotalBytes,
          storedBytes: entry.compressionMetrics.srceStoredBytes,
          endianness: entry.level2Structural.endianness ?? 'unspecified',
        },
        srceEntryId: entry.entryId,
      });

      for (const conceptId of entry.level1Summary.conceptIds) {
        const cNodeId = `concept:${conceptId}`;
        if (this.nodes.has(cNodeId)) {
          await this.assertEdge({
            sourceNodeId: nodeId,
            targetNodeId: cNodeId,
            predicate: 'shares_concept',
            provenance: entry.domain === 'binary_discovery' ? 'observed' : 'verified',
            sourceSubsystem: 'srce',
            evidenceSummary: `SRCE entry "${entry.title}" binds canonical concept "${conceptId}".`,
          });
        }
      }
    }
    sourcesSynced.push('srce');

    // 3. ULER / UBDE Built-in Codecs & Reverse Engineering Lab Reports
    for (const codec of this.deps.ubde.listCodecs()) {
      const encNodeId = `encoding:${codec.formatId}`;
      await this.upsertNode({
        nodeId: encNodeId,
        kind: 'encoding',
        label: `${codec.name} (${codec.formatId})`,
        sourceSubsystem: 'uler_ubde',
        provenance: 'verified',
        confidence: 0.99,
        tags: ['uler', 'ubde', 'codec', codec.formatId],
        attributes: {
          formatId: codec.formatId,
          supportsStreaming: codec.supportsStreaming,
          supportsEncode: codec.supportsEncode,
          supportsDecode: codec.supportsDecode,
          builtIn: codec.builtIn,
        },
        srceEntryId: `srce:encoding:${codec.formatId}`,
      });
    }

    for (const report of this.deps.ubde.lab.listReports()) {
      const discNodeId = `discovery:ubde_lab:${report.reportId}`;
      const bestHyp = report.bestSupportedHypothesis;
      const verifiedRoundTrip = Boolean(bestHyp?.roundTripVerified && bestHyp?.bytePreservingMatch);
      await this.upsertNode({
        nodeId: discNodeId,
        kind: 'discovery',
        label: `UBDE Lab: ${report.sourceLabel ?? report.reportId} (${report.epistemologicalCategory})`,
        sourceSubsystem: 'ubde_lab',
        provenance: verifiedRoundTrip ? 'verified' : 'observed',
        confidence: bestHyp?.confidence ?? 0.72,
        tags: ['ubde_lab', report.epistemologicalCategory],
        attributes: {
          epistemologicalCategory: report.epistemologicalCategory,
          roundTripVerified: verifiedRoundTrip,
          sampleCount: report.sampleCount,
          bestHypothesis: bestHyp?.label ?? 'unclassified',
        },
      });

      if (bestHyp?.label) {
        const encId = this.findMatchingEncodingNodeId(bestHyp.label);
        if (encId && this.nodes.has(encId)) {
          await this.assertEdge({
            sourceNodeId: discNodeId,
            targetNodeId: encId,
            predicate: 'uses_encoding',
            provenance: verifiedRoundTrip ? 'verified' : 'observed',
            confidence: bestHyp.confidence,
            sourceSubsystem: 'ubde_lab',
            evidenceSummary: `UBDE Lab investigation "${report.sourceLabel ?? report.reportId}" matched "${bestHyp.label}".`,
          });
        }
      }
    }
    sourcesSynced.push('uler_ubde');

    // 4. UTKI (Universal Technical Knowledge Index) Entities, Specs & Relations
    const utkiEntities = this.deps.udide.knowledge.listEntities();
    for (const entity of utkiEntities) {
      const nodeId = `utki:${entity.entityId}`;
      const prov: KnowledgeProvenance =
        entity.evidenceState === 'VERIFIED'
          ? 'verified'
          : entity.evidenceState === 'CORROBORATED' ||
              entity.evidenceState === 'DOCUMENTED' ||
              entity.evidenceState === 'DISCOVERED'
            ? 'observed'
            : 'inferred';
      await this.upsertNode({
        nodeId,
        kind: entity.type === 'protocol' ? 'protocol' : entity.type === 'device' ? 'device' : 'capability',
        label: entity.name,
        sourceSubsystem: 'utki',
        provenance: prov,
        confidence: prov === 'verified' ? 0.96 : prov === 'observed' ? 0.8 : 0.65,
        tags: ['utki', entity.type, ...entity.tags],
        attributes: {
          entityType: entity.type,
          evidenceState: entity.evidenceState,
          canonicalKey: entity.canonicalKey,
        },
      });
    }

    for (const spec of this.deps.udide.knowledge.listBinarySpecs()) {
      const protoNodeId = `protocol:${spec.protocolId.toLowerCase().replace(/[^a-z0-9._-]+/g, '_')}`;
      await this.upsertNode({
        nodeId: protoNodeId,
        kind: 'protocol',
        label: `${spec.name} (OSI L${spec.osiLayer})`,
        sourceSubsystem: 'utki',
        provenance: spec.evidenceState === 'VERIFIED' ? 'verified' : 'observed',
        confidence: 0.9,
        tags: ['utki', 'binary_spec', spec.osiLayerName, spec.endianness],
        attributes: {
          osiLayer: spec.osiLayer,
          endianness: spec.endianness,
          encoding: spec.encoding,
          checksumOrIntegrity: spec.checksumOrIntegrity ?? 'none',
        },
      });

      const matchingEncoding =
        this.findMatchingEncodingNodeId(spec.encoding) ?? this.findMatchingEncodingNodeId(spec.name);
      if (matchingEncoding) {
        await this.assertEdge({
          sourceNodeId: protoNodeId,
          targetNodeId: matchingEncoding,
          predicate: 'uses_encoding',
          provenance: 'verified',
          sourceSubsystem: 'utki',
          evidenceSummary: `Protocol "${spec.name}" uses binary encoding "${matchingEncoding}".`,
        });
      }
    }
    sourcesSynced.push('utki');

    // 5. USIC Registry Systems, Capabilities, Protocols & Operations
    for (const sys of this.deps.registry.listSystems(false)) {
      const sysNodeId = `system:${sys.systemId}`;
      await this.upsertNode({
        nodeId: sysNodeId,
        kind: 'system',
        label: sys.contract.name,
        sourceSubsystem: 'registry',
        provenance: sys.connected ? 'verified' : 'observed',
        confidence: sys.connected ? 0.97 : 0.78,
        tags: ['usic', sys.contract.classification, ...(sys.contract.supportedProtocols ?? [])],
        attributes: {
          systemId: sys.systemId,
          connected: sys.connected,
          expired: sys.expired,
          healthStatus: sys.expired ? 'expired' : sys.connected ? 'connected' : 'offline',
          lastHeartbeatAt: sys.lastHeartbeatAt,
          classification: sys.contract.classification,
        },
        srceEntryId: `srce:device_capability:${sys.systemId}`,
      });

      await this.assertEdge({
        sourceNodeId: sysNodeId,
        targetNodeId: 'policy:security_engine_ural',
        predicate: 'governed_by',
        provenance: 'verified',
        sourceSubsystem: 'registry',
        evidenceSummary: `All operations on "${sys.systemId}" are governed by SecurityEngine and URAL.`,
      });

      for (const cap of sys.contract.capabilities) {
        const capNodeId = `capability:${cap.capabilityId}`;
        await this.upsertNode({
          nodeId: capNodeId,
          kind: 'capability',
          label: `${cap.name} (${cap.capabilityId})`,
          sourceSubsystem: 'registry',
          provenance: 'verified',
          confidence: 0.95,
          tags: ['capability', cap.version],
          attributes: {
            capabilityId: cap.capabilityId,
            version: cap.version,
          },
        });
        await this.assertEdge({
          sourceNodeId: sysNodeId,
          targetNodeId: capNodeId,
          predicate: 'exposes_capability',
          provenance: sys.connected ? 'verified' : 'observed',
          sourceSubsystem: 'registry',
          evidenceSummary: `System "${sys.systemId}" exposes capability "${cap.capabilityId}".`,
        });
      }

      for (const proto of sys.contract.supportedProtocols ?? []) {
        const protoKey = proto.toLowerCase().replace(/[^a-z0-9._-]+/g, '_');
        const protoNodeId = `protocol:${protoKey}`;
        await this.upsertNode({
          nodeId: protoNodeId,
          kind: 'protocol',
          label: proto,
          sourceSubsystem: 'registry',
          provenance: 'observed',
          confidence: 0.85,
          tags: ['protocol', protoKey],
          attributes: { protocolName: proto },
        });
        await this.assertEdge({
          sourceNodeId: sysNodeId,
          targetNodeId: protoNodeId,
          predicate: 'uses_protocol',
          provenance: sys.connected ? 'verified' : 'observed',
          sourceSubsystem: 'registry',
          evidenceSummary: `System "${sys.systemId}" declares protocol "${proto}".`,
        });

        const encId = this.findMatchingEncodingNodeId(proto);
        if (encId) {
          await this.assertEdge({
            sourceNodeId: protoNodeId,
            targetNodeId: encId,
            predicate: 'uses_encoding',
            provenance: 'verified',
            sourceSubsystem: 'uler_ubde',
            evidenceSummary: `Protocol "${proto}" maps to ULER encoding "${encId}".`,
          });
        }
      }
    }
    sourcesSynced.push('registry');

    // 6. Operational Memory Outcomes & Connection Playbooks
    const opRecords = this.deps.udide.operationalMemory.listOperations();
    for (const op of opRecords.slice(-100)) {
      const outcomeNodeId = `outcome:${op.recordId}`;
      const sysRef = op.deviceOrSubsystemRef
        ? op.deviceOrSubsystemRef.startsWith('system:')
          ? op.deviceOrSubsystemRef
          : `system:${op.deviceOrSubsystemRef}`
        : undefined;
      await this.upsertNode({
        nodeId: outcomeNodeId,
        kind: 'outcome',
        label: `${op.requestedOperation} (${op.outcome})`,
        sourceSubsystem: 'operational_memory',
        provenance: 'observed',
        confidence: 0.92,
        tags: ['outcome', op.outcome, op.approvedExecutionPath],
        attributes: {
          requestedOperation: op.requestedOperation,
          outcome: op.outcome,
          approvedExecutionPath: op.approvedExecutionPath,
          failureCategory: op.failureCategory ?? 'none',
        },
      });
      if (sysRef && this.nodes.has(sysRef)) {
        await this.assertEdge({
          sourceNodeId: sysRef,
          targetNodeId: outcomeNodeId,
          predicate: 'executed_outcome',
          provenance: 'observed',
          sourceSubsystem: 'operational_memory',
          evidenceSummary: op.evidenceSummary,
        });
      }
    }
    sourcesSynced.push('operational_memory');

    // 7. SAIE Adaptive Learning Snapshot & Predictions
    const saieSnap = this.deps.saie.getOverviewSnapshot();
    const saieSignalNodeId = 'learning:saie:global';
    await this.upsertNode({
      nodeId: saieSignalNodeId,
      kind: 'learning_signal',
      label: `SAIE Adaptive Intelligence (${saieSnap.liveTelemetry.feedbackRecorded} feedback records)`,
      sourceSubsystem: 'saie',
      provenance: 'observed',
      confidence: 0.88,
      tags: ['saie', 'learning', saieSnap.deviceProfile],
      attributes: {
        feedbackRecorded: saieSnap.liveTelemetry.feedbackRecorded,
        observationsIngested: saieSnap.liveTelemetry.observationsIngested,
        alertCount: saieSnap.alerts.length,
        deviceProfile: saieSnap.deviceProfile,
      },
    });
    if (saieSnap.liveTelemetry.liveSuccessRatePct !== null) {
      const globalRel = Math.max(0, Math.min(1, saieSnap.liveTelemetry.liveSuccessRatePct / 100));
      for (const sys of this.deps.registry.listSystems(false)) {
        const sysNodeId = `system:${sys.systemId}`;
        if (!this.nodes.has(sysNodeId)) continue;
        await this.assertEdge({
          sourceNodeId: sysNodeId,
          targetNodeId: saieSignalNodeId,
          predicate: 'learned_reliability',
          provenance: 'observed',
          confidence: Math.round(globalRel * 1000) / 1000,
          sourceSubsystem: 'saie',
          evidenceSummary: `SAIE live success rate ${saieSnap.liveTelemetry.liveSuccessRatePct}% across ${saieSnap.liveTelemetry.feedbackRecorded} recorded outcomes.`,
        });
      }
    }
    sourcesSynced.push('saie');

    // 8. CAB (Central Application Brain) Coordination Anchor
    const cabDecisions = this.deps.brain.listDecisions(50);
    await this.upsertNode({
      nodeId: 'system:cab',
      kind: 'system',
      label: 'Central Application Brain (CAB)',
      sourceSubsystem: 'cab',
      provenance: 'verified',
      confidence: 1.0,
      tags: ['cab', 'arbitration', 'coordination'],
      attributes: {
        recentDecisions: cabDecisions.length,
        registeredSystems: this.deps.registry.listSystems(false).length,
      },
    });
    sourcesSynced.push('cab');

    // 9. Automated Connection Intelligence Transport Facts (strict 4-state fidelity)
    if (this.connectionFactProvider) {
      const facts = this.connectionFactProvider();
      for (const fact of facts) {
        const sysNodeId = `system:${fact.systemId}`;
        if (!this.nodes.has(sysNodeId)) {
          await this.upsertNode({
            nodeId: sysNodeId,
            kind: 'system',
            label: fact.systemId,
            sourceSubsystem: 'connection_intelligence',
            provenance: fact.status === 'verified' ? 'verified' : 'observed',
            tags: ['system'],
          });
        }
        const transportNodeId = `transport:${fact.transportId}`;
        const prov: KnowledgeProvenance = fact.status === 'verified' ? 'verified' : 'observed';
        await this.upsertNode({
          nodeId: transportNodeId,
          kind: 'transport',
          label: `${fact.transportKind} (${fact.endpoint}) [${fact.status}]`,
          sourceSubsystem: 'connection_intelligence',
          provenance: prov,
          confidence: fact.status === 'verified' ? 0.99 : fact.status === 'available' ? 0.72 : 0.5,
          tags: ['transport', fact.transportKind, `state:${fact.status}`],
          attributes: {
            transportId: fact.transportId,
            transportKind: fact.transportKind,
            endpoint: fact.endpoint,
            readinessState: fact.status,
            latencyMs: fact.latencyMs ?? -1,
            protocol: fact.protocol ?? fact.transportKind,
          },
        });

        await this.assertEdge({
          sourceNodeId: sysNodeId,
          targetNodeId: transportNodeId,
          predicate: fact.status === 'verified' ? 'verified_over' : 'supports_transport',
          provenance: prov,
          sourceSubsystem: 'connection_intelligence',
          evidenceSummary: `Transport "${fact.transportId}" (${fact.transportKind}) for "${fact.systemId}" is in state "${fact.status}"${typeof fact.latencyMs === 'number' ? ` (${fact.latencyMs}ms)` : ''}.`,
        });
      }
      sourcesSynced.push('connection_intelligence');
    }

    return {
      syncedAt: new Date().toISOString(),
      nodesCount: this.nodes.size,
      edgesCount: this.edges.size,
      contradictionsCount: this.contradictions.size,
      sourcesSynced,
    };
  }

  // ---------------------------------------------------------------------------
  // Deterministic Symbolic & Rule-Based Multi-Hop Inference Engine
  // ---------------------------------------------------------------------------

  async runSymbolicInference(): Promise<SymbolicInferenceRun> {
    const t0 = performance.now();
    const rulesEvaluated = [
      'rule.cross_protocol_concept_kinship',
      'rule.transitive_protocol_encoding',
      'rule.capability_verified_transport_reachability',
      'rule.experiential_failure_degradation',
      'rule.srce_discovery_to_protocol_transfer',
    ];
    let inferredCreated = 0;
    let inferredUpdated = 0;
    const contradictionsBefore = this.contradictions.size;

    const allEdges = Array.from(this.edges.values());

    // Build adjacency indices for fast deterministic rule evaluation
    const outgoingByNode = new Map<string, KnowledgeGraphEdge[]>();
    for (const e of allEdges) {
      const list = outgoingByNode.get(e.sourceNodeId) ?? [];
      list.push(e);
      outgoingByNode.set(e.sourceNodeId, list);
    }

    // RULE 1 & RULE 5: Cross-Protocol Concept Kinship & SRCE Discovery Transfer
    // Group non-concept nodes by the canonical SRCE concepts they share
    const conceptsByEntity = new Map<string, { conceptIds: Set<string>; edgeIds: string[] }>();
    for (const e of allEdges) {
      if (e.predicate !== 'shares_concept') continue;
      const bucket = conceptsByEntity.get(e.sourceNodeId) ?? { conceptIds: new Set<string>(), edgeIds: [] };
      bucket.conceptIds.add(e.targetNodeId);
      bucket.edgeIds.push(e.edgeId);
      conceptsByEntity.set(e.sourceNodeId, bucket);
    }

    const conceptHolders = Array.from(conceptsByEntity.entries());
    for (let i = 0; i < conceptHolders.length; i++) {
      const [idA, dataA] = conceptHolders[i];
      const nodeA = this.nodes.get(idA);
      if (!nodeA) continue;
      for (let j = i + 1; j < conceptHolders.length; j++) {
        const [idB, dataB] = conceptHolders[j];
        const nodeB = this.nodes.get(idB);
        if (!nodeB) continue;

        const shared: string[] = [];
        for (const c of dataA.conceptIds) {
          if (dataB.conceptIds.has(c)) shared.push(c);
        }
        if (shared.length < 2) continue;

        const unionSize = new Set([...dataA.conceptIds, ...dataB.conceptIds]).size;
        const jaccard = unionSize > 0 ? Math.round((shared.length / unionSize) * 1000) / 1000 : 0.5;

        // Rule 5: Discovery -> Known Protocol/Encoding structural lineage
        if (nodeA.kind === 'discovery' && (nodeB.kind === 'protocol' || nodeB.kind === 'encoding')) {
          const res = await this.assertEdge({
            sourceNodeId: idA,
            targetNodeId: idB,
            predicate: 'derived_from',
            provenance: 'inferred',
            confidence: Math.min(0.95, 0.55 + jaccard * 0.4),
            sourceSubsystem: 'knowledge_graph_inference',
            advisoryOnly: true,
            inferenceRuleId: 'rule.srce_discovery_to_protocol_transfer',
            derivedFromEdgeIds: [...dataA.edgeIds.slice(0, 4), ...dataB.edgeIds.slice(0, 4)],
            evidenceSummary: `Discovery "${nodeA.label}" shares ${shared.length} canonical SRCE concepts with "${nodeB.label}" (Jaccard ${jaccard}).`,
          });
          if (res.created) inferredCreated++;
          else inferredUpdated++;
        } else if (nodeB.kind === 'discovery' && (nodeA.kind === 'protocol' || nodeA.kind === 'encoding')) {
          const res = await this.assertEdge({
            sourceNodeId: idB,
            targetNodeId: idA,
            predicate: 'derived_from',
            provenance: 'inferred',
            confidence: Math.min(0.95, 0.55 + jaccard * 0.4),
            sourceSubsystem: 'knowledge_graph_inference',
            advisoryOnly: true,
            inferenceRuleId: 'rule.srce_discovery_to_protocol_transfer',
            derivedFromEdgeIds: [...dataB.edgeIds.slice(0, 4), ...dataA.edgeIds.slice(0, 4)],
            evidenceSummary: `Discovery "${nodeB.label}" shares ${shared.length} canonical SRCE concepts with "${nodeA.label}" (Jaccard ${jaccard}).`,
          });
          if (res.created) inferredCreated++;
          else inferredUpdated++;
        } else if (
          (nodeA.kind === 'protocol' || nodeA.kind === 'encoding') &&
          (nodeB.kind === 'protocol' || nodeB.kind === 'encoding')
        ) {
          // Rule 1: Cross-protocol structural compatibility
          const res = await this.assertEdge({
            sourceNodeId: idA,
            targetNodeId: idB,
            predicate: 'compatible_with',
            provenance: 'inferred',
            confidence: Math.min(0.92, 0.5 + jaccard * 0.4),
            sourceSubsystem: 'knowledge_graph_inference',
            advisoryOnly: true,
            inferenceRuleId: 'rule.cross_protocol_concept_kinship',
            derivedFromEdgeIds: [...dataA.edgeIds.slice(0, 4), ...dataB.edgeIds.slice(0, 4)],
            evidenceSummary: `"${nodeA.label}" and "${nodeB.label}" share ${shared.length} SRCE structural concepts (${shared.slice(0, 4).join(', ')}).`,
          });
          if (res.created) inferredCreated++;
          else inferredUpdated++;
        }
      }
    }

    // RULE 2: Transitive Protocol -> Encoding Support
    // System S --uses_protocol--> P --uses_encoding--> E  ==>  S --supports_encoding--> E (inferred)
    for (const e1 of allEdges) {
      if (e1.predicate !== 'uses_protocol') continue;
      const protoOutgoing = outgoingByNode.get(e1.targetNodeId) ?? [];
      for (const e2 of protoOutgoing) {
        if (e2.predicate !== 'uses_encoding') continue;
        const res = await this.assertEdge({
          sourceNodeId: e1.sourceNodeId,
          targetNodeId: e2.targetNodeId,
          predicate: 'supports_encoding',
          provenance: 'inferred',
          confidence: Math.round(Math.min(e1.confidence, e2.confidence) * 0.92 * 1000) / 1000,
          sourceSubsystem: 'knowledge_graph_inference',
          advisoryOnly: true,
          inferenceRuleId: 'rule.transitive_protocol_encoding',
          derivedFromEdgeIds: [e1.edgeId, e2.edgeId],
          evidenceSummary: `Transitive inference: ${e1.sourceNodeId} uses protocol ${e1.targetNodeId}, which uses encoding ${e2.targetNodeId}.`,
        });
        if (res.created) inferredCreated++;
        else inferredUpdated++;
      }
    }

    // RULE 3: Capability-to-Verified-Transport Reachability (ONLY over verified_over edges!)
    // System S --exposes_capability--> K  AND  System S --verified_over (verified)--> T
    //   ==>  K --reachable_for_capability--> T (inferred, advisoryOnly: true)
    for (const [sysNodeId, outEdges] of outgoingByNode.entries()) {
      const capEdges = outEdges.filter((e) => e.predicate === 'exposes_capability');
      const verifiedTransportEdges = outEdges.filter(
        (e) => e.predicate === 'verified_over' && e.provenance === 'verified'
      );
      if (capEdges.length === 0 || verifiedTransportEdges.length === 0) continue;

      for (const capEdge of capEdges) {
        for (const trEdge of verifiedTransportEdges) {
          const res = await this.assertEdge({
            sourceNodeId: capEdge.targetNodeId,
            targetNodeId: trEdge.targetNodeId,
            predicate: 'reachable_for_capability',
            provenance: 'inferred',
            confidence: Math.round(Math.min(capEdge.confidence, trEdge.confidence) * 0.95 * 1000) / 1000,
            sourceSubsystem: 'knowledge_graph_inference',
            advisoryOnly: true,
            inferenceRuleId: 'rule.capability_verified_transport_reachability',
            derivedFromEdgeIds: [capEdge.edgeId, trEdge.edgeId],
            evidenceSummary: `Capability ${capEdge.targetNodeId} on ${sysNodeId} is advisory-reachable via live-verified transport ${trEdge.targetNodeId} (requires SecurityEngine + URAL at execution).`,
          });
          if (res.created) inferredCreated++;
          else inferredUpdated++;
        }
      }
    }

    // RULE 4: Experiential Failure-Pattern Degradation Advisory
    // If a system has >= 2 failed executed_outcome edges and failureRatio >= 0.5, infer degraded_path_advisory
    for (const [sysNodeId, outEdges] of outgoingByNode.entries()) {
      const outcomeEdges = outEdges.filter((e) => e.predicate === 'executed_outcome');
      if (outcomeEdges.length < 2) continue;
      let failures = 0;
      const failedEdgeIds: string[] = [];
      for (const oe of outcomeEdges) {
        const outcomeNode = this.nodes.get(oe.targetNodeId);
        if (outcomeNode && outcomeNode.attributes.outcome === 'failed') {
          failures++;
          failedEdgeIds.push(oe.edgeId);
        }
      }
      const failureRatio = failures / outcomeEdges.length;
      if (failures >= 2 && failureRatio >= 0.5) {
        const res = await this.assertEdge({
          sourceNodeId: sysNodeId,
          targetNodeId: 'learning:saie:global',
          predicate: 'degraded_path_advisory',
          provenance: 'inferred',
          confidence: Math.min(0.95, Math.round(failureRatio * 1000) / 1000),
          sourceSubsystem: 'knowledge_graph_inference',
          advisoryOnly: true,
          inferenceRuleId: 'rule.experiential_failure_degradation',
          derivedFromEdgeIds: failedEdgeIds.slice(0, 6),
          evidenceSummary: `Observed ${failures}/${outcomeEdges.length} failed outcomes (${Math.round(failureRatio * 100)}% failure rate) on ${sysNodeId}; recommend fallback/health check.`,
        });
        if (res.created) inferredCreated++;
        else inferredUpdated++;
      }
    }

    const durationMs = Math.round((performance.now() - t0) * 100) / 100;
    const contradictionsDetected = Math.max(0, this.contradictions.size - contradictionsBefore);
    const run: SymbolicInferenceRun = {
      runId: `kginf_${crypto.randomUUID().slice(0, 12)}`,
      executedAt: new Date().toISOString(),
      durationMs,
      rulesEvaluated,
      inferredEdgesCreated: inferredCreated,
      inferredEdgesUpdated: inferredUpdated,
      contradictionsDetected,
      summary: `Evaluated ${rulesEvaluated.length} symbolic rules in ${durationMs}ms: ${inferredCreated} inferred edges created, ${inferredUpdated} updated, ${contradictionsDetected} new contradictions.`,
    };
    this.inferenceRuns.push(run);
    if (this.inferenceRuns.length > 50) {
      this.inferenceRuns.splice(0, this.inferenceRuns.length - 50);
    }
    await this.deps.storage.set(KG_INFERENCE_RUNS_NS, run.runId, run);
    return run;
  }

  // ---------------------------------------------------------------------------
  // Multi-Hop Traversal, Semantic Search, Lossless Reconstruction & Advisory
  // ---------------------------------------------------------------------------

  queryMultiHopPaths(input: {
    fromNodeId: string;
    toNodeId: string;
    maxHops?: number;
    allowedProvenances?: KnowledgeProvenance[];
    allowedPredicates?: KnowledgeGraphEdgePredicate[];
    maxPaths?: number;
  }): KnowledgeGraphMultiHopPath[] {
    const maxHops = Math.max(1, Math.min(6, input.maxHops ?? 4));
    const maxPaths = Math.max(1, Math.min(20, input.maxPaths ?? 5));
    const provSet = input.allowedProvenances ? new Set(input.allowedProvenances) : null;
    const predSet = input.allowedPredicates ? new Set(input.allowedPredicates) : null;

    const adj = new Map<string, KnowledgeGraphEdge[]>();
    const knownEndpoints = new Set<string>(this.nodes.keys());
    for (const e of this.edges.values()) {
      knownEndpoints.add(e.sourceNodeId);
      knownEndpoints.add(e.targetNodeId);
      if (provSet && !provSet.has(e.provenance)) continue;
      if (predSet && !predSet.has(e.predicate)) continue;
      const list = adj.get(e.sourceNodeId) ?? [];
      list.push(e);
      adj.set(e.sourceNodeId, list);
    }

    if (!knownEndpoints.has(input.fromNodeId) || !knownEndpoints.has(input.toNodeId)) {
      return [];
    }

    const found: KnowledgeGraphMultiHopPath[] = [];
    const queue: Array<{
      current: string;
      nodeIds: string[];
      edgeIds: string[];
      predicates: KnowledgeGraphEdgePredicate[];
      provenances: KnowledgeProvenance[];
      minConf: number;
    }> = [
      {
        current: input.fromNodeId,
        nodeIds: [input.fromNodeId],
        edgeIds: [],
        predicates: [],
        provenances: [],
        minConf: 1.0,
      },
    ];

    while (queue.length > 0 && found.length < maxPaths) {
      const state = queue.shift()!;
      if (state.edgeIds.length >= maxHops) continue;

      const neighbors = adj.get(state.current) ?? [];
      for (const edge of neighbors) {
        if (state.nodeIds.includes(edge.targetNodeId)) continue; // Avoid cycles
        const nextNodeIds = [...state.nodeIds, edge.targetNodeId];
        const nextEdgeIds = [...state.edgeIds, edge.edgeId];
        const nextPreds = [...state.predicates, edge.predicate];
        const nextProvs = [...state.provenances, edge.provenance];
        const nextMinConf = Math.min(state.minConf, edge.confidence);

        if (edge.targetNodeId === input.toNodeId) {
          const steps = nextPreds.map(
            (pred, idx) => `${nextNodeIds[idx]} --[${pred}:${nextProvs[idx]}]--> ${nextNodeIds[idx + 1]}`
          );
          found.push({
            hopCount: nextEdgeIds.length,
            nodeIds: nextNodeIds,
            edgeIds: nextEdgeIds,
            predicates: nextPreds,
            provenances: nextProvs,
            minConfidence: Math.round(nextMinConf * 1000) / 1000,
            containsInferredHop: nextProvs.includes('inferred'),
            explanation: steps.join('  =>  '),
          });
          if (found.length >= maxPaths) break;
        } else if (nextEdgeIds.length < maxHops) {
          queue.push({
            current: edge.targetNodeId,
            nodeIds: nextNodeIds,
            edgeIds: nextEdgeIds,
            predicates: nextPreds,
            provenances: nextProvs,
            minConf: nextMinConf,
          });
        }
      }
    }

    return found.sort((a, b) => a.hopCount - b.hopCount || b.minConfidence - a.minConfidence);
  }

  querySemanticIndex(query: {
    text?: string;
    kind?: KnowledgeGraphNodeKind;
    provenance?: KnowledgeProvenance;
    tag?: string;
    limit?: number;
  }): KnowledgeGraphNode[] {
    const q = query.text?.trim().toLowerCase();
    const limit = Math.max(1, Math.min(200, query.limit ?? 50));
    const matches: KnowledgeGraphNode[] = [];

    for (const node of this.nodes.values()) {
      if (query.kind && node.kind !== query.kind) continue;
      if (query.provenance && node.provenance !== query.provenance) continue;
      if (query.tag && !node.tags.includes(query.tag)) continue;
      if (q) {
        const hay = `${node.nodeId} ${node.label} ${node.tags.join(' ')} ${Object.values(node.attributes).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) continue;
      }
      matches.push(node);
      if (matches.length >= limit) break;
    }

    return matches.sort((a, b) => PROVENANCE_RANK[b.provenance] - PROVENANCE_RANK[a.provenance] || b.confidence - a.confidence);
  }

  /**
   * Lossless Level-4 reconstruction via the shared 5-layer SRCE registry.
   * Guarantees SHA-256 bit-exact integrity of original specifications or binary samples.
   */
  reconstructLossless(srceEntryId: string): SrceReconstructionResult {
    return this.deps.srce.retrieveAtResolution(srceEntryId, 4);
  }

  /**
   * Strictly advisory intelligence summary for CAB, UECTE, and Automated Connection Intelligence.
   * NEVER grants permissions or bypasses SecurityEngine / URAL.
   */
  getAdvisoryForTarget(targetSystemId: string, capabilityId?: string): KnowledgeGraphAdvisory {
    const sysNodeId = targetSystemId.startsWith('system:') ? targetSystemId : `system:${targetSystemId}`;
    const outEdges = Array.from(this.edges.values()).filter((e) => e.sourceNodeId === sysNodeId);

    const verifiedTransports: KnowledgeGraphAdvisory['verifiedTransports'] = [];
    const supportedEncodings = new Set<string>();
    const compatibleProtocols = new Set<string>();
    const degradedWarnings: string[] = [];
    let learnedReliabilityScore: number | null = null;

    for (const e of outEdges) {
      if (e.predicate === 'verified_over' && e.provenance === 'verified') {
        const trNode = this.nodes.get(e.targetNodeId);
        if (trNode && trNode.attributes.readinessState === 'verified') {
          verifiedTransports.push({
            transportNodeId: trNode.nodeId,
            label: trNode.label,
            confidence: trNode.confidence,
            attributes: trNode.attributes,
          });
        }
      } else if (e.predicate === 'supports_encoding') {
        supportedEncodings.add(e.targetNodeId);
      } else if (e.predicate === 'uses_protocol') {
        compatibleProtocols.add(e.targetNodeId);
        // Include inferred cross-protocol siblings
        for (const sibling of this.edges.values()) {
          if (sibling.sourceNodeId === e.targetNodeId && sibling.predicate === 'compatible_with') {
            compatibleProtocols.add(sibling.targetNodeId);
          }
        }
      } else if (e.predicate === 'degraded_path_advisory') {
        degradedWarnings.push(e.evidenceSummary);
      } else if (e.predicate === 'learned_reliability') {
        learnedReliabilityScore =
          learnedReliabilityScore === null ? e.confidence : Math.min(learnedReliabilityScore, e.confidence);
      }
    }

    const openContradictions = Array.from(this.contradictions.values()).filter(
      (c) => c.subjectNodeId === sysNodeId && c.resolutionStatus === 'open_preserved'
    );

    return {
      targetSystemId,
      capabilityId,
      advisoryOnly: true,
      canBypassSecurityEngine: false,
      canBypassUral: false,
      verifiedTransports,
      supportedEncodings: Array.from(supportedEncodings),
      compatibleProtocols: Array.from(compatibleProtocols),
      degradedWarnings,
      openContradictions,
      learnedReliabilityScore,
    };
  }

  getNode(nodeId: string): KnowledgeGraphNode | undefined {
    return this.nodes.get(nodeId);
  }

  listNodes(): KnowledgeGraphNode[] {
    return Array.from(this.nodes.values());
  }

  listEdges(): KnowledgeGraphEdge[] {
    return Array.from(this.edges.values());
  }

  listContradictions(): KnowledgeContradiction[] {
    return Array.from(this.contradictions.values());
  }

  getOverview() {
    const nodesByProvenance: Record<KnowledgeProvenance, number> = {
      verified: 0,
      observed: 0,
      inferred: 0,
    };
    const nodesByKind: Record<string, number> = {};
    for (const n of this.nodes.values()) {
      nodesByProvenance[n.provenance]++;
      nodesByKind[n.kind] = (nodesByKind[n.kind] ?? 0) + 1;
    }

    const edgesByProvenance: Record<KnowledgeProvenance, number> = {
      verified: 0,
      observed: 0,
      inferred: 0,
    };
    const edgesByPredicate: Record<string, number> = {};
    for (const e of this.edges.values()) {
      edgesByProvenance[e.provenance]++;
      edgesByPredicate[e.predicate] = (edgesByPredicate[e.predicate] ?? 0) + 1;
    }

    return {
      advisoryOnly: true as const,
      canBypassSecurityEngine: false as const,
      canBypassUral: false as const,
      totalNodes: this.nodes.size,
      totalEdges: this.edges.size,
      totalContradictions: this.contradictions.size,
      openContradictions: Array.from(this.contradictions.values()).filter((c) => c.resolutionStatus === 'open_preserved').length,
      nodesByProvenance,
      nodesByKind,
      edgesByProvenance,
      edgesByPredicate,
      recentInferenceRuns: this.inferenceRuns.slice(-10).reverse(),
      recentContradictions: Array.from(this.contradictions.values()).slice(-15).reverse(),
      srceOverview: this.deps.srce.getOverview(),
    };
  }

  private buildEdgeId(
    sourceNodeId: string,
    predicate: KnowledgeGraphEdgePredicate,
    targetNodeId: string,
    qualifier?: string
  ): string {
    const hash = crypto
      .createHash('sha256')
      .update(`${sourceNodeId}|${predicate}|${targetNodeId}|${qualifier ?? ''}`)
      .digest('hex')
      .slice(0, 16);
    return `kge_${hash}`;
  }

  private findMatchingEncodingNodeId(protocolName: string): string | undefined {
    const lower = protocolName.toLowerCase();
    for (const codec of this.deps.ubde.listCodecs()) {
      if (lower.includes(codec.formatId.toLowerCase()) || codec.name.toLowerCase().includes(lower)) {
        return `encoding:${codec.formatId}`;
      }
    }
    if (lower.includes('http') || lower.includes('rest')) return 'encoding:json_utf8';
    if (lower.includes('modbus')) return 'encoding:modbus_rtu';
    if (lower.includes('cbor')) return 'encoding:cbor';
    if (lower.includes('protobuf') || lower.includes('grpc')) return 'encoding:protobuf_wire';
    if (lower.includes('msgpack') || lower.includes('messagepack')) return 'encoding:msgpack';
    if (lower.includes('asn1') || lower.includes('der') || lower.includes('ber')) return 'encoding:asn1_der';
    return undefined;
  }
}
