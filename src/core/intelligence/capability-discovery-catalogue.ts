import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';

const CATALOGUE_ENTRIES_NS = 'sosc_capability_discovery_catalogue';

// ============================================================================
// SoSC CAPABILITY DISCOVERY & SPECIALIST PROMPT CATALOGUE
// ============================================================================
// Reusable research & capability-expansion pipeline for SoSC.
// Captures externally researched prompt architectures, reverse-engineering
// workflows, and cross-disciplinary computer-science / mathematical methods,
// maps real repository overlap across SoSC's 25 src/core/* subsystems,
// scores each opportunity across 10 objective criteria, preserves reusable
// specialist prompts, and gates promotion into future implementation stages.
//
// Strict Governance Invariant:
//   - Catalogue entries and specialist prompts are strictly research/advisory.
//   - No catalogue entry can grant permissions or bypass SecurityEngine / URAL.
// ============================================================================

export type CapabilityFamily =
  | 'autonomous_intelligence'
  | 'multi_agent_intelligence'
  | 'knowledge_intelligence'
  | 'learning_intelligence'
  | 'search_intelligence'
  | 'binary_intelligence'
  | 'protocol_intelligence'
  | 'network_intelligence'
  | 'resource_intelligence'
  | 'security_intelligence'
  | 'memory_intelligence'
  | 'verification_intelligence';

export type DiscoveryClass = 'new_capability' | 'enhances_existing' | 'cross_domain_synthesis';

export type OverlapImplementationStatus =
  | 'not_implemented'
  | 'contract_only'
  | 'partially_implemented'
  | 'implemented_enhanceable';

export type PriorityTier = 'P0_immediate' | 'P1_high' | 'P2_medium' | 'P3_exploratory';

export type CatalogueLifecycleStatus =
  | 'catalogued'
  | 'approved_for_implementation'
  | 'in_progress'
  | 'verified'
  | 'deferred';

export type PromptPatternTechnique =
  | 'ReAct'
  | 'FewShot'
  | 'MultiAgent'
  | 'AdversarialVerification'
  | 'StructuredContext'
  | 'EvidenceDisciplined';

export interface CapabilityScorecard {
  /** 1..10 each */
  intelligenceImprovement: number;
  practicalUsefulness: number;
  interoperability: number;
  autonomy: number;
  reliability: number;
  performance: number;
  resourceEfficiency: number;
  security: number;
  /** 10 = low complexity / easy to ship cleanly; 1 = extreme complexity */
  implementationEase: number;
  architecturalCompatibility: number;
}

export interface SpecialistPromptBlueprint {
  promptId: string;
  techniques: PromptPatternTechnique[];
  systemInstructions: string;
  strictConstraints: string[];
  expectedOutputSchema: string;
}

export interface CapabilityDiscoveryEntry {
  entryId: string;
  title: string;
  capabilityFamily: CapabilityFamily;
  discoveryClass: DiscoveryClass;
  source: {
    originName: string;
    referenceUrls: string[];
    license: string;
    limitations: string;
  };
  problemSolved: string;
  mathematicalAndCsFoundation: string;
  synergyCombinations: string[];
  existingSoSCOverlap: {
    overlappingSubsystems: string[];
    currentStatus: OverlapImplementationStatus;
    gapSummary: string;
    targetIntegrationPoints: string[];
  };
  implementationRequirements: {
    operationMode: 'independent' | 'integrated_required';
    computeRequirements: string;
    hardwareRequirements: string;
    authorityGuard: 'security_engine_ural_required';
    sandboxRequired: boolean;
  };
  scores: CapabilityScorecard;
  compositeScore: number; // Weighted 0..100
  priorityTier: PriorityTier;
  reusableSpecialistPrompt: SpecialistPromptBlueprint;
  verificationAndBenchmarking: {
    objectiveMetrics: string[];
    benchmarkBaseline: string;
    requiredTests: string[];
    hardwareValidationRequired: boolean;
  };
  lifecycleStatus: CatalogueLifecycleStatus;
  reviewerNote?: string;
  createdAt: string;
  updatedAt: string;
}

export function computeWeightedCompositeScore(s: CapabilityScorecard): number {
  const clamp = (v: number) => Math.max(1, Math.min(10, Number.isFinite(v) ? v : 5));
  const weighted =
    clamp(s.intelligenceImprovement) * 0.14 +
    clamp(s.practicalUsefulness) * 0.14 +
    clamp(s.interoperability) * 0.10 +
    clamp(s.autonomy) * 0.09 +
    clamp(s.reliability) * 0.11 +
    clamp(s.performance) * 0.08 +
    clamp(s.resourceEfficiency) * 0.07 +
    clamp(s.security) * 0.11 +
    clamp(s.implementationEase) * 0.06 +
    clamp(s.architecturalCompatibility) * 0.10;
  return Math.round(weighted * 100) / 10; // 0..100 scale
}

export function derivePriorityTier(compositeScore: number): PriorityTier {
  if (compositeScore >= 85) return 'P0_immediate';
  if (compositeScore >= 78) return 'P1_high';
  if (compositeScore >= 70) return 'P2_medium';
  return 'P3_exploratory';
}

type SeedInput = Omit<
  CapabilityDiscoveryEntry,
  'compositeScore' | 'priorityTier' | 'lifecycleStatus' | 'createdAt' | 'updatedAt'
> & {
  defaultLifecycleStatus?: CatalogueLifecycleStatus;
  defaultReviewerNote?: string;
};

const CURATED_RESEARCH_SEEDS: SeedInput[] = [
  {
    entryId: 'capdisc.agentic_ghidra_context_re',
    title: 'Context-Engineered Behavior-Hashing Binary Reverse-Engineering Loop',
    capabilityFamily: 'binary_intelligence',
    discoveryClass: 'cross_domain_synthesis',
    source: {
      originName: 'bethington/ghidra-mcp + ai-boost/awesome-prompts',
      referenceUrls: [
        'https://github.com/bethington/ghidra-mcp/blob/dev/docs/prompts/README.md',
        'https://github.com/ai-boost/awesome-prompts',
      ],
      license: 'Open-source GitHub repositories (verify individual prompt/plugin license before copying verbatim text; methodologies adapted cleanly)',
      limitations: 'Full P-code decompilation requires optional external Ghidra headless runtime; behavior-hash annotation transfer works natively on UBDE structural signatures.',
    },
    problemSolved:
      'Unknown binary formats and firmware updates lose analyst/automated structural annotations when offsets shift across versions.',
    mathematicalAndCsFoundation:
      'Structural behavior hashing (control/field-role invariant signatures rather than raw byte offsets) + ReAct bounded tool loops + structured context compression.',
    synergyCombinations: [
      'Combines Ghidra-MCP behavior-hash portability with SRCE Level-1/2 concept fingerprints and Unified Knowledge Graph discovery lineage.',
      'Combines awesome-prompts adversarial verification constraints with UBDE 5-Stage Reverse Engineering Lab A-E epistemological grading.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/ubde/reverse-engineering-lab.ts', 'src/core/ubde/srce-registry.ts', 'src/core/intelligence/knowledge-graph.ts'],
      currentStatus: 'implemented_enhanceable',
      gapSummary: 'UBDE Lab classifies samples per run and links SRCE concepts, but lacks version-invariant behavior-hash annotation transfer and batched structured RE context packs.',
      targetIntegrationPoints: ['platform.ubde.lab', 'platform.srce', 'platform.knowledgeGraph'],
    },
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Lightweight CPU (pure TypeScript hashing + bounded batch analysis); optional Docker/Ghidra bridge only for native binary disassembly.',
      hardwareRequirements: 'None for wire-protocol & packet analysis; host/container storage for firmware dumps.',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: true,
    },
    scores: {
      intelligenceImprovement: 9,
      practicalUsefulness: 9,
      interoperability: 9,
      autonomy: 8,
      reliability: 9,
      performance: 8,
      resourceEfficiency: 8,
      security: 9,
      implementationEase: 8,
      architecturalCompatibility: 10,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.binary_re_evidence_loop',
      techniques: ['ReAct', 'StructuredContext', 'EvidenceDisciplined', 'AdversarialVerification'],
      systemInstructions:
        'Act as an evidence-disciplined binary protocol & structural reverse-engineering analyst for SoSC. Inspect raw samples in batches, derive offset-invariant field roles (magic, length, counter, checksum, payload), compute behavior hashes for cross-version matching, and propose competing hypotheses graded A-E.',
      strictConstraints: [
        'NEVER claim decoding certainty without byte-preserving round-trip verification.',
        'Preserve competing hypotheses when sample count is insufficient to resolve endianness or signedness.',
        'Distinguish compressed data from encrypted data using multi-metric entropy + avalanche tests.',
        'Never emit live device write commands; output strictly sandbox-validated hypotheses.',
      ],
      expectedOutputSchema: '{ epistemologicalCategory: "A"|"B"|"C"|"D"|"E", behaviorHash: string, fieldCandidates: Field[], competingHypotheses: Hypothesis[], nextMinimalExperiments: string[] }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Cross-version annotation match recall (%)', 'Round-trip byte fidelity (%)', 'Median batch analysis latency (ms)'],
      benchmarkBaseline: 'Current UBDE Lab single-version classification without behavior-hash transfer.',
      requiredTests: ['Cross-version shifted-offset frame matching test', 'Adversarial ambiguous-frame A-E classification test', 'Sandbox isolation & zero-live-write audit'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.angluin_lstar_protocol_fsm',
    title: 'Active Automata Learning (Angluin L* / Mealy Machines) for Stateful Protocol Discovery',
    capabilityFamily: 'protocol_intelligence',
    discoveryClass: 'new_capability',
    source: {
      originName: 'Dana Angluin (1987) L* Algorithm; LearnLib / StateLearner Protocol Reverse Engineering',
      referenceUrls: ['https://learnlib.de/', 'https://arxiv.org/search/?query=angluin+L*+protocol+state+machine'],
      license: 'Academic algorithm (public domain mathematics); clean-room TypeScript implementation',
      limitations: 'Requires resettable sandbox or authorized test endpoint; query complexity scales with state count × input alphabet size.',
    },
    problemSolved:
      'Static packet inspection decodes individual frames but misses hidden stateful handshakes, undocumented error states, and vendor-specific state-machine quirks.',
    mathematicalAndCsFoundation:
      'Active exact learning of deterministic Mealy machines via Observation Tables (closed + consistent), Membership Queries, and Conformance/Equivalence Oracles (W-method / Wp-method).',
    synergyCombinations: [
      'Feeds inferred Mealy state machines into UTKI BinaryProtocolSpec.stateMachine and Unified Knowledge Graph.',
      'Powers Stateful Protocol-Aware Differential Fuzzing (Stage 4) to reach deep protocol states unreachable by stateless fuzzers.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/intelligence/lstar-mealy-learner.ts', 'src/core/upf/', 'src/core/ubde/', 'src/core/udide/types.ts (ProtocolStateTransition)'],
      currentStatus: 'implemented_enhanceable',
      gapSummary: 'ActiveAutomataLearner implements clean-room Angluin L* for deterministic Mealy machines with Rivest-Schapire counterexample processing, W-method conformance testing, nondeterminism detection, UTKI ProtocolStateTransition export, destructive-symbol blocking, and mid-learning SecurityEngine revocation abort. Sandbox-verified against deterministic reference SULs; live hardware endpoint validation remains pending.',
      targetIntegrationPoints: ['platform.automataLearner', 'platform.ubde.lab', 'platform.upf', 'platform.udide.knowledge', 'platform.knowledgeGraph'],
    },
    defaultLifecycleStatus: 'verified',
    defaultReviewerNote: 'Sandbox-verified via ActiveAutomataLearner against deterministic 5-, 6-, and 12-state reference SULs (exact isomorphism, budget fail-safe, nondeterminism detection, and SecurityEngine revocation abort); live hardware validation remains pending.',
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Low CPU/RAM in TypeScript for alphabets <= 32 symbols and <= 64 states; bounded query budget required.',
      hardwareRequirements: 'Sandboxed simulator or explicitly authorized loopback/LAN device.',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: true,
    },
    scores: {
      intelligenceImprovement: 10,
      practicalUsefulness: 9,
      interoperability: 10,
      autonomy: 9,
      reliability: 8,
      performance: 7,
      resourceEfficiency: 7,
      security: 9,
      implementationEase: 6,
      architecturalCompatibility: 9,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.protocol_fsm_lstar',
      techniques: ['ReAct', 'EvidenceDisciplined', 'AdversarialVerification'],
      systemInstructions:
        'Design a minimal, safe input alphabet and reset strategy to learn a black-box protocol Mealy machine using Angluin L*. Identify state-splitting counterexamples, compare inferred transitions against RFC/vendor specs, and flag undocumented or insecure state transitions.',
      strictConstraints: [
        'Operate strictly inside authorized sandbox or loopback SUL with hard query & timeout caps.',
        'Never issue destructive, factory-reset, or firmware-flash symbols during active learning.',
        'Label all inferred states with provenance="inferred" until verified by conformance oracle.',
      ],
      expectedOutputSchema: '{ alphabet: string[], states: State[], transitions: Transition[], counterexamplesFound: number, rfcDeviations: string[] }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Exact Mealy machine isomorphism score (%) on synthetic TCP/Modbus/auth FSMs', 'Queries-to-convergence', 'Undocumented state detection rate'],
      benchmarkBaseline: 'Static frame-only inspection (0% multi-step state machine recovery).',
      requiredTests: ['Exact recovery of 5-state and 12-state reference Mealy machines', 'Query-budget exhaustion fail-safe test', 'SecurityEngine revocation abort mid-learning test'],
      hardwareValidationRequired: true,
    },
  },
  {
    entryId: 'capdisc.fiedler_spectral_partition_prediction',
    title: 'Spectral Graph Partition Prediction (Fiedler Algebraic Connectivity λ₂)',
    capabilityFamily: 'network_intelligence',
    discoveryClass: 'new_capability',
    source: {
      originName: 'Miroslav Fiedler (1973) Algebraic Connectivity of Graphs; Spectral Mesh Partitioning',
      referenceUrls: ['https://en.wikipedia.org/wiki/Algebraic_connectivity'],
      license: 'Public-domain graph theory mathematics',
      limitations: 'Meaningful for topologies with >= 3 nodes; dense eigensolvers scale O(n³) so power/Lanczos iteration should be used above ~150 nodes.',
    },
    problemSolved:
      'Reactive failover only reacts AFTER a link drops; multi-device meshes need proactive early warning when link degradation pushes the topology toward a network split.',
    mathematicalAndCsFoundation:
      'Weighted Graph Laplacian L = D - W; second-smallest eigenvalue λ₂ (Fiedler value) quantifies global connectivity margin; Fiedler eigenvector signs identify the exact minimum-cut bridge links and impending sub-clusters.',
    synergyCombinations: [
      'Couples directly with TopologyRelationshipGraph weights (measured latency/reliability) and AutomatedConnectionIntelligenceEngine to pre-warm backup sessions before a split.',
      'Triggers HybridCoordinator / DTN store-and-forward preparation proactively when λ₂ drops below safety threshold.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/coordination/topology-graph.ts', 'src/core/coordination/connection-intelligence.ts', 'src/core/coordination/path-selector.ts'],
      currentStatus: 'not_implemented',
      gapSummary: 'TopologyRelationshipGraph enumerates paths and invalidates failed edges, but does not compute spectral algebraic connectivity or predict impending partitions.',
      targetIntegrationPoints: ['platform.topology', 'platform.connectionIntelligence', 'platform.hybrid'],
    },
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Sub-millisecond in pure TypeScript (Jacobi/Lanczos eigenvalue solver for n <= 200 nodes).',
      hardwareRequirements: 'None (operates on live measured topology edge weights).',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: false,
    },
    scores: {
      intelligenceImprovement: 9,
      practicalUsefulness: 9,
      interoperability: 8,
      autonomy: 9,
      reliability: 10,
      performance: 9,
      resourceEfficiency: 9,
      security: 8,
      implementationEase: 9,
      architecturalCompatibility: 10,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.spectral_topology_guard',
      techniques: ['StructuredContext', 'EvidenceDisciplined'],
      systemInstructions:
        'Analyze SoSC weighted topology snapshots using Graph Laplacian algebraic connectivity (Fiedler λ₂) and Fiedler vector partitioning. Identify single-point-of-failure bridge links, forecast impending partitions, and recommend pre-emptive backup transport verification.',
      strictConstraints: [
        'Use only verified or live-measured edge weights; never treat advertised-only links as redundant paths.',
        'Pre-emptive backup verification must still pass SecurityEngine authorization and URAL leases.',
      ],
      expectedOutputSchema: '{ fiedlerValue: number, partitionRisk: "low"|"elevated"|"imminent", criticalBridgeEdges: string[], predictedClusters: string[][], recommendedPreWarmTransports: string[] }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Lead time before partition (ms/ticks)', 'Bridge-edge identification accuracy (%)', 'Laplacian compute latency (ms) for 10/50/150 nodes'],
      benchmarkBaseline: 'Reactive failover in AutomatedConnectionIntelligenceEngine (0ms lead time).',
      requiredTests: ['Exact λ₂ validation on path, ring, barbell, and disconnected graphs', 'Simulated progressive bridge degradation triggering proactive backup verification'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.conformal_prediction_uncertainty',
    title: 'Split & Online Conformal Prediction for Calibrated Transport & Resource Bounds',
    capabilityFamily: 'learning_intelligence',
    discoveryClass: 'enhances_existing',
    source: {
      originName: 'Vovk, Gammerman & Shafer — Algorithmic Learning in a Random World (Conformal Prediction)',
      referenceUrls: ['https://en.wikipedia.org/wiki/Conformal_prediction'],
      license: 'Public-domain statistical learning theory',
      limitations: 'Standard split conformal assumes exchangeability; non-stationary networks require Adaptive Conformal Inference (ACI) sliding-window quantile updates.',
    },
    problemSolved:
      'Point estimates (e.g., "avg latency 12ms" or "0.85 reliability") hide tail risk and distribution shift, causing SLA misses and brittle routing thresholds.',
    mathematicalAndCsFoundation:
      'Distribution-free finite-sample coverage guarantee P(Y_{n+1} ∈ C_α(X_{n+1})) >= 1 - α via empirical (1-α)(1+1/n) quantile of calibration nonconformity scores, extended with Adaptive Conformal Inference (ACI) under drift.',
    synergyCombinations: [
      'Wraps SAIE online logistic/latency predictors to give AdaptivePathSelector guaranteed 90%/95% upper-bound latency intervals.',
      'Feeds KnowledgeGraph reliability nodes with mathematically calibrated confidence bounds instead of heuristic constants.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/saie/engine.ts', 'src/core/saie/models.ts', 'src/core/coordination/path-selector.ts'],
      currentStatus: 'implemented_enhanceable',
      gapSummary: 'SAIE computes point probabilities and P50/P95 latency summaries, but lacks finite-sample conformal prediction sets and drift-adaptive coverage control.',
      targetIntegrationPoints: ['platform.saie', 'platform.pathSelector', 'platform.connectionIntelligence'],
    },
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'O(W log W) with sliding calibration window W <= 500 (< 0.2ms per update in TypeScript).',
      hardwareRequirements: 'None.',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: false,
    },
    scores: {
      intelligenceImprovement: 9,
      practicalUsefulness: 9,
      interoperability: 8,
      autonomy: 8,
      reliability: 10,
      performance: 9,
      resourceEfficiency: 10,
      security: 8,
      implementationEase: 9,
      architecturalCompatibility: 10,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.conformal_calibration',
      techniques: ['StructuredContext', 'EvidenceDisciplined'],
      systemInstructions:
        'Wrap SoSC point predictions (latency, failure risk, lease contention) in distribution-free conformal prediction intervals at target coverage 1-α. Monitor empirical coverage drift and apply Adaptive Conformal Inference (ACI) step adjustments without altering security boundaries.',
      strictConstraints: [
        'Report empirical coverage vs nominal coverage honestly; flag under-coverage when sample size < 20.',
        'Advisory output only — never override SecurityEngine or URAL lease decisions.',
      ],
      expectedOutputSchema: '{ nominalCoverage: number, empiricalCoverage: number, predictionInterval: [number, number], driftAlert: boolean }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Empirical coverage error |cov - (1-α)| on shifted latency traces', 'Interval sharpness (width)', 'Per-prediction overhead (< 0.5ms)'],
      benchmarkBaseline: 'Unwrapped SAIE point latency/risk predictions.',
      requiredTests: ['Finite-sample coverage verification across normal, heavy-tailed, and regime-shift streams', 'Sub-millisecond latency overhead benchmark'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.causal_rca_pearl_granger',
    title: 'Causal Root-Cause Analysis (Structural Causal DAGs + Granger Temporal Precedence)',
    capabilityFamily: 'knowledge_intelligence',
    discoveryClass: 'cross_domain_synthesis',
    source: {
      originName: 'Judea Pearl Structural Causal Models (do-calculus) + Clive Granger Temporal Causality',
      referenceUrls: ['https://arxiv.org/search/?query=causal+root+cause+analysis+distributed+systems'],
      license: 'Public-domain causal inference & econometrics theory',
      limitations: 'Unobserved confounders can bias purely observational graphs; counterfactual interventions must be validated against real topology & event traces.',
    },
    problemSolved:
      'When a cascading failure hits multiple devices, correlation-based alerts fire simultaneously everywhere, obscuring the true originating fault.',
    mathematicalAndCsFoundation:
      'Directed Acyclic Causal Graphs (SCMs) constructed from live Topology + EventBus + OperationalMemory traces, paired with lag-window Granger precedence scoring and backdoor confounder control.',
    synergyCombinations: [
      'Extends UnifiedExperientialKnowledgeGraph symbolic inference from associative/transitive edges to causal root-cause attribution.',
      'Guides AutomatedConnectionIntelligenceEngine recovery away from shared upstream bottlenecks rather than futilely failing over to another link on the same broken switch/gateway.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/intelligence/knowledge-graph.ts', 'src/core/brain/event-bus.ts', 'src/core/udide/operational-memory.ts', 'src/core/saie/engine.ts'],
      currentStatus: 'partially_implemented',
      gapSummary: 'KnowledgeGraph infers degradation advisories from failure counts, but cannot distinguish downstream symptom systems from shared upstream root causes.',
      targetIntegrationPoints: ['platform.knowledgeGraph', 'platform.eventBus', 'platform.connectionIntelligence'],
    },
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Lightweight pure TypeScript DAG traversal + bounded time-window lag regression (< 5ms per incident).',
      hardwareRequirements: 'None (operates on timestamped telemetry & topology snapshots).',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: false,
    },
    scores: {
      intelligenceImprovement: 10,
      practicalUsefulness: 9,
      interoperability: 8,
      autonomy: 9,
      reliability: 9,
      performance: 8,
      resourceEfficiency: 8,
      security: 8,
      implementationEase: 7,
      architecturalCompatibility: 9,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.causal_rca',
      techniques: ['ReAct', 'StructuredContext', 'EvidenceDisciplined', 'AdversarialVerification'],
      systemInstructions:
        'Perform causal root-cause analysis on a SoSC incident using topology dependency edges, EventBus timestamps, and OperationalMemory failure sequences. Separate root triggers from downstream symptoms, check for common confounders, and rank counterfactual remediation hypotheses.',
      strictConstraints: [
        'Explicitly separate correlation from causal evidence and state unobserved confounder caveats.',
        'Record causal hypotheses with provenance="inferred" until verified by live remediation outcome.',
      ],
      expectedOutputSchema: '{ rankedRootCauses: Array<{ nodeId: string, causalScore: number, temporalLeadMs: number, confoundingCaveats: string[] }>, downstreamSymptoms: string[], remediationPlan: string[] }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Top-1 and Top-3 root-cause identification accuracy (%) on multi-hop fault-injection cascades', 'False-blame reduction vs correlation alerts (%)'],
      benchmarkBaseline: 'Current per-node failure-count degradation rule in KnowledgeGraph.',
      requiredTests: ['Simulated 3-tier cascading outage isolating shared gateway root cause', 'Confounder-resilience test where two siblings fail from one upstream parent'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.ucan_macaroons_attenuable_authority',
    title: 'Attenuable Offline Capability Delegation (UCAN / Macaroons Caveat Chains)',
    capabilityFamily: 'security_intelligence',
    discoveryClass: 'new_capability',
    source: {
      originName: 'UCAN Specification (Fission/IETF drafts) + Google Research Macaroons (Birgisson et al., NDSS 2014)',
      referenceUrls: ['https://ucan.xyz/', 'https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/'],
      license: 'Open specifications (Apache-2.0 / CC-BY); pure Ed25519/HMAC implementation',
      limitations: 'Offline delegation requires short TTLs plus revocation propagation (DACP ARR) upon reconnection to bound revocation windows.',
    },
    problemSolved:
      'In intermittent/offline multi-hop deployments, a relay or edge device needs strictly narrowed, time-bounded sub-authority without round-tripping to a central authority for every operation.',
    mathematicalAndCsFoundation:
      'Chained Ed25519 signatures (UCAN) or chained HMAC caveats (Macaroons) enforcing monotonic attenuation: child_scopes ⊆ parent_scopes, child_expiry <= parent_expiry, verified offline in O(depth).',
    synergyCombinations: [
      'Unifies SDIM Ed25519 identities, SecurityEngine grants, DACP revocation interrupts, and MultiHopPitStopCoordinator for offline-capable yet strictly attenuated multi-hop execution.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/security/engine.ts', 'src/core/sdim/engine.ts', 'src/core/dacp/protocol.ts', 'src/core/coordination/multihop-coordinator.ts'],
      currentStatus: 'not_implemented',
      gapSummary: 'SecurityEngine evaluates centralized grants and DACP propagates revocations, but SoSC does not yet issue offline-verifiable, monotonically attenuable delegation chains.',
      targetIntegrationPoints: ['platform.security', 'platform.sdim', 'platform.dacp', 'platform.multiHop'],
    },
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Native Node.js crypto Ed25519 (< 0.4ms verify per chain hop).',
      hardwareRequirements: 'None (optional Secure Element signing when hardware present).',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: false,
    },
    scores: {
      intelligenceImprovement: 7,
      practicalUsefulness: 10,
      interoperability: 9,
      autonomy: 9,
      reliability: 9,
      performance: 9,
      resourceEfficiency: 9,
      security: 10,
      implementationEase: 7,
      architecturalCompatibility: 9,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.attenuable_capability_audit',
      techniques: ['AdversarialVerification', 'StructuredContext', 'EvidenceDisciplined'],
      systemInstructions:
        'Audit a delegated capability chain (UCAN/Macaroon caveats) for strict monotonic attenuation across scopes, targets, resource keys, time bounds, and revocation checkpoints. Reject any chain exhibiting privilege escalation, expired parent links, or missing cryptographic proof.',
      strictConstraints: [
        'Enforce fail-closed verification: any invalid signature, widened scope, or revoked ancestor invalidates the entire chain immediately.',
        'Never permit delegation chains to bypass URAL exclusive resource leases.',
      ],
      expectedOutputSchema: '{ valid: boolean, effectiveScopes: string[], effectiveExpiresAt: string, attenuationViolations: string[], revokedAncestors: string[] }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['100% rejection of scope-escalation/expiry-extension/tampered-caveat attacks', 'Offline chain verification latency (ms) at depth 1/3/5'],
      benchmarkBaseline: 'Online-only SecurityEngine.authorize() checks.',
      requiredTests: ['3-hop valid offline attenuation test', 'Privilege-widening rejection test', 'Mid-chain DACP/SecurityEngine revocation invalidation test'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.mdl_netzob_binary_grammar',
    title: 'Minimum Description Length (MDL) & Field-Clustering Binary Grammar Inference',
    capabilityFamily: 'binary_intelligence',
    discoveryClass: 'enhances_existing',
    source: {
      originName: 'Rissanen Minimum Description Length (MDL) Principle + Netzob Protocol Reverse Engineering',
      referenceUrls: ['https://github.com/netzob/netzob', 'https://en.wikipedia.org/wiki/Minimum_description_length'],
      license: 'Public-domain information theory; Netzob is GPLv3 (do NOT copy GPL code—clean-room MDL & clustering math in TypeScript)',
      limitations: 'Requires multiple varied message samples (typically >= 5–10 frames) to separate constant delimiters from variable payloads reliably.',
    },
    problemSolved:
      'Heuristic field segmentation can over-split noisy bytes or under-split composite structures without an objective mathematical criterion for choosing the simplest accurate schema.',
    mathematicalAndCsFoundation:
      'Objective model selection minimizing total bit cost MDL(M, D) = L(M) + L(D | M), combined with sequence alignment (Needleman-Wunsch) and unsupervised byte-role clustering.',
    synergyCombinations: [
      'Direct mathematical upgrade for UBDE Structural Intelligence & SRCE adaptive compression strategy selection.',
      'Generates candidate binary schemas that auto-register into ULER/SRCE with lossless Level-4 raw evidence retention.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/ubde/mdl-grammar-inference.ts', 'src/core/ubde/structural-intelligence.ts', 'src/core/ubde/srce-registry.ts', 'src/core/ubde/math-analyzer.ts'],
      currentStatus: 'implemented_enhanceable',
      gapSummary: 'MdlBinaryGrammarInferenceEngine scores competing field segmentations via Rissanen MDL(M,D) = L(M) + L(D|M) with Needleman-Wunsch alignment, byte-role clustering, overfitting penalties, and SHA-256 verified lossless residual reconstruction.',
      targetIntegrationPoints: ['platform.mdlGrammar', 'platform.ubde.lab', 'platform.srce'],
    },
    defaultLifecycleStatus: 'verified',
    defaultReviewerNote: 'Implemented and verified via MdlBinaryGrammarInferenceEngine (TLV/Modbus/custom corpora, overfitting penalty, and 100% SHA-256 lossless reconstruction).',
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Pure TypeScript; O(N·L²) bounded alignment for L <= 512 bytes (< 20ms per corpus).',
      hardwareRequirements: 'None.',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: true,
    },
    scores: {
      intelligenceImprovement: 9,
      practicalUsefulness: 8,
      interoperability: 9,
      autonomy: 8,
      reliability: 9,
      performance: 8,
      resourceEfficiency: 9,
      security: 8,
      implementationEase: 8,
      architecturalCompatibility: 10,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.mdl_binary_grammar',
      techniques: ['StructuredContext', 'EvidenceDisciplined'],
      systemInstructions:
        'Given a corpus of aligned unknown binary frames, evaluate competing field-boundary segmentations using Minimum Description Length L(M) + L(D|M). Select the parsimonious schema that minimizes total bit cost while retaining 100% lossless residual reconstruction.',
      strictConstraints: [
        'Never discard raw residuals; verify SHA-256 bit-exact reconstruction.',
        'Report model bit cost L(M) and residual bit cost L(D|M) separately.',
      ],
      expectedOutputSchema: '{ selectedGrammar: FieldRule[], modelBits: number, residualBits: number, totalMdlBits: number, compressionGainPct: number }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Boundary F1-score vs ground-truth TLV/Modbus/Protobuf frames', 'Total MDL bit reduction (%) vs raw corpus'],
      benchmarkBaseline: 'Current UBDE constant/changing byte mask segmentation.',
      requiredTests: ['Ground-truth boundary recovery on synthetic TLV, Modbus RTU, and custom telemetry corpora', 'Over-fitting penalty verification'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.crdt_hlc_partition_state',
    title: 'CRDTs + Hybrid Logical Clocks (HLC) for Partition-Tolerant Coordination State',
    capabilityFamily: 'memory_intelligence',
    discoveryClass: 'enhances_existing',
    source: {
      originName: 'Shapiro et al. CRDTs (INRIA) + Kulkarni et al. Hybrid Logical Clocks (OPODIS 2014)',
      referenceUrls: ['https://en.wikipedia.org/wiki/Conflict-free_replicated_data_type'],
      license: 'Public-domain distributed systems algorithms',
      limitations: 'CRDTs guarantee strong eventual convergence, NOT mutual exclusion—exclusive hardware locks still require URAL arbitration or epoch fencing.',
    },
    problemSolved:
      'Wall-clock skew across heterogeneous devices breaks naive last-write-wins merges during offline reconciliation and causes lost updates in distributed tuple/knowledge synchronization.',
    mathematicalAndCsFoundation:
      'Join-semilattice state-based CRDTs (OR-Set, LWW-Element-Set, PN-Counter) satisfying commutativity, associativity, and idempotency, ordered by Hybrid Logical Clocks (physical time + logical counter + nodeId tie-break).',
    synergyCombinations: [
      'Upgrades HybridCoordinator offline mutation reconciliation, UDCA Tuple Space, and Unified Knowledge Graph cross-node sync without losing concurrent observations or contradictions.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/hybrid/crdt-hlc-engine.ts', 'src/core/hybrid/coordinator.ts', 'src/core/udca/distributed-extensions.ts', 'src/core/intelligence/knowledge-graph.ts'],
      currentStatus: 'implemented_enhanceable',
      gapSummary: 'CrdtHlcConvergenceEngine provides Kulkarni HLC causal timestamps, join-semilattice HLC-LWW-Map, OR-Set, and PN-Counter with algebraic commutativity/associativity/idempotency proofs, conflict preservation, and URAL escalation for exclusive hardware locks.',
      targetIntegrationPoints: ['platform.crdtHlc', 'platform.hybrid', 'platform.distributedExtensions', 'platform.knowledgeGraph'],
    },
    defaultLifecycleStatus: 'verified',
    defaultReviewerNote: 'Implemented and verified via CrdtHlcConvergenceEngine (lattice law proofs, +/-5min clock-skew split-brain convergence, and URAL exclusive lock escalation).',
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Negligible CPU/RAM in pure TypeScript (< 0.1ms per merge).',
      hardwareRequirements: 'None (explicitly tolerates uncalibrated device clocks).',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: false,
    },
    scores: {
      intelligenceImprovement: 8,
      practicalUsefulness: 9,
      interoperability: 9,
      autonomy: 9,
      reliability: 10,
      performance: 9,
      resourceEfficiency: 9,
      security: 8,
      implementationEase: 8,
      architecturalCompatibility: 9,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.crdt_hlc_reconcile',
      techniques: ['StructuredContext', 'AdversarialVerification'],
      systemInstructions:
        'Design and verify join-semilattice CRDT merge semantics with Hybrid Logical Clocks for offline SoSC state synchronization. Prove commutativity, associativity, and idempotency while routing exclusive hardware conflicts to URAL arbitration.',
      strictConstraints: [
        'Never use eventual CRDT merges to grant exclusive hardware access; exclusive locks remain URAL-enforced.',
        'Preserve conflicting KnowledgeGraph assertions as explicit contradictions instead of silently dropping updates.',
      ],
      expectedOutputSchema: '{ crdtType: string, hlcTimestamp: string, mergeProofChecks: { commutative: boolean, associative: boolean, idempotent: boolean }, conflictsEscalatedToUral: number }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['100% convergence under randomized out-of-order/duplicated partition replay', 'Merge latency (µs)', 'Zero lost updates under 5-node split-brain simulation'],
      benchmarkBaseline: 'Current sequential mutation queue replay in HybridCoordinator.',
      requiredTests: ['Property-based commutativity/associativity/idempotency tests', 'Simulated clock-skew (+/- 5min) 3-node partition merge test'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.csp_smt_resource_scheduling',
    title: 'Constraint Satisfaction (CSP / Weighted MaxSAT) Multi-Device Schedule Optimizer',
    capabilityFamily: 'resource_intelligence',
    discoveryClass: 'new_capability',
    source: {
      originName: 'Constraint Programming / Weighted MaxSAT Multi-Agent Scheduling (MIT / Academic CS)',
      referenceUrls: ['https://en.wikipedia.org/wiki/Constraint_satisfaction_problem'],
      license: 'Public-domain algorithms (pure TypeScript backtracking + arc consistency AC-3 / branch-and-bound)',
      limitations: 'NP-hard in general; must enforce strict solver wall-clock deadlines and gracefully fall back to greedy priority scheduling on timeout.',
    },
    problemSolved:
      'Greedy first-come or priority-only lease allocation can cause deadlocks, starvation, or suboptimal multi-device workflow ordering when tasks have simultaneous resource/deadline/dependency constraints.',
    mathematicalAndCsFoundation:
      'Finite-domain Constraint Satisfaction Problem (CSP) with AC-3 arc consistency + branch-and-bound objective optimization (minimize makespan + contention while respecting hard exclusivity & security constraints).',
    synergyCombinations: [
      'Acts as an advisory global schedule planner feeding URAL ResourceArbitrator and UECTE adaptive execution plans.',
      'Re-solves displaced schedules automatically when CRDT convergence or failover changes available capacity.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/coordination/csp-scheduler.ts', 'src/core/udca/arbitrator.ts', 'src/core/umade/uecte.ts', 'src/core/coordination/path-selector.ts'],
      currentStatus: 'implemented_enhanceable',
      gapSummary: 'CspResourceScheduleOptimizer implements finite-domain CSP with AC-3 bound propagation, circular-dependency & minimal UNSAT core extraction, Weighted MaxSAT soft-clause branch-and-bound optimization, and strict wall-clock timeout fallback.',
      targetIntegrationPoints: ['platform.cspScheduler', 'platform.arbitrator', 'platform.uecte', 'platform.brain'],
    },
    defaultLifecycleStatus: 'verified',
    defaultReviewerNote: 'Implemented and verified via CspResourceScheduleOptimizer (circular-dependency UNSAT core, optimal exclusive-port packing vs FIFO, Weighted MaxSAT soft clauses, and timeout fallback).',
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Bounded pure TypeScript CSP solver (timeout <= 50ms for <= 40 concurrent tasks).',
      hardwareRequirements: 'None.',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: false,
    },
    scores: {
      intelligenceImprovement: 9,
      practicalUsefulness: 8,
      interoperability: 8,
      autonomy: 9,
      reliability: 9,
      performance: 8,
      resourceEfficiency: 10,
      security: 8,
      implementationEase: 7,
      architecturalCompatibility: 9,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.csp_resource_planner',
      techniques: ['StructuredContext', 'EvidenceDisciplined'],
      systemInstructions:
        'Formulate multi-device coordination workflows as a finite-domain Constraint Satisfaction Problem (hard constraints: exclusivity, permissions, dependencies, deadlines; soft objective: latency & energy efficiency). Return a conflict-free schedule or an explicit UNSAT minimal conflict explanation.',
      strictConstraints: [
        'Enforce hard solver time budget; never block CAB execution path indefinitely.',
        'Every scheduled task still acquires real URAL leases and SecurityEngine authorization at execution time.',
      ],
      expectedOutputSchema: '{ satisfiable: boolean, schedule: Assignment[], unsatCore?: string[], makespanMs?: number, solverDurationMs: number }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Deadlock/conflict reduction vs greedy FIFO (%)', 'Makespan improvement (%)', 'Solver P95 latency (< 25ms)'],
      benchmarkBaseline: 'Greedy per-request URAL lease ordering.',
      requiredTests: ['Circular dependency UNSAT core detection', 'Multi-device exclusive-port contention optimal packing benchmark', 'Timeout fallback safety test'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.adversarial_redteam_verification',
    title: 'Adversarial Red-Team Prompt, Spec & Authority Verification Harness',
    capabilityFamily: 'verification_intelligence',
    discoveryClass: 'enhances_existing',
    source: {
      originName: 'ai-boost/awesome-prompts + hardness1020/awesome-prompt-skill (MIT) + shauryagangrade/awesome-ai-prompts (MIT)',
      referenceUrls: [
        'https://github.com/ai-boost/awesome-prompts',
        'https://github.com/hardness1020/awesome-prompt-skill',
        'https://github.com/shauryagangrade/awesome-ai-prompts',
      ],
      license: 'MIT License (awesome-prompt-skill & awesome-ai-prompts)',
      limitations: 'Red-team test suites only cover modeled attack classes; must be paired with continuous regression and Stage 4 sandboxed differential fuzzing.',
    },
    problemSolved:
      'Single-pass reviews and cooperative prompts suffer from confirmation bias, missing prompt-injection vectors, SSRF edge cases, provenance downgrades, and silent authority leaks.',
    mathematicalAndCsFoundation:
      'Adversarial counterexample search + structured red-team/blue-team dialectic + differential invariant assertions.',
    synergyCombinations: [
      'Enhances CollaborativeIntelligenceEngine council mode, UDIDE SecuritySanitizer, and Stage 4 SandboxedFuzzingHarness with repeatable adversarial evaluation benchmarks.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/intelligence/adversarial-redteam-harness.ts', 'src/core/intelligence/orchestrator.ts', 'src/core/udide/security-sanitizer.ts', 'src/core/intelligence/future-stage-contracts.ts'],
      currentStatus: 'implemented_enhanceable',
      gapSummary: 'AdversarialRedTeamHarness provides a repeatable adversarial verification gate testing prompt-injection, SSRF/metadata evasion, SecurityEngine/URAL escalation & revocation, KnowledgeGraph provenance downgrade protection, and UBDE malformed framing.',
      targetIntegrationPoints: ['platform.redTeamHarness', 'platform.intelligence', 'platform.udide', 'platform.knowledgeGraph'],
    },
    defaultLifecycleStatus: 'verified',
    defaultReviewerNote: 'Implemented and verified via AdversarialRedTeamHarness (prompt-injection, SSRF, authority escalation/revocation, provenance protection, malformed binary bounds, and seeded-defect detection).',
    implementationRequirements: {
      operationMode: 'independent',
      computeRequirements: 'Lightweight TypeScript test/verification runner.',
      hardwareRequirements: 'None.',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: true,
    },
    scores: {
      intelligenceImprovement: 8,
      practicalUsefulness: 9,
      interoperability: 8,
      autonomy: 7,
      reliability: 10,
      performance: 9,
      resourceEfficiency: 9,
      security: 10,
      implementationEase: 9,
      architecturalCompatibility: 10,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.adversarial_verifier',
      techniques: ['AdversarialVerification', 'FewShot', 'EvidenceDisciplined'],
      systemInstructions:
        'Act as an independent adversarial reviewer for SoSC. Actively attempt to break the proposed protocol parser, permission flow, or knowledge assertion by constructing counterexamples: malformed framing, privilege escalation, SSRF redirects, provenance downgrade attempts, and stale-lease races.',
      strictConstraints: [
        'Produce concrete, reproducible counterexample inputs rather than vague warnings.',
        'Verify every claimed safeguard against actual code paths and test assertions.',
      ],
      expectedOutputSchema: '{ attackVectorsTested: number, counterexamplesFound: Finding[], invariantsVerified: string[], residualRiskSummary: string }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Counterexample catch rate on seeded defect corpus (%)', 'False-positive rate (%)', 'Prompt-injection block rate (%)'],
      benchmarkBaseline: 'Cooperative single-pass review.',
      requiredTests: ['Seeded vulnerability detection benchmark', 'Prompt-injection & SSRF bypass regression suite'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.multi_agent_specialist_handoff',
    title: 'Typed Multi-Agent Specialist Delegation, Context Compression & Consensus Handoff',
    capabilityFamily: 'multi_agent_intelligence',
    discoveryClass: 'enhances_existing',
    source: {
      originName: 'ai-boost/awesome-prompts (Multi-Agent & Context Engineering) + Google Cloud Prompt Design Strategies',
      referenceUrls: [
        'https://github.com/ai-boost/awesome-prompts',
        'https://docs.cloud.google.com/gemini/platform/models/prompts/prompt-design-strategies',
      ],
      license: 'Open documentation & community prompt engineering patterns',
      limitations: 'Multi-role deliberation increases latency/cost if unbounded; requires strict token/round budgets and SRCE Level-1/2 context packing.',
    },
    problemSolved:
      'Monolithic reasoning prompts overload context windows and blur distinct concerns (discovery vs binary analysis vs security audit vs transport planning).',
    mathematicalAndCsFoundation:
      'Role-factored DAG orchestration with bounded context compression (SRCE Level-1/2 views) and calibrated consensus / contradiction-preserving aggregation.',
    synergyCombinations: [
      'Uses SRCE Level-1 compact summaries as context packs for specialist roles in CollaborativeIntelligenceEngine and GeneralIntelligenceLayer, preserving contradictions into KnowledgeGraph.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/intelligence/orchestrator.ts', 'src/core/intelligence/general-intelligence.ts', 'src/core/ubde/srce-registry.ts'],
      currentStatus: 'implemented_enhanceable',
      gapSummary: 'CollaborativeIntelligenceEngine supports multi-model council rounds, but does not yet feed SRCE multi-resolution context packs or typed specialist handoff schemas.',
      targetIntegrationPoints: ['platform.intelligence', 'platform.generalIntelligence', 'platform.srce', 'platform.knowledgeGraph'],
    },
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Minimal local orchestration overhead; respects existing CollaborativeIntelligence budget caps.',
      hardwareRequirements: 'None.',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: false,
    },
    scores: {
      intelligenceImprovement: 9,
      practicalUsefulness: 8,
      interoperability: 8,
      autonomy: 8,
      reliability: 9,
      performance: 8,
      resourceEfficiency: 9,
      security: 9,
      implementationEase: 8,
      architecturalCompatibility: 10,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.multi_agent_handoff',
      techniques: ['MultiAgent', 'StructuredContext', 'EvidenceDisciplined'],
      systemInstructions:
        'Coordinate specialist SoSC roles (Discovery Analyst, Binary Decoder, Transport Planner, Security Auditor) via compact SRCE Level-1/2 context handoffs. Synthesize consensus strictly from evidence-backed outputs and preserve any unresolved disagreement as an explicit contradiction.',
      strictConstraints: [
        'Enforce strict per-role token and round budgets.',
        'Security Auditor role has veto power over any proposed external action; never bypass SecurityEngine or URAL.',
      ],
      expectedOutputSchema: '{ roleOutputs: Record<string, unknown>, consensusFindings: string[], preservedContradictions: string[], contextBytesSavedPct: number }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['Context payload reduction via SRCE Level-1/2 handoffs (%)', 'Contradiction preservation accuracy (%)', 'Task accuracy vs monolithic prompt'],
      benchmarkBaseline: 'Uncompressed monolithic council prompts.',
      requiredTests: ['Deterministic specialist handoff schema validation', 'Contradiction preservation & budget-cap enforcement test'],
      hardwareValidationRequired: false,
    },
  },
  {
    entryId: 'capdisc.stateful_lstar_differential_fuzzer',
    title: 'Stateful FSM-Guided Differential Protocol Fuzzer (L* × Stage 4 Mutation Harness)',
    capabilityFamily: 'verification_intelligence',
    discoveryClass: 'cross_domain_synthesis',
    source: {
      originName: 'Cross-domain synthesis: Angluin L* StateLearner + Stage 4 Sandboxed Mutation & Differential Fuzzing',
      referenceUrls: ['https://learnlib.de/', 'https://github.com/netzob/netzob'],
      license: 'Clean-room TypeScript architecture',
      limitations: 'Strictly sandboxed; must never target unauthorized external hosts or safety-critical production hardware.',
    },
    problemSolved:
      'Stateless random fuzzers fail to penetrate authenticated/multi-step protocol states, leaving parser crashes and codec round-trip asymmetries hidden behind handshake prefixes.',
    mathematicalAndCsFoundation:
      'State-machine prefix navigation (from L* Mealy graph) + structure-aware mutation operators (bit-flip, length-boundary, endian-swap, CRC-recompute) + differential oracle comparing independent codec implementations.',
    synergyCombinations: [
      'Directly realizes the Stage 4 SandboxedFuzzingHarness contract while leveraging L* state prefixes and UBDE codec plugins to harden all 15+ binary codecs automatically.',
    ],
    existingSoSCOverlap: {
      overlappingSubsystems: ['src/core/intelligence/future-stage-contracts.ts', 'src/core/ubde/engine.ts', 'src/core/ubde/codecs.ts'],
      currentStatus: 'contract_only',
      gapSummary: 'Stage 4 SandboxedFuzzingHarness contract is cleanly defined, awaiting approved Stage 4 implementation.',
      targetIntegrationPoints: ['platform.ubde', 'platform.knowledgeGraph', 'Stage 4 SandboxedFuzzingHarness'],
    },
    implementationRequirements: {
      operationMode: 'integrated_required',
      computeRequirements: 'Bounded CPU budget (e.g. 500–2000 iterations in <= 2000ms wall clock, allowExternalNetwork: false).',
      hardwareRequirements: 'None (strictly in-process/sandboxed).',
      authorityGuard: 'security_engine_ural_required',
      sandboxRequired: true,
    },
    scores: {
      intelligenceImprovement: 9,
      practicalUsefulness: 9,
      interoperability: 9,
      autonomy: 8,
      reliability: 10,
      performance: 8,
      resourceEfficiency: 8,
      security: 10,
      implementationEase: 7,
      architecturalCompatibility: 9,
    },
    reusableSpecialistPrompt: {
      promptId: 'prompt.sosc.stateful_diff_fuzz',
      techniques: ['ReAct', 'AdversarialVerification', 'EvidenceDisciplined'],
      systemInstructions:
        'Generate structure-aware differential fuzzing campaigns against SoSC binary codecs and sandboxed protocol state machines. Use valid handshake prefixes to reach deep states, apply length/endian/checksum mutations, and minimize any crash or encode/decode divergence to a reproducible regression vector.',
      strictConstraints: [
        'allowExternalNetwork MUST remain false; execute strictly inside sandbox with hard iteration, byte, and memory ceilings.',
        'Every unique divergence must be minimized and exported as a deterministic unit test case.',
      ],
      expectedOutputSchema: '{ iterationsExecuted: number, statesReached: number, uniqueDivergences: Array<{ minimizedHex: string, divergenceKind: string }> }',
    },
    verificationAndBenchmarking: {
      objectiveMetrics: ['State coverage vs stateless fuzzer (%)', 'Unique parser edge-cases discovered & minimized', 'Throughput (executions/sec) under strict memory cap'],
      benchmarkBaseline: 'Static unit test vectors + stateless random byte fuzzing.',
      requiredTests: ['Hard network-isolation & budget-ceiling enforcement test', 'Seeded codec bug discovery & minimization test'],
      hardwareValidationRequired: false,
    },
  },
];

export class CapabilityDiscoveryCatalogue {
  private readonly storage: StorageAdapter;
  private readonly entries = new Map<string, CapabilityDiscoveryEntry>();

  constructor(storage: StorageAdapter) {
    this.storage = storage;
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<CapabilityDiscoveryEntry>(CATALOGUE_ENTRIES_NS);
    this.entries.clear();
    for (const item of saved) {
      if (item?.entryId) {
        this.entries.set(item.entryId, item);
      }
    }

    // Seed curated research entries idempotently without overwriting operator lifecycle changes
    const now = new Date().toISOString();
    for (const seed of CURATED_RESEARCH_SEEDS) {
      const { defaultLifecycleStatus, defaultReviewerNote, ...seedFields } = seed;
      const existing = this.entries.get(seed.entryId);
      if (existing) {
        // Refresh verified status if entry was previously untouched at 'catalogued'
        if (defaultLifecycleStatus && existing.lifecycleStatus === 'catalogued' && !existing.reviewerNote) {
          const promoted: CapabilityDiscoveryEntry = {
            ...existing,
            existingSoSCOverlap: seedFields.existingSoSCOverlap,
            lifecycleStatus: defaultLifecycleStatus,
            reviewerNote: defaultReviewerNote,
            updatedAt: now,
          };
          this.entries.set(promoted.entryId, promoted);
          await this.storage.set(CATALOGUE_ENTRIES_NS, promoted.entryId, promoted);
        }
        continue;
      }
      const compositeScore = computeWeightedCompositeScore(seedFields.scores);
      const entry: CapabilityDiscoveryEntry = {
        ...seedFields,
        compositeScore,
        priorityTier: derivePriorityTier(compositeScore),
        lifecycleStatus: defaultLifecycleStatus ?? 'catalogued',
        reviewerNote: defaultReviewerNote,
        createdAt: now,
        updatedAt: now,
      };
      this.entries.set(entry.entryId, entry);
      await this.storage.set(CATALOGUE_ENTRIES_NS, entry.entryId, entry);
    }
  }

  async registerEntry(
    input: Omit<CapabilityDiscoveryEntry, 'entryId' | 'compositeScore' | 'priorityTier' | 'lifecycleStatus' | 'createdAt' | 'updatedAt'> & {
      entryId?: string;
    }
  ): Promise<CapabilityDiscoveryEntry> {
    const title = input.title.trim();
    if (!title) {
      throw new Error('CapabilityDiscoveryEntry requires a non-empty title.');
    }
    const now = new Date().toISOString();
    const entryId =
      input.entryId?.trim() ||
      `capdisc.${crypto
        .createHash('sha256')
        .update(`${input.capabilityFamily}|${title}`)
        .digest('hex')
        .slice(0, 12)}`;

    const compositeScore = computeWeightedCompositeScore(input.scores);
    const existing = this.entries.get(entryId);
    const entry: CapabilityDiscoveryEntry = {
      ...input,
      entryId,
      title,
      compositeScore,
      priorityTier: derivePriorityTier(compositeScore),
      lifecycleStatus: existing?.lifecycleStatus ?? 'catalogued',
      reviewerNote: existing?.reviewerNote,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };

    this.entries.set(entryId, entry);
    await this.storage.set(CATALOGUE_ENTRIES_NS, entryId, entry);
    return entry;
  }

  async updateLifecycleStatus(
    entryId: string,
    lifecycleStatus: CatalogueLifecycleStatus,
    reviewerNote?: string
  ): Promise<CapabilityDiscoveryEntry> {
    const existing = this.entries.get(entryId);
    if (!existing) {
      throw new Error(`Unknown capability discovery entry "${entryId}".`);
    }
    const updated: CapabilityDiscoveryEntry = {
      ...existing,
      lifecycleStatus,
      reviewerNote: reviewerNote?.trim() || existing.reviewerNote,
      updatedAt: new Date().toISOString(),
    };
    this.entries.set(entryId, updated);
    await this.storage.set(CATALOGUE_ENTRIES_NS, entryId, updated);
    return updated;
  }

  getEntry(entryId: string): CapabilityDiscoveryEntry | undefined {
    return this.entries.get(entryId);
  }

  getSpecialistPrompt(entryId: string): SpecialistPromptBlueprint | undefined {
    return this.entries.get(entryId)?.reusableSpecialistPrompt;
  }

  listEntries(filters?: {
    capabilityFamily?: CapabilityFamily;
    discoveryClass?: DiscoveryClass;
    priorityTier?: PriorityTier;
    lifecycleStatus?: CatalogueLifecycleStatus;
    text?: string;
  }): CapabilityDiscoveryEntry[] {
    const q = filters?.text?.trim().toLowerCase();
    return Array.from(this.entries.values())
      .filter((e) => {
        if (filters?.capabilityFamily && e.capabilityFamily !== filters.capabilityFamily) return false;
        if (filters?.discoveryClass && e.discoveryClass !== filters.discoveryClass) return false;
        if (filters?.priorityTier && e.priorityTier !== filters.priorityTier) return false;
        if (filters?.lifecycleStatus && e.lifecycleStatus !== filters.lifecycleStatus) return false;
        if (q) {
          const hay = `${e.entryId} ${e.title} ${e.problemSolved} ${e.mathematicalAndCsFoundation} ${e.source.originName}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => b.compositeScore - a.compositeScore || a.entryId.localeCompare(b.entryId));
  }

  getOverview() {
    const all = this.listEntries();
    const byFamily: Record<string, number> = {};
    const byClass: Record<DiscoveryClass, number> = {
      new_capability: 0,
      enhances_existing: 0,
      cross_domain_synthesis: 0,
    };
    const byPriority: Record<PriorityTier, number> = {
      P0_immediate: 0,
      P1_high: 0,
      P2_medium: 0,
      P3_exploratory: 0,
    };
    const byLifecycleStatus: Record<CatalogueLifecycleStatus, number> = {
      catalogued: 0,
      approved_for_implementation: 0,
      in_progress: 0,
      verified: 0,
      deferred: 0,
    };

    for (const e of all) {
      byFamily[e.capabilityFamily] = (byFamily[e.capabilityFamily] ?? 0) + 1;
      byClass[e.discoveryClass]++;
      byPriority[e.priorityTier]++;
      byLifecycleStatus[e.lifecycleStatus] = (byLifecycleStatus[e.lifecycleStatus] ?? 0) + 1;
    }

    return {
      advisoryResearchPipelineOnly: true as const,
      canBypassSecurityEngine: false as const,
      canBypassUral: false as const,
      totalEntries: all.length,
      verifiedCount: byLifecycleStatus.verified,
      byFamily,
      byClass,
      byPriority,
      byLifecycleStatus,
      topPriorities: all.slice(0, 8).map((e) => ({
        entryId: e.entryId,
        title: e.title,
        capabilityFamily: e.capabilityFamily,
        discoveryClass: e.discoveryClass,
        compositeScore: e.compositeScore,
        priorityTier: e.priorityTier,
        currentStatus: e.existingSoSCOverlap.currentStatus,
        lifecycleStatus: e.lifecycleStatus,
      })),
    };
  }

  /**
   * Generates the structured Sections A-G Capability Expansion Report programmatically.
   */
  exportExpansionReport() {
    const ranked = this.listEntries();
    return {
      generatedAt: new Date().toISOString(),
      advisoryOnly: true as const,
      sectionA_allDiscoveredCapabilities: ranked.map((e) => ({
        entryId: e.entryId,
        title: e.title,
        family: e.capabilityFamily,
        compositeScore: e.compositeScore,
        priorityTier: e.priorityTier,
        source: e.source.originName,
      })),
      sectionB_existingCapabilitiesToEnhance: ranked
        .filter((e) => e.discoveryClass === 'enhances_existing')
        .map((e) => ({
          entryId: e.entryId,
          title: e.title,
          overlappingSubsystems: e.existingSoSCOverlap.overlappingSubsystems,
          gapSummary: e.existingSoSCOverlap.gapSummary,
        })),
      sectionC_newAndCrossDomainCapabilities: ranked
        .filter((e) => e.discoveryClass === 'new_capability' || e.discoveryClass === 'cross_domain_synthesis')
        .map((e) => ({
          entryId: e.entryId,
          title: e.title,
          discoveryClass: e.discoveryClass,
          foundation: e.mathematicalAndCsFoundation,
          synergies: e.synergyCombinations,
        })),
      sectionD_reusableSpecialistPrompts: ranked.map((e) => ({
        entryId: e.entryId,
        title: e.title,
        prompt: e.reusableSpecialistPrompt,
      })),
      sectionE_architecturalIntegrationMap: ranked.map((e) => ({
        entryId: e.entryId,
        targetIntegrationPoints: e.existingSoSCOverlap.targetIntegrationPoints,
        authorityGuard: e.implementationRequirements.authorityGuard,
        sandboxRequired: e.implementationRequirements.sandboxRequired,
      })),
      sectionF_benchmarkingAndVerificationCriteria: ranked.map((e) => ({
        entryId: e.entryId,
        verification: e.verificationAndBenchmarking,
      })),
      sectionG_implementationRoadmap: {
        wave1_immediate_P0: ranked.filter((e) => e.priorityTier === 'P0_immediate').map((e) => e.entryId),
        wave2_high_P1: ranked.filter((e) => e.priorityTier === 'P1_high').map((e) => e.entryId),
        wave3_medium_P2: ranked.filter((e) => e.priorityTier === 'P2_medium').map((e) => e.entryId),
        wave4_exploratory_P3: ranked.filter((e) => e.priorityTier === 'P3_exploratory').map((e) => e.entryId),
      },
    };
  }
}
