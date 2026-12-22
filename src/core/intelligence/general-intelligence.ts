import crypto from 'node:crypto';
import type { CentralApplicationBrain } from '../brain/central-brain.js';
import type { UniversalDeviceCapabilityRegistry } from '../discovery/udcr.js';
import type { ExecutableActionsEngine } from '../eac/engine.js';
import type { OperationalIntelligenceCoordinator } from '../operations/index.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import type { StorageAdapter } from '../storage/storage.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { PeerFederationManager } from '../udca/federation.js';
import type { UniversalNodeIdentityManager } from '../udca/identity.js';
import type { UniversalDeviceDiscoveryEngine } from '../udide/orchestrator.js';
import type { CollaborativeIntelligenceEngine } from './orchestrator.js';
import {
  DecisionAlternativeOption,
  DecisionRecommendationRecord,
  DomainObservationAdapter,
  EnvironmentUnderstandingSnapshot,
  EpistemicOrigin,
  HypothesisExplanation,
  HypothesisRecord,
  INTELLIGENCE_CYCLE_STAGES,
  IntelligenceCycleSession,
  IntelligenceCycleStage,
  ObservationRecord,
  ObservationSourceKind,
  PendingApprovalSummary,
  ReevaluationReport,
  ReflectionLessonRecord,
} from './general-intelligence-types.js';

const GIL_OBSERVATIONS_NS = 'sosc_gil_observations';
const GIL_HYPOTHESES_NS = 'sosc_gil_hypotheses';
const GIL_RECOMMENDATIONS_NS = 'sosc_gil_recommendations';
const GIL_LESSONS_NS = 'sosc_gil_lessons';
const GIL_CYCLES_NS = 'sosc_gil_cycles';

const MAX_RECORDS = 400;

function clampConfidence(val: number): number {
  if (!Number.isFinite(val)) return 0.5;
  return Math.max(0, Math.min(1, Math.round(val * 1000) / 1000));
}

function normalizeText(val: string): string {
  return val.trim().toLowerCase().replace(/\s+/g, ' ');
}

function isDirectEpistemicOrigin(origin: EpistemicOrigin): boolean {
  return origin === 'physically_observed' || origin === 'directly_observed' || origin === 'verified';
}

export interface GeneralIntelligenceLayerDeps {
  storage: StorageAdapter;
  brain: CentralApplicationBrain;
  registry: CapabilityRegistry;
  udcr: UniversalDeviceCapabilityRegistry;
  arbitrator: ResourceArbitrator;
  federation: PeerFederationManager;
  security: SecurityEngine;
  sdim: SdimSecurityKernel;
  saie: AdaptiveIntelligenceEngine;
  nodeIdentity: UniversalNodeIdentityManager;
  udide: UniversalDeviceDiscoveryEngine;
  collaborative: CollaborativeIntelligenceEngine;
  operations?: OperationalIntelligenceCoordinator;
  eac?: ExecutableActionsEngine;
}

/**
 * SoSC General Intelligence Layer (GIL)
 *
 * Domain-independent intelligence substrate emerging across existing SoSC components:
 *   Observe -> Understand -> Hypothesise -> Verify -> Reason -> Recommend -> Coordinate -> Evaluate -> Learn
 *
 * Architectural Guarantees:
 * 1. Never replaces CAB, URAL, UOIC, UECL, UDIDE, SAIE, SDIM, or SecurityEngine.
 * 2. Strict epistemic separation between directly observed facts, inferred hypotheses,
 *    simulated inputs, and explicitly verified findings.
 * 3. Strict authority separation: intelligence NEVER grants permission or auto-executes.
 * 4. Fully functional in read-only / zero-execution environments and interruptible at any stage.
 * 5. Domain-independent: new domains plug in via DomainObservationAdapter without rewriting GIL.
 */
export class GeneralIntelligenceLayer {
  private readonly deps: GeneralIntelligenceLayerDeps;
  private readonly observations = new Map<string, ObservationRecord>();
  private readonly hypotheses = new Map<string, HypothesisRecord>();
  private readonly recommendations = new Map<string, DecisionRecommendationRecord>();
  private readonly lessons = new Map<string, ReflectionLessonRecord>();
  private readonly cycles = new Map<string, IntelligenceCycleSession>();
  private readonly domainAdapters = new Map<string, DomainObservationAdapter>();

  constructor(deps: GeneralIntelligenceLayerDeps) {
    this.deps = deps;
    this.registerBuiltinDomainAdapters();
  }

  async hydrate(): Promise<void> {
    const [obs, hyps, recs, lessons, cycles] = await Promise.all([
      this.deps.storage.list<ObservationRecord>(GIL_OBSERVATIONS_NS),
      this.deps.storage.list<HypothesisRecord>(GIL_HYPOTHESES_NS),
      this.deps.storage.list<DecisionRecommendationRecord>(GIL_RECOMMENDATIONS_NS),
      this.deps.storage.list<ReflectionLessonRecord>(GIL_LESSONS_NS),
      this.deps.storage.list<IntelligenceCycleSession>(GIL_CYCLES_NS),
    ]);

    this.observations.clear();
    for (const o of obs) if (o?.observationId) this.observations.set(o.observationId, o);

    this.hypotheses.clear();
    for (const h of hyps) if (h?.hypothesisId) this.hypotheses.set(h.hypothesisId, h);

    this.recommendations.clear();
    for (const r of recs) if (r?.recommendationId) this.recommendations.set(r.recommendationId, r);

    this.lessons.clear();
    for (const l of lessons) if (l?.lessonId) this.lessons.set(l.lessonId, l);

    this.cycles.clear();
    for (const c of cycles) if (c?.cycleId) this.cycles.set(c.cycleId, c);
  }

  // ---------------------------------------------------------------------------
  // Modular Domain Adapter Registration (Domain-Independence)
  // ---------------------------------------------------------------------------
  registerDomainAdapter(adapter: DomainObservationAdapter): void {
    this.domainAdapters.set(adapter.adapterId, adapter);
  }

  listDomainAdapters(): Array<{
    adapterId: string;
    displayName: string;
    domain: string;
    description: string;
  }> {
    return Array.from(this.domainAdapters.values()).map((a) => ({
      adapterId: a.adapterId,
      displayName: a.displayName,
      domain: a.domain,
      description: a.description,
    }));
  }

  private registerBuiltinDomainAdapters(): void {
    this.registerDomainAdapter({
      adapterId: 'adapter.sosc.systems_and_capabilities',
      displayName: 'SoSC Registered Systems & Capabilities',
      domain: 'software_systems',
      description: 'Observes live registered systems, connector health, and verified USIC capabilities.',
      collectObservations: async () => {
        const systems = this.deps.registry.listSystems(false);
        const ttl = new Date(Date.now() + 30 * 60_000).toISOString();
        return systems.map((s) => {
          const healthStatus = s.expired ? 'expired' : s.connected ? 'healthy' : 'offline';
          return {
            subjectRef: s.systemId,
            attributeKey: 'system_connectivity_state',
            statement: `System "${s.contract.name}" (${s.systemId}) is ${s.connected ? 'connected' : 'disconnected'} with status "${healthStatus}" and ${s.contract.capabilities.length} declared capability(ies).`,
            structuredValue: {
              connected: s.connected,
              expired: s.expired,
              health: healthStatus,
              capabilityCount: s.contract.capabilities.length,
            },
          epistemicOrigin: 'directly_observed',
          confidence: 0.95,
          scope: `system:${s.systemId}`,
          validUntilIso: ttl,
        };
      });
      },
    });

    this.registerDomainAdapter({
      adapterId: 'adapter.sosc.udcr_devices',
      displayName: 'UDCR Discovered Hardware & Devices',
      domain: 'hardware_devices',
      description: 'Observes UDCR device records, distinguishing physical presence from declared-only metadata.',
      collectObservations: async () => {
        const devices = this.deps.udcr.listDevices();
        const ttl = new Date(Date.now() + 30 * 60_000).toISOString();
        return devices.map((d) => {
          const physical =
            d.highestVerifiedStage === 'connected' ||
            d.highestVerifiedStage === 'permitted' ||
            d.highestVerifiedStage === 'operational';
          return {
            subjectRef: d.deviceId,
            attributeKey: 'device_lifecycle_stage',
            statement: `Device "${d.displayName}" (${d.manufacturer} ${d.model}) is at verification stage "${d.highestVerifiedStage}" across ${d.availableInterfaces.length} interface(s).`,
            structuredValue: {
              highestVerifiedStage: d.highestVerifiedStage,
              manufacturer: d.manufacturer,
              model: d.model,
              interfaces: d.availableInterfaces,
            },
            epistemicOrigin: physical ? 'physically_observed' : 'directly_observed',
            confidence: physical ? 0.95 : 0.75,
            scope: `device:${d.deviceId}`,
            validUntilIso: ttl,
          };
        });
      },
    });

    this.registerDomainAdapter({
      adapterId: 'adapter.sosc.ural_resources',
      displayName: 'URAL Resource Arbitration & Contention',
      domain: 'resource_coordination',
      description: 'Observes live URAL active leases, wait queues, and fenced resources.',
      collectObservations: async () => {
        const leases = this.deps.arbitrator.listLeases(false);
        const queue = this.deps.arbitrator.listWaitQueue(false);
        const ttl = new Date(Date.now() + 10 * 60_000).toISOString();
        return [
          {
            subjectRef: this.deps.nodeIdentity.getNodeId(),
            attributeKey: 'ural_arbitration_state',
            statement: `URAL currently manages ${leases.length} active lease(s) and ${queue.length} queued waiter(s).`,
            structuredValue: {
              activeLeaseCount: leases.length,
              waitingQueueCount: queue.length,
            },
            epistemicOrigin: 'directly_observed',
            confidence: 0.98,
            scope: 'node:local',
            validUntilIso: ttl,
          },
        ];
      },
    });

    this.registerDomainAdapter({
      adapterId: 'adapter.sosc.security_authority',
      displayName: 'SDIM & Security Authority Posture',
      domain: 'security_governance',
      description: 'Observes current SDIM lifecycle state and SecurityEngine grant posture (read-only).',
      collectObservations: async () => {
        const lifecycle = this.deps.sdim.getLifecycleState();
        const attestation = this.deps.sdim.getAttestation();
        const grants = this.deps.security.listGrants().filter((g) => g.status === 'active' && !g.revokedAt);
        const ttl = new Date(Date.now() + 10 * 60_000).toISOString();
        return [
          {
            subjectRef: this.deps.nodeIdentity.getNodeId(),
            attributeKey: 'sdim_authority_posture',
            statement: `SDIM identity is "${lifecycle}" (assurance: ${attestation.assuranceTier}, hardwareBacked: ${attestation.hardwareBacked}) with ${grants.length} active SecurityEngine grant(s).`,
            structuredValue: {
              lifecycle,
              assuranceTier: attestation.assuranceTier,
              hardwareBacked: attestation.hardwareBacked,
              activeGrantCount: grants.length,
            },
            epistemicOrigin: 'directly_observed',
            confidence: 0.99,
            scope: 'security:local_node',
            validUntilIso: ttl,
          },
        ];
      },
    });
  }

  // ---------------------------------------------------------------------------
  // Stage 1: OBSERVE — Contextualised, Provenance-Backed Observations
  // ---------------------------------------------------------------------------
  async recordObservation(input: {
    domain: string;
    subjectRef: string;
    attributeKey: string;
    statement: string;
    structuredValue?: unknown;
    epistemicOrigin: EpistemicOrigin;
    sourceKind: ObservationSourceKind;
    sourceAdapterId?: string;
    sourceActorId?: string;
    confidence?: number;
    scope?: string;
    validUntilIso?: string;
    linkedEntityId?: string;
  }): Promise<ObservationRecord> {
    const domain = input.domain.trim() || 'general';
    const subjectRef = input.subjectRef.trim();
    const attributeKey = input.attributeKey.trim();
    const statement = input.statement.trim();
    if (!subjectRef || !attributeKey || !statement) {
      throw new Error('Observation requires non-empty subjectRef, attributeKey, and statement.');
    }

    // AI models cannot claim physical observation directly without hardware verification
    let safeOrigin: EpistemicOrigin = input.epistemicOrigin;
    let rawConfidence = input.confidence;
    if (input.sourceKind === 'ai_model' && (safeOrigin === 'physically_observed' || safeOrigin === 'verified')) {
      safeOrigin = 'inferred';
      if (typeof rawConfidence === 'number') {
        rawConfidence = Math.min(0.8, rawConfidence);
      }
    }

    const now = new Date().toISOString();
    const observationId = `obs_${crypto.randomBytes(6).toString('hex')}`;
    const defaultConfidence =
      safeOrigin === 'verified'
        ? 0.95
        : safeOrigin === 'physically_observed' || safeOrigin === 'directly_observed'
          ? 0.9
          : safeOrigin === 'simulated'
            ? 0.5
            : 0.55;

    const record: ObservationRecord = {
      observationId,
      domain,
      subjectRef,
      attributeKey,
      statement,
      structuredValue: input.structuredValue,
      epistemicOrigin: safeOrigin,
      isDirectObservation: isDirectEpistemicOrigin(safeOrigin),
      sourceKind: input.sourceKind,
      sourceAdapterId: input.sourceAdapterId?.trim() || `source:${input.sourceKind}`,
      sourceActorId: input.sourceActorId?.trim() || 'sosc.gil',
      confidence: clampConfidence(rawConfidence ?? defaultConfidence),
      scope: input.scope?.trim() || `${domain}:${subjectRef}`,
      observedAt: now,
      validUntilIso: input.validUntilIso,
      stale: Boolean(input.validUntilIso && Date.parse(input.validUntilIso) <= Date.now()),
      staleReason:
        input.validUntilIso && Date.parse(input.validUntilIso) <= Date.now()
          ? 'Validity window already expired at ingestion time.'
          : undefined,
      contradictsObservationIds: [],
      linkedEntityId: input.linkedEntityId,
      grantsAuthority: false,
    };

    // Detect contradictions against non-stale observations on the same (subjectRef, attributeKey)
    const normNew = normalizeText(statement);
    const siblings = Array.from(this.observations.values()).filter(
      (o) =>
        !o.supersededById &&
        o.subjectRef.toLowerCase() === subjectRef.toLowerCase() &&
        o.attributeKey.toLowerCase() === attributeKey.toLowerCase()
    );

    for (const prev of siblings) {
      if (normalizeText(prev.statement) !== normNew && !prev.stale) {
        // If same source adapter emits a newer direct observation, mark the old one superseded;
        // if from a different source or conflicting epistemic claim, flag explicit contradiction.
        if (
          prev.sourceAdapterId === record.sourceAdapterId &&
          prev.isDirectObservation &&
          record.isDirectObservation
        ) {
          const superseded: ObservationRecord = {
            ...prev,
            stale: true,
            staleReason: `Superseded by newer direct observation ${record.observationId}.`,
            supersededById: record.observationId,
          };
          this.observations.set(superseded.observationId, superseded);
          await this.deps.storage.set(GIL_OBSERVATIONS_NS, superseded.observationId, superseded);
        } else {
          record.contradictsObservationIds.push(prev.observationId);
          const updatedPrev: ObservationRecord = {
            ...prev,
            contradictsObservationIds: Array.from(new Set([...prev.contradictsObservationIds, record.observationId])),
          };
          this.observations.set(updatedPrev.observationId, updatedPrev);
          await this.deps.storage.set(GIL_OBSERVATIONS_NS, updatedPrev.observationId, updatedPrev);
        }
      }
    }

    this.observations.set(record.observationId, record);
    await this.deps.storage.set(GIL_OBSERVATIONS_NS, record.observationId, record);
    await this.pruneMapIfNeeded(this.observations, GIL_OBSERVATIONS_NS, (a, b) => b.observedAt.localeCompare(a.observedAt));
    return record;
  }

  async captureEnvironmentObservations(options: {
    adapterIds?: string[];
    actorId?: string;
  } = {}): Promise<{
    capturedCount: number;
    adaptersExecuted: string[];
    observations: ObservationRecord[];
  }> {
    const selected = options.adapterIds?.length
      ? Array.from(this.domainAdapters.values()).filter((a) => options.adapterIds!.includes(a.adapterId))
      : Array.from(this.domainAdapters.values());

    const created: ObservationRecord[] = [];
    const adaptersExecuted: string[] = [];

    for (const adapter of selected) {
      adaptersExecuted.push(adapter.adapterId);
      const items = await adapter.collectObservations();
      for (const item of items) {
        const obs = await this.recordObservation({
          domain: adapter.domain,
          subjectRef: item.subjectRef,
          attributeKey: item.attributeKey,
          statement: item.statement,
          structuredValue: item.structuredValue,
          epistemicOrigin: item.epistemicOrigin,
          sourceKind: 'domain_adapter',
          sourceAdapterId: adapter.adapterId,
          sourceActorId: options.actorId ?? 'sosc.gil.capture',
          confidence: item.confidence,
          scope: item.scope,
          validUntilIso: item.validUntilIso,
          linkedEntityId: item.linkedEntityId,
        });
        created.push(obs);
      }
    }

    return {
      capturedCount: created.length,
      adaptersExecuted,
      observations: created,
    };
  }

  listObservations(filters?: {
    domain?: string;
    subjectRef?: string;
    epistemicOrigin?: EpistemicOrigin;
    includeStale?: boolean;
    limit?: number;
  }): ObservationRecord[] {
    let list = Array.from(this.observations.values());
    if (filters?.domain) list = list.filter((o) => o.domain.toLowerCase() === filters.domain!.toLowerCase());
    if (filters?.subjectRef) list = list.filter((o) => o.subjectRef.toLowerCase().includes(filters.subjectRef!.toLowerCase()));
    if (filters?.epistemicOrigin) list = list.filter((o) => o.epistemicOrigin === filters.epistemicOrigin);
    if (filters?.includeStale === false) list = list.filter((o) => !o.stale);
    list.sort((a, b) => b.observedAt.localeCompare(a.observedAt));
    return list.slice(0, filters?.limit ?? 120);
  }

  // ---------------------------------------------------------------------------
  // Stage 2: UNDERSTAND — Coherent Unified Environment World Model
  // ---------------------------------------------------------------------------
  buildEnvironmentUnderstanding(): EnvironmentUnderstandingSnapshot {
    const systems = this.deps.registry.listSystems(false);
    const connectedSystems = systems.filter((s) => s.connected && !s.expired);
    const devices = this.deps.udcr.listDevices();
    const utkiEntities = this.deps.udide.knowledge.listEntities();
    const utkiRelations = this.deps.udide.knowledge.listRelations();
    const peers = this.deps.federation.listPeers();
    const claims = this.deps.udide.evidence.listClaims();
    const ops = this.deps.udide.operationalMemory.listOperations();
    const leases = this.deps.arbitrator.listLeases(false);
    const saieOverview = this.deps.saie.getOverviewSnapshot();
    const pendingApprovals = this.listPendingApprovals();

    const domains = new Set<string>(this.listDomainAdapters().map((a) => a.domain));
    for (const o of this.observations.values()) domains.add(o.domain);
    for (const h of this.hypotheses.values()) domains.add(h.domain);

    const items: EnvironmentUnderstandingSnapshot['contents']['items'] = [];
    for (const s of systems) {
      items.push({
        id: s.systemId,
        name: s.contract.name,
        kind: 'system',
        domain: 'software_systems',
        epistemicOrigin: 'directly_observed',
        status: `${s.connected ? 'connected' : 'offline'} (${s.expired ? 'expired' : 'active'})`,
      });
    }
    for (const d of devices) {
      const physical = ['connected', 'permitted', 'operational'].includes(d.highestVerifiedStage);
      items.push({
        id: d.deviceId,
        name: d.displayName,
        kind: 'device',
        domain: 'hardware_devices',
        epistemicOrigin: physical ? 'physically_observed' : 'directly_observed',
        status: d.highestVerifiedStage,
      });
    }
    for (const e of utkiEntities.slice(0, 40)) {
      items.push({
        id: e.entityId,
        name: e.name,
        kind: 'utki_entity',
        domain: 'technical_knowledge',
        epistemicOrigin: e.evidenceState === 'VERIFIED' ? 'verified' : 'inferred',
        status: `${e.type} · ${e.evidenceState}`,
      });
    }

    // Add custom domain subjects observed via pluggable DomainObservationAdapters
    const seenIds = new Set(items.map((i) => i.id));
    for (const obs of this.listObservations({ includeStale: false, limit: 60 })) {
      if (!seenIds.has(obs.subjectRef)) {
        seenIds.add(obs.subjectRef);
        items.push({
          id: obs.subjectRef,
          name: obs.subjectRef,
          kind: 'domain_subject',
          domain: obs.domain,
          epistemicOrigin: obs.epistemicOrigin,
          status: obs.attributeKey,
        });
      }
    }

    const links: EnvironmentUnderstandingSnapshot['relationships']['links'] = [];
    for (const r of utkiRelations.slice(0, 50)) {
      links.push({
        from: r.fromEntityId,
        to: r.toEntityId,
        relation: r.relationType,
        epistemicOrigin: r.evidenceState === 'VERIFIED' ? 'verified' : 'inferred',
      });
    }
    for (const p of peers) {
      links.push({
        from: this.deps.nodeIdentity.getNodeId(),
        to: p.nodeId,
        relation: `federated_peer:${p.status}`,
        epistemicOrigin: 'directly_observed',
      });
    }

    const verifiedCaps: string[] = [];
    let documentedCaps = 0;
    for (const s of systems) {
      for (const c of s.contract.capabilities) {
        if (s.connected && !s.expired) verifiedCaps.push(`${s.systemId}:${c.capabilityId}`);
        else documentedCaps++;
      }
    }
    const genericOpsCount = this.deps.operations?.catalogue.listGenericOperations().length ?? 0;

    const fencedResourcesCount = new Set(
      leases.map((l) => l.resourceKey).filter((k) => this.deps.arbitrator.isResourceFenced(k))
    ).size;
    const contendedResourcesCount = this.deps.arbitrator.listWaitQueue(false).length;

    const openHypotheses = Array.from(this.hypotheses.values()).filter(
      (h) => h.status === 'open' || h.status === 'verification_requested' || h.status === 'inconclusive' || h.status === 'stale_revalidation_required'
    );
    const staleObs = Array.from(this.observations.values()).filter((o) => o.stale && !o.supersededById);
    const contradictoryObs = Array.from(this.observations.values()).filter((o) => o.contradictsObservationIds.length > 0);
    const conflictingClaims = claims.filter((c) => c.state === 'CONFLICTING' || c.state === 'DISPUTED');
    const staleLessons = Array.from(this.lessons.values()).filter((l) => l.stale);

    const unknownItems: EnvironmentUnderstandingSnapshot['unknownsAndContradictions']['items'] = [
      ...openHypotheses.slice(0, 12).map((h) => ({
        kind: 'open_hypothesis' as const,
        id: h.hypothesisId,
        subjectRef: h.subjectRef,
        summary: `${h.unknownCondition} (${h.status}, confidence ${Math.round(h.confidence * 100)}%)`,
      })),
      ...contradictoryObs.slice(0, 10).map((o) => ({
        kind: 'contradictory_observation' as const,
        id: o.observationId,
        subjectRef: o.subjectRef,
        summary: `Conflicting observation on "${o.attributeKey}": ${o.statement}`,
      })),
      ...staleObs.slice(0, 10).map((o) => ({
        kind: 'stale_observation' as const,
        id: o.observationId,
        subjectRef: o.subjectRef,
        summary: `Stale observation on "${o.attributeKey}": ${o.staleReason ?? 'Validity window expired'}`,
      })),
      ...conflictingClaims.slice(0, 10).map((c) => ({
        kind: 'conflicting_claim' as const,
        id: c.claimId,
        subjectRef: c.entityId,
        summary: `Conflicting UTKI claim "${c.attributeKey}": ${c.value}`,
      })),
      ...staleLessons.slice(0, 8).map((l) => ({
        kind: 'stale_lesson' as const,
        id: l.lessonId,
        subjectRef: l.subjectRef,
        summary: `Stale lesson on "${l.operationRef}": ${l.staleReason ?? 'Needs re-evaluation'}`,
      })),
    ];

    const sdimState = this.deps.sdim.getLifecycleState();
    const sdimAtt = this.deps.sdim.getAttestation();
    const executionCapabilityAvailable = connectedSystems.length > 0 && sdimState !== 'REVOKED';
    const operatingMode = peers.some((p) => p.status === 'verified_online')
      ? 'hybrid'
      : connectedSystems.length > 0
        ? 'central'
        : 'local_fallback';

    return {
      generatedAt: new Date().toISOString(),
      operatingMode,
      executionCapabilityAvailable,
      intelligenceOperationalWithoutExecution: true,
      contents: {
        registeredSystemsCount: systems.length,
        connectedSystemsCount: connectedSystems.length,
        discoveredDevicesCount: devices.length,
        utkiEntitiesCount: utkiEntities.length,
        activeAdaptersCount: this.domainAdapters.size,
        domainsRepresented: Array.from(domains).sort(),
        items: items.slice(0, 80),
      },
      relationships: {
        utkiEdgesCount: utkiRelations.length,
        federatedPeersCount: peers.length,
        links: links.slice(0, 60),
      },
      capabilities: {
        verifiedLiveCount: verifiedCaps.length,
        documentedOnlyCount: documentedCaps,
        unavailableOrUnverifiedCount: Math.max(0, utkiEntities.filter((e) => e.evidenceState !== 'VERIFIED').length),
        genericOperationsCount: genericOpsCount,
        verifiedCapabilityIds: verifiedCaps.slice(0, 40),
      },
      operationalBehavior: {
        totalRecordedOperations: ops.length,
        succeededOperations: ops.filter((o) => o.outcome === 'succeeded').length,
        failedOperations: ops.filter((o) => o.outcome !== 'succeeded').length,
        activeLessonsCount: Array.from(this.lessons.values()).filter((l) => !l.stale).length,
        saieObservationsIngested: saieOverview.liveTelemetry.observationsIngested,
        saieAlertsCount: saieOverview.alerts.length,
      },
      dependenciesAndConstraints: {
        sdimLifecycleState: sdimState,
        sdimHardwareBacked: sdimAtt.hardwareBacked,
        activeResourceLeasesCount: leases.length,
        contendedResourcesCount,
        fencedResourcesCount,
        pendingApprovalsCount: pendingApprovals.length,
        authorityBoundaryNote:
          'Intelligence is strictly advisory. All execution requires live SDIM, SecurityEngine, URAL, and CAB authorization.',
      },
      unknownsAndContradictions: {
        openHypothesesCount: openHypotheses.length,
        staleObservationsCount: staleObs.length,
        contradictoryObservationsCount: contradictoryObs.length,
        conflictingEvidenceClaimsCount: conflictingClaims.length,
        staleLessonsCount: staleLessons.length,
        items: unknownItems,
      },
    };
  }

  // ---------------------------------------------------------------------------
  // Stage 3 & 4: HYPOTHESISE & VERIFY — Bounded Hypothesis Lifecycle
  // ---------------------------------------------------------------------------
  async formulateHypothesis(input: {
    domain: string;
    subjectRef: string;
    unknownCondition: string;
    explanations: Array<{
      statement: string;
      distinguishingEvidenceRequired?: string;
      initialConfidence?: number;
    }>;
    distinguishingEvidenceNeeded?: string[];
    linkedObservationIds?: string[];
    linkedEntityId?: string;
    validUntilIso?: string;
    actorId?: string;
  }): Promise<HypothesisRecord> {
    const subjectRef = input.subjectRef.trim();
    const unknownCondition = input.unknownCondition.trim();
    if (!subjectRef || !unknownCondition) {
      throw new Error('Hypothesis requires non-empty subjectRef and unknownCondition.');
    }
    if (!Array.isArray(input.explanations) || input.explanations.length === 0) {
      throw new Error('Hypothesis requires at least one candidate explanation with distinguishing evidence.');
    }

    const fallbackEvidence =
      (input.distinguishingEvidenceNeeded ?? []).map((s) => s.trim()).filter(Boolean).join('; ') ||
      'Direct observation or authorized verification test.';

    const now = new Date().toISOString();
    const explanations: HypothesisExplanation[] = input.explanations.map((exp) => ({
      explanationId: `exp_${crypto.randomBytes(4).toString('hex')}`,
      statement: exp.statement.trim(),
      distinguishingEvidenceRequired: (exp.distinguishingEvidenceRequired ?? '').trim() || fallbackEvidence,
      supportingObservationIds: [],
      refutingObservationIds: [],
      confidence: clampConfidence(exp.initialConfidence ?? 0.4),
    }));

    const maxConf = Math.max(...explanations.map((e) => e.confidence));
    const hypothesis: HypothesisRecord = {
      hypothesisId: `hyp_${crypto.randomBytes(6).toString('hex')}`,
      domain: input.domain.trim() || 'general',
      subjectRef,
      unknownCondition,
      explanations,
      status: 'open',
      confidence: clampConfidence(Math.min(0.65, maxConf)), // Untested hypotheses are capped below verified certainty
      epistemicOrigin: 'inferred',
      createdBy: input.actorId?.trim() || 'sosc.gil',
      createdAt: now,
      updatedAt: now,
      validUntilIso: input.validUntilIso,
      stale: false,
      verificationRequests: [],
      evaluations: [],
      linkedObservationIds: input.linkedObservationIds ?? [],
      linkedEntityId: input.linkedEntityId,
      grantsAuthority: false,
    };

    this.hypotheses.set(hypothesis.hypothesisId, hypothesis);
    await this.deps.storage.set(GIL_HYPOTHESES_NS, hypothesis.hypothesisId, hypothesis);
    await this.pruneMapIfNeeded(this.hypotheses, GIL_HYPOTHESES_NS, (a, b) => b.updatedAt.localeCompare(a.updatedAt));
    return hypothesis;
  }

  async requestHypothesisVerification(
    hypothesisId: string,
    input: {
      method: HypothesisRecord['verificationRequests'][number]['method'];
      proposedCheck: string;
      requiredCapabilityId?: string;
      requiredOperationId?: string;
      actorId?: string;
    }
  ): Promise<HypothesisRecord> {
    const existing = this.hypotheses.get(hypothesisId);
    if (!existing) {
      throw new Error(`Hypothesis "${hypothesisId}" not found.`);
    }
    const proposedCheck = input.proposedCheck.trim();
    if (!proposedCheck) {
      throw new Error('Verification request requires a non-empty proposedCheck description.');
    }

    const sdimAllowed = this.deps.sdim.getLifecycleState() !== 'REVOKED';
    let authorizedByLivePolicy = sdimAllowed;
    let permissionBoundaryNote =
      'Verification request recorded within read-only / operator-authorized boundary. Zero commands executed automatically.';

    if (input.requiredCapabilityId) {
      const target = await this.deps.brain.selectOptimalTarget({
        capabilityId: input.requiredCapabilityId,
        operationId: input.requiredOperationId,
        allowRemote: false,
      });
      if (!target.found || !target.systemId) {
        authorizedByLivePolicy = false;
        permissionBoundaryNote = `Capability "${input.requiredCapabilityId}" is currently unavailable (${target.rationale}); verification remains bounded to operator or offline checks.`;
      } else if (input.requiredOperationId) {
        const sys = this.deps.registry.getSystem(target.systemId);
        const opDef = sys?.contract.operations.find((o) => o.operationId === input.requiredOperationId);
        if (opDef && opDef.requiredPermissions.length > 0) {
          const auth = await this.deps.security.authorize({
            subjectSystemId: 'sosc.orchestrator',
            targetSystemId: target.systemId,
            capabilityId: input.requiredCapabilityId,
            operationId: input.requiredOperationId,
            requiredScopes: opDef.requiredPermissions,
            correlationId: hypothesisId,
          });
          authorizedByLivePolicy = sdimAllowed && auth.allowed;
          if (!auth.allowed) {
            permissionBoundaryNote = `Live SecurityEngine denied required permission(s): ${auth.missingScopes.join(', ')}. Verification cannot proceed until explicitly granted.`;
          }
        }
      }
    }

    const now = new Date().toISOString();
    const request: HypothesisRecord['verificationRequests'][number] = {
      requestId: `hver_${crypto.randomBytes(5).toString('hex')}`,
      requestedAt: now,
      requestedBy: input.actorId?.trim() || 'operator',
      method: input.method,
      proposedCheck,
      requiredCapabilityId: input.requiredCapabilityId,
      requiredOperationId: input.requiredOperationId,
      permissionBoundaryNote,
      authorizedByLivePolicy,
      executed: false,
      status: authorizedByLivePolicy ? 'requested' : 'denied_by_policy',
    };

    const updated: HypothesisRecord = {
      ...existing,
      status: authorizedByLivePolicy ? 'verification_requested' : existing.status,
      updatedAt: now,
      verificationRequests: [request, ...existing.verificationRequests],
    };

    this.hypotheses.set(updated.hypothesisId, updated);
    await this.deps.storage.set(GIL_HYPOTHESES_NS, updated.hypothesisId, updated);

    await this.deps.security.recordAudit({
      category: 'orchestration',
      actorId: request.requestedBy,
      targetSystemId: existing.subjectRef,
      action: 'gil_hypothesis_verification_requested',
      outcome: authorizedByLivePolicy ? 'allowed' : 'denied',
      details: {
        hypothesisId: existing.hypothesisId,
        requestId: request.requestId,
        method: request.method,
        authorizedByLivePolicy,
        executed: false,
      },
    });

    return updated;
  }

  async evaluateHypothesisEvidence(
    hypothesisId: string,
    input: {
      outcome: 'supported' | 'refuted' | 'inconclusive' | 'revalidation_required';
      evidenceSummary: string;
      epistemicOrigin: EpistemicOrigin;
      selectedExplanationId?: string;
      supportingObservationIds?: string[];
      confidenceOverride?: number;
      actorId?: string;
    }
  ): Promise<HypothesisRecord> {
    const existing = this.hypotheses.get(hypothesisId);
    if (!existing) {
      throw new Error(`Hypothesis "${hypothesisId}" not found.`);
    }
    const evidenceSummary = input.evidenceSummary.trim();
    if (!evidenceSummary) {
      throw new Error('Evaluating hypothesis evidence requires a non-empty evidenceSummary.');
    }

    const now = new Date().toISOString();
    const obsIds = input.supportingObservationIds ?? [];

    // Simulated or inferred evidence can NEVER elevate a hypothesis to 'verified' epistemicOrigin
    const canBeVerified =
      input.outcome === 'supported' &&
      (input.epistemicOrigin === 'verified' ||
        input.epistemicOrigin === 'physically_observed' ||
        input.epistemicOrigin === 'directly_observed');

    let nextConfidence = existing.confidence;
    if (typeof input.confidenceOverride === 'number') {
      nextConfidence = clampConfidence(input.confidenceOverride);
    } else if (input.outcome === 'supported') {
      nextConfidence = canBeVerified ? 0.92 : Math.min(0.75, existing.confidence + 0.15);
    } else if (input.outcome === 'refuted') {
      nextConfidence = 0.08;
    } else if (input.outcome === 'revalidation_required') {
      nextConfidence = Math.min(0.4, existing.confidence);
    } else {
      nextConfidence = clampConfidence(existing.confidence * 0.9);
    }

    const nextExplanations = existing.explanations.map((exp) => {
      if (input.selectedExplanationId && exp.explanationId === input.selectedExplanationId) {
        return {
          ...exp,
          supportingObservationIds:
            input.outcome === 'supported'
              ? Array.from(new Set([...exp.supportingObservationIds, ...obsIds]))
              : exp.supportingObservationIds,
          refutingObservationIds:
            input.outcome === 'refuted'
              ? Array.from(new Set([...exp.refutingObservationIds, ...obsIds]))
              : exp.refutingObservationIds,
          confidence: nextConfidence,
        };
      }
      if (input.selectedExplanationId && input.outcome === 'supported') {
        return {
          ...exp,
          confidence: clampConfidence(Math.min(exp.confidence, 0.25)),
        };
      }
      return exp;
    });

    const evalEntry: HypothesisRecord['evaluations'][number] = {
      evaluationId: `heval_${crypto.randomBytes(5).toString('hex')}`,
      evaluatedAt: now,
      evaluatedBy: input.actorId?.trim() || 'operator',
      outcome: input.outcome,
      evidenceSummary,
      epistemicOrigin: input.epistemicOrigin,
      supportingObservationIds: obsIds,
      resultingConfidence: nextConfidence,
      selectedExplanationId: input.selectedExplanationId,
    };

    const nextStatus: HypothesisRecord['status'] =
      input.outcome === 'supported'
        ? 'supported'
        : input.outcome === 'refuted'
          ? 'refuted'
          : input.outcome === 'revalidation_required'
            ? 'stale_revalidation_required'
            : 'inconclusive';

    const updated: HypothesisRecord = {
      ...existing,
      explanations: nextExplanations,
      status: nextStatus,
      confidence: nextConfidence,
      epistemicOrigin: canBeVerified ? 'verified' : 'inferred',
      stale: input.outcome === 'revalidation_required',
      staleReason: input.outcome === 'revalidation_required' ? evidenceSummary : undefined,
      updatedAt: now,
      linkedObservationIds: Array.from(new Set([...existing.linkedObservationIds, ...obsIds])),
      evaluations: [evalEntry, ...existing.evaluations],
      verificationRequests: existing.verificationRequests.map((req, idx) =>
        idx === 0 && req.status === 'requested' ? { ...req, status: 'completed' } : req
      ),
    };

    this.hypotheses.set(updated.hypothesisId, updated);
    await this.deps.storage.set(GIL_HYPOTHESES_NS, updated.hypothesisId, updated);

    // Record a provenance-backed reflection lesson when a hypothesis is conclusively supported or refuted
    if (input.outcome === 'supported' || input.outcome === 'refuted') {
      await this.reflectOnOutcome({
        domain: existing.domain,
        subjectRef: existing.subjectRef,
        operationRef: `hypothesis:${existing.hypothesisId}`,
        hypothesisId: existing.hypothesisId,
        expectedOutcome: existing.unknownCondition,
        actualOutcome: evidenceSummary,
        matchedExpectation: input.outcome === 'supported',
        epistemicOrigin: input.epistemicOrigin,
        sourceProvenance: `gil_hypothesis_evaluation:${evalEntry.evaluationId}`,
        actorId: input.actorId,
      });
    }

    return updated;
  }

  listHypotheses(filters?: { domain?: string; subjectRef?: string; status?: HypothesisRecord['status'] }): HypothesisRecord[] {
    let list = Array.from(this.hypotheses.values());
    if (filters?.domain) list = list.filter((h) => h.domain.toLowerCase() === filters.domain!.toLowerCase());
    if (filters?.subjectRef) list = list.filter((h) => h.subjectRef.toLowerCase().includes(filters.subjectRef!.toLowerCase()));
    if (filters?.status) list = list.filter((h) => h.status === filters.status);
    return list.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  getHypothesis(hypothesisId: string): HypothesisRecord | undefined {
    return this.hypotheses.get(hypothesisId);
  }

  // ---------------------------------------------------------------------------
  // Stage 5 & 6: REASON & RECOMMEND — Explainable Multi-Criteria Decision Support
  // ---------------------------------------------------------------------------
  async generateRecommendation(input: {
    domain: string;
    subjectRef: string;
    objective: string;
    proposedCapabilityId?: string;
    proposedOperationId?: string;
    proposedSystemId?: string;
    preferredSystemId?: string;
    requiredScopes?: string[];
    collaborativeSessionId?: string;
    cycleId?: string;
    includeCollaborativeReasoning?: boolean;
    collaborativeProviderIds?: string[];
    collaborativeMode?: 'auto' | 'single_intelligence' | 'independent_research' | 'collaborative_council' | 'evidence_verification';
    actorId?: string;
  }): Promise<DecisionRecommendationRecord> {
    const domain = input.domain.trim() || 'general';
    const subjectRef = input.subjectRef.trim();
    const objective = input.objective.trim();
    const targetSystemId = input.proposedSystemId ?? input.preferredSystemId;
    if (!subjectRef || !objective) {
      throw new Error('Decision support recommendation requires subjectRef and objective.');
    }

    const now = new Date().toISOString();
    const actorId = input.actorId?.trim() || 'operator';

    // 1. Gather subject observations, hypotheses, lessons, and UDIDE operational memory
    const subjectObs = this.listObservations({ subjectRef, includeStale: false, limit: 25 });
    const directObs = subjectObs.filter((o) => o.isDirectObservation);
    const inferredObs = subjectObs.filter((o) => !o.isDirectObservation);
    const subjectHyps = this.listHypotheses({ subjectRef });
    const subjectLessons = this.listLessons({ subjectRef, includeStale: false });
    const udideConsult = this.deps.udide.consultKnowledgeForDevice({ deviceRef: subjectRef });

    // 2. Optionally run collaborative reasoning (read-only, zero authority)
    let collaborativeSessionId: string | undefined = input.collaborativeSessionId;
    const collaborativeDisagreements: string[] = [];
    if (collaborativeSessionId) {
      const existingSession = this.deps.collaborative.getSession(collaborativeSessionId);
      if (existingSession?.consolidated?.areasOfDisagreement) {
        collaborativeDisagreements.push(...existingSession.consolidated.areasOfDisagreement);
      }
    } else if (input.includeCollaborativeReasoning) {
      const session = await this.deps.collaborative.runSession({
        prompt: `Decision support for [${domain}] subject "${subjectRef}": ${objective}`,
        mode: input.collaborativeMode ?? 'auto',
        providerIds: input.collaborativeProviderIds,
        deviceRef: subjectRef,
        includeUdideResearch: false,
        actorId,
      });
      collaborativeSessionId = session.sessionId;
      collaborativeDisagreements.push(...(session.consolidated.areasOfDisagreement ?? []));
    }

    // 3. Evaluate live CAB / SecurityEngine / SDIM / URAL authority without executing anything
    const sdimLifecycleState = this.deps.sdim.getLifecycleState();
    const sdimAllowed = sdimLifecycleState !== 'REVOKED';
    let authorizedNow = false;
    let missingScopes: string[] = [];
    let resourceContended = false;
    let resourceFenced = false;
    let resourceSummary = 'No live resource lease required for read-only advisory analysis.';
    let executionVerdictText = 'Read-only decision support only; no execution capability requested.';
    let knownCapabilities: string[] = [...udideConsult.verifiedCapabilities];
    const operationalConstraints: string[] = [];

    if (!sdimAllowed) {
      operationalConstraints.push('SDIM identity is REVOKED (fail-closed).');
    }

    let cabArbitrationVerdict: Record<string, unknown> | undefined;
    if (input.proposedCapabilityId) {
      const dummySession = collaborativeSessionId
        ? this.deps.collaborative.getSession(collaborativeSessionId)
        : undefined;
      const syntheticSession =
        dummySession ??
        ({
          sessionId: `gil_advisory_${crypto.randomBytes(4).toString('hex')}`,
          deviceRef: subjectRef,
        } as any);

      const arb = await this.deps.brain.evaluateIntelligenceRecommendation({
        session: syntheticSession,
        actorId,
        capabilityId: input.proposedCapabilityId,
        operationId: input.proposedOperationId,
        preferredSystemId: targetSystemId,
        deviceIdentityRef: subjectRef,
      });
      cabArbitrationVerdict = arb as unknown as Record<string, unknown>;
      authorizedNow = arb.verdict === 'eligible_for_operator_approval';
      missingScopes = arb.liveSecurityStatus.missingScopes;
      resourceContended = arb.uralContentionStatus.contended;
      resourceFenced = arb.uralContentionStatus.fenced;
      resourceSummary = arb.uralContentionStatus.resourceKey
        ? `URAL checked "${arb.uralContentionStatus.resourceKey}" (activeLeases=${arb.uralContentionStatus.activeLeaseCount}, queued=${arb.uralContentionStatus.waitingQueueDepth}, fenced=${arb.uralContentionStatus.fenced}).`
        : 'No eligible target resource key resolved.';
      executionVerdictText = arb.rationale;
      if (arb.selectedTarget?.systemId) {
        knownCapabilities = Array.from(new Set([...knownCapabilities, `${arb.selectedTarget.systemId}:${input.proposedCapabilityId}`]));
      }
      if (arb.blockingReasons.length > 0) {
        operationalConstraints.push(...arb.blockingReasons);
      }
    }

    const uncertainties: string[] = [];
    if (directObs.length === 0) {
      uncertainties.push('No fresh direct observations recorded for this subject; conclusions rely on prior or inferred records.');
    }
    for (const h of subjectHyps.filter((x) => x.status === 'open' || x.status === 'inconclusive' || x.status === 'stale_revalidation_required')) {
      uncertainties.push(`Unresolved hypothesis: ${h.unknownCondition} (${h.status}).`);
    }
    if (udideConsult.revisionDriftDetected) {
      uncertainties.push(udideConsult.revisionDriftNote ?? 'Hardware/firmware revision drift detected; revalidation required.');
    }
    if (udideConsult.disputedOrOutdatedClaims.length > 0) {
      uncertainties.push(`${udideConsult.disputedOrOutdatedClaims.length} disputed or outdated knowledge claim(s) exist.`);
    }
    for (const d of collaborativeDisagreements) {
      uncertainties.push(`Model disagreement: ${d}`);
    }

    const evidenceStrength: DecisionRecommendationRecord['criteria']['evidenceStrength'] =
      directObs.some((o) => o.epistemicOrigin === 'verified' || o.epistemicOrigin === 'physically_observed')
        ? 'strong_verified'
        : directObs.length > 0
          ? 'moderate_observed'
          : inferredObs.length > 0 || udideConsult.knownDevice
            ? 'limited_inferred'
            : 'insufficient';

    const riskLevel: DecisionRecommendationRecord['criteria']['riskAndUncertainty']['riskLevel'] =
      !sdimAllowed || resourceFenced
        ? 'high'
        : uncertainties.length >= 2 || udideConsult.priorOperations.failedCount > udideConsult.priorOperations.succeededCount
          ? 'moderate'
          : evidenceStrength === 'insufficient'
            ? 'unknown'
            : 'low';

    const recommendedActionSummary = input.proposedCapabilityId
      ? authorizedNow
        ? `Submit "${input.proposedCapabilityId}${input.proposedOperationId ? ` / ${input.proposedOperationId}` : ''}" for explicit operator approval and controlled CAB execution.`
        : `Hold execution of "${input.proposedCapabilityId}" and resolve blocking constraints (${operationalConstraints[0] ?? 'authorization/target required'}) or perform read-only verification first.`
      : `Proceed with read-only investigation and bounded hypothesis verification for "${subjectRef}" to address: ${objective}.`;

    const alternatives: DecisionAlternativeOption[] = [
      {
        optionId: 'alt_readonly_verify',
        title: 'Read-Only Observation & Hypothesis Verification',
        summary: 'Collect fresh direct observations and evaluate open hypotheses before proposing any state-changing operation.',
        tradeoffs: 'Zero operational risk; does not mutate target environment.',
        requiresExecution: false,
        estimatedRisk: 'low',
      },
      {
        optionId: 'alt_operator_guided',
        title: 'Human-Directed Manual Execution / Review',
        summary: 'Present supporting evidence, disagreements, and historical lessons directly to an operator for manual action.',
        tradeoffs: 'Preserves full human control under high uncertainty or missing automation permissions.',
        requiresExecution: false,
        estimatedRisk: 'low',
      },
    ];
    if (input.proposedCapabilityId) {
      alternatives.push({
        optionId: 'alt_cab_coordinated',
        title: 'Authorised CAB-Arbitrated Coordination',
        summary: `Request live SDIM + SecurityEngine + URAL arbitration via CentralApplicationBrain for "${input.proposedCapabilityId}".`,
        tradeoffs: authorizedNow
          ? 'Target and permissions passed pre-flight; still requires explicit operator approval.'
          : 'Currently blocked by live authority, target availability, or URAL contention.',
        requiresExecution: true,
        estimatedRisk: riskLevel === 'high' ? 'high' : 'moderate',
      });
    }

    const confidence = clampConfidence(
      evidenceStrength === 'strong_verified'
        ? 0.85
        : evidenceStrength === 'moderate_observed'
          ? 0.7
          : evidenceStrength === 'limited_inferred'
            ? 0.45
            : 0.25
    );

    const knownFacts = [
      ...directObs.slice(0, 6).map((o) => `[${o.epistemicOrigin}] ${o.statement}`),
      ...(udideConsult.matchedEntity?.evidenceState === 'VERIFIED'
        ? [`[verified] UTKI profile "${udideConsult.matchedEntity.name}" has verified evidence.`]
        : []),
    ];
    if (knownFacts.length === 0) {
      knownFacts.push('No fresh directly observed or verified facts are currently recorded for this subject.');
    }

    const beliefsAndHypotheses = [
      ...inferredObs.slice(0, 5).map((o) => `[${o.epistemicOrigin}] ${o.statement}`),
      ...subjectHyps.slice(0, 5).map((h) => `[hypothesis:${h.status}] ${h.unknownCondition} (${Math.round(h.confidence * 100)}%)`),
      ...(udideConsult.matchedEntity && udideConsult.matchedEntity.evidenceState !== 'VERIFIED'
        ? [`[utki:${udideConsult.matchedEntity.evidenceState}] ${udideConsult.matchedEntity.name}`]
        : []),
    ];
    if (beliefsAndHypotheses.length === 0) {
      beliefsAndHypotheses.push('No unverified beliefs or open hypotheses recorded for this subject.');
    }

    const rec: DecisionRecommendationRecord = {
      recommendationId: `rec_${crypto.randomBytes(6).toString('hex')}`,
      domain,
      subjectRef,
      objective,
      createdAt: now,
      updatedAt: now,
      createdBy: actorId,
      proposedCapabilityId: input.proposedCapabilityId,
      proposedOperationId: input.proposedOperationId,
      proposedSystemId: input.proposedSystemId,
      recommendedActionSummary,
      justification: `Evaluated ${directObs.length} direct observation(s), ${subjectHyps.length} hypothesis(es), ${udideConsult.priorOperations.succeededCount} prior success(es), ${udideConsult.priorOperations.failedCount} prior failure(s), and ${subjectLessons.length} persistent lesson(s) alongside live SDIM/SecurityEngine/URAL posture.`,
      confidence,
      epistemicOrigin: 'inferred',
      requiresHumanApproval: true,
      autoExecuted: false,
      status: input.proposedCapabilityId
        ? authorizedNow
          ? 'awaiting_operator_approval'
          : 'blocked_by_authority'
        : 'proposed',
      criteria: {
        availableEvidenceSummary: `${directObs.length} direct observation(s), ${inferredObs.length} inferred observation(s), ${udideConsult.disputedOrOutdatedClaims.length} disputed/outdated claim(s).`,
        evidenceStrength,
        objectiveAlignment: objective,
        knownCapabilities,
        operationalConstraints,
        resourceAvailability: {
          checkedLive: Boolean(input.proposedCapabilityId),
          contended: resourceContended,
          fenced: resourceFenced,
          summary: resourceSummary,
        },
        riskAndUncertainty: {
          riskLevel,
          uncertainties,
        },
        existingPermissions: {
          checkedLive: true,
          sdimLifecycleState,
          authorizedNow,
          missingScopes,
          summary: input.proposedCapabilityId
            ? authorizedNow
              ? 'Live SDIM and SecurityEngine pre-flight passed; explicit operator approval still required.'
              : `Live authority check blocked execution (${missingScopes.length > 0 ? `missing: ${missingScopes.join(', ')}` : operationalConstraints[0] ?? 'no authorized target'}).`
            : 'Read-only advisory mode; no execution permission requested.',
        },
        historicalOutcomes: {
          priorSuccessCount: udideConsult.priorOperations.succeededCount,
          priorFailureCount: udideConsult.priorOperations.failedCount,
          lessonsReferenced: subjectLessons.length,
          summary: `${udideConsult.priorOperations.succeededCount} succeeded, ${udideConsult.priorOperations.failedCount} failed, ${subjectLessons.length} active lesson(s) retained.`,
        },
      },
      alternatives,
      authoritySeparation: {
        whatIntelligenceKnows: knownFacts,
        whatIntelligenceBelieves: beliefsAndHypotheses,
        whatIntelligenceRecommends: recommendedActionSummary,
        whatIntelligenceIsAuthorizedToRequest:
          'Advisory proposal and read-only CAB pre-flight evaluation only. Intelligence cannot execute commands or grant permissions.',
        whatExecutionInfrastructureIsAuthorizedToPerform: executionVerdictText,
        intelligenceImpliesPermission: false,
        autoExecutionEnabled: false,
      },
      collaborativeSessionId,
      collaborativeDisagreements,
      cabArbitrationVerdict,
    };

    this.recommendations.set(rec.recommendationId, rec);
    await this.deps.storage.set(GIL_RECOMMENDATIONS_NS, rec.recommendationId, rec);
    await this.pruneMapIfNeeded(this.recommendations, GIL_RECOMMENDATIONS_NS, (a, b) => b.createdAt.localeCompare(a.createdAt));
    return rec;
  }

  // ---------------------------------------------------------------------------
  // Stage 7: COORDINATE — Strictly Through Existing CAB / SecurityEngine / URAL
  // ---------------------------------------------------------------------------
  async coordinateRecommendationThroughCab(
    recommendationId: string,
    options: {
      actorId: string;
      operatorApproved: boolean;
      executeIfAuthorized?: boolean;
      input?: Record<string, unknown>;
    }
  ): Promise<{
    recommendation: DecisionRecommendationRecord;
    executed: boolean;
    cabArbitrationVerdict: Record<string, unknown>;
    executionResult?: Record<string, unknown>;
  }> {
    const existing = this.recommendations.get(recommendationId);
    if (!existing) {
      throw new Error(`Recommendation "${recommendationId}" not found.`);
    }

    const session = existing.collaborativeSessionId
      ? this.deps.collaborative.getSession(existing.collaborativeSessionId)
      : undefined;

    // Always evaluate live through CentralApplicationBrain first (authoritative gate)
    const arbitration = await this.deps.brain.evaluateIntelligenceRecommendation({
      session:
        session ??
        ({
          sessionId: `gil_rec_${existing.recommendationId}`,
          deviceRef: existing.subjectRef,
        } as any),
      actorId: options.actorId,
      capabilityId: existing.proposedCapabilityId,
      operationId: existing.proposedOperationId,
      preferredSystemId: existing.proposedSystemId,
      deviceIdentityRef: existing.subjectRef,
    });

    const now = new Date().toISOString();

    // Never execute without explicit operator approval AND a passing live CAB arbitration verdict
    if (
      !options.operatorApproved ||
      !options.executeIfAuthorized ||
      !existing.proposedCapabilityId ||
      !existing.proposedOperationId ||
      arbitration.verdict !== 'eligible_for_operator_approval'
    ) {
      const nextStatus: DecisionRecommendationRecord['status'] =
        arbitration.verdict === 'blocked_security_policy' ||
        arbitration.verdict === 'blocked_no_eligible_target' ||
        arbitration.verdict === 'blocked_resource_contention'
          ? 'blocked_by_authority'
          : options.operatorApproved
            ? 'coordinated_via_cab_advisory'
            : 'awaiting_operator_approval';

      const summary = !options.operatorApproved
        ? 'CAB pre-flight completed; execution withheld because explicit operator approval was not granted.'
        : arbitration.verdict !== 'eligible_for_operator_approval'
          ? `CAB blocked execution (${arbitration.verdict}): ${arbitration.blockingReasons.join(' ') || arbitration.rationale}`
          : 'CAB pre-flight verified eligibility in advisory mode (executeIfAuthorized=false; zero commands executed).';

      const updated: DecisionRecommendationRecord = {
        ...existing,
        status: nextStatus,
        updatedAt: now,
        cabArbitrationVerdict: arbitration as unknown as Record<string, unknown>,
        coordinationOutcomeSummary: summary,
      };
      this.recommendations.set(updated.recommendationId, updated);
      await this.deps.storage.set(GIL_RECOMMENDATIONS_NS, updated.recommendationId, updated);

      return {
        recommendation: updated,
        executed: false,
        cabArbitrationVerdict: arbitration as unknown as Record<string, unknown>,
      };
    }

    // Operator explicitly approved AND live CAB arbitration passed -> delegate to authoritative CAB
    const execResult = await this.deps.brain.executeCoordinatedOperation({
      sourcePath: 'direct_cab',
      actorId: options.actorId,
      capabilityId: existing.proposedCapabilityId,
      operationId: existing.proposedOperationId,
      input: options.input ?? {},
      preferredSystemId: existing.proposedSystemId ?? arbitration.selectedTarget?.systemId,
      preferredNodeId: arbitration.selectedTarget?.nodeId,
      skipSecurityCheck: false, // SecurityEngine remains authoritative!
    });

    const updated: DecisionRecommendationRecord = {
      ...existing,
      status: execResult.succeeded ? 'executed_via_authorized_cab' : 'blocked_by_authority',
      updatedAt: now,
      cabArbitrationVerdict: arbitration as unknown as Record<string, unknown>,
      coordinationOutcomeSummary: execResult.succeeded
        ? `Executed via authoritative CAB (${execResult.decisionId}) on ${execResult.executedOnNodeId}/${execResult.targetSystemId} in ${execResult.durationMs}ms.`
        : `Authoritative CAB execution failed (${execResult.error?.code ?? 'ERROR'}): ${execResult.error?.message ?? 'unknown error'}`,
    };
    this.recommendations.set(updated.recommendationId, updated);
    await this.deps.storage.set(GIL_RECOMMENDATIONS_NS, updated.recommendationId, updated);

    // Automatically reflect on the expected vs actual outcome
    await this.reflectOnOutcome({
      domain: existing.domain,
      subjectRef: existing.subjectRef,
      operationRef: `${existing.proposedCapabilityId}:${existing.proposedOperationId}`,
      recommendationId: existing.recommendationId,
      expectedOutcome: existing.objective,
      actualOutcome: updated.coordinationOutcomeSummary ?? '',
      matchedExpectation: execResult.succeeded,
      epistemicOrigin: execResult.succeeded ? 'verified' : 'directly_observed',
      sourceProvenance: `cab_decision:${execResult.decisionId}`,
      actorId: options.actorId,
    });

    return {
      recommendation: updated,
      executed: true,
      cabArbitrationVerdict: arbitration as unknown as Record<string, unknown>,
      executionResult: execResult as unknown as Record<string, unknown>,
    };
  }

  listRecommendations(limit = 50): DecisionRecommendationRecord[] {
    return Array.from(this.recommendations.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit);
  }

  // ---------------------------------------------------------------------------
  // Stage 8 & 9: EVALUATE & LEARN — Reflection, Lessons & Stale Re-evaluation
  // ---------------------------------------------------------------------------
  async reflectOnOutcome(input: {
    domain: string;
    subjectRef: string;
    operationRef: string;
    expectedOutcome: string;
    actualOutcome: string;
    matchedExpectation: boolean;
    epistemicOrigin: EpistemicOrigin;
    sourceProvenance: string;
    recommendationId?: string;
    hypothesisId?: string;
    scope?: string;
    validUntilIso?: string;
    actorId?: string;
  }): Promise<ReflectionLessonRecord> {
    const now = new Date().toISOString();
    const subjectRef = input.subjectRef.trim();
    const operationRef = input.operationRef.trim();
    if (!subjectRef || !operationRef) {
      throw new Error('Reflection requires subjectRef and operationRef.');
    }

    // Never silently convert simulated/inferred outcomes into verified lessons
    const safeOrigin = input.epistemicOrigin;
    const confidence =
      safeOrigin === 'verified'
        ? 0.92
        : safeOrigin === 'physically_observed' || safeOrigin === 'directly_observed'
          ? 0.85
          : 0.45;

    const varianceSummary = input.matchedExpectation
      ? `Actual outcome matched expected objective for "${operationRef}".`
      : `Divergence detected on "${operationRef}": expected "${input.expectedOutcome}", observed "${input.actualOutcome}".`;

    const lessonStatement = input.matchedExpectation
      ? `[${safeOrigin}] Operation "${operationRef}" on "${subjectRef}" behaved as expected (${input.actualOutcome}).`
      : `[${safeOrigin}] Operation "${operationRef}" on "${subjectRef}" diverged from expectation (${input.actualOutcome}); review constraints or revalidate before retry.`;

    const lesson: ReflectionLessonRecord = {
      lessonId: `les_${crypto.randomBytes(6).toString('hex')}`,
      domain: input.domain.trim() || 'general',
      subjectRef,
      operationRef,
      recommendationId: input.recommendationId,
      hypothesisId: input.hypothesisId,
      expectedOutcome: input.expectedOutcome.trim(),
      actualOutcome: input.actualOutcome.trim(),
      matchedExpectation: input.matchedExpectation,
      varianceSummary,
      lessonStatement,
      epistemicOrigin: safeOrigin,
      confidence: clampConfidence(confidence),
      scope: input.scope?.trim() || `${input.domain.trim() || 'general'}:${subjectRef}`,
      recordedAt: now,
      validUntilIso: input.validUntilIso,
      stale: false,
      sourceProvenance: input.sourceProvenance.trim() || 'operational_reflection',
      grantsAuthority: false,
    };

    this.lessons.set(lesson.lessonId, lesson);
    await this.deps.storage.set(GIL_LESSONS_NS, lesson.lessonId, lesson);
    await this.pruneMapIfNeeded(this.lessons, GIL_LESSONS_NS, (a, b) => b.recordedAt.localeCompare(a.recordedAt));

    // Also record a direct observation capturing the operational outcome
    await this.recordObservation({
      domain: lesson.domain,
      subjectRef: lesson.subjectRef,
      attributeKey: `outcome:${lesson.operationRef}`,
      statement: lesson.lessonStatement,
      structuredValue: {
        matchedExpectation: lesson.matchedExpectation,
        expectedOutcome: lesson.expectedOutcome,
        actualOutcome: lesson.actualOutcome,
      },
      epistemicOrigin: safeOrigin,
      sourceKind: 'operational_event',
      sourceAdapterId: 'adapter.sosc.operational_reflection',
      sourceActorId: input.actorId ?? 'sosc.gil.reflection',
      confidence: lesson.confidence,
      scope: lesson.scope,
    });

    return lesson;
  }

  /**
   * Automatic hook invoked when CAB, UECL, or Orchestration finishes an authorized operation.
   */
  async ingestOperationalOutcome(evt: {
    sourceSubsystem: 'cab' | 'uecl' | 'orchestration';
    subjectRef: string;
    operationRef: string;
    succeeded: boolean;
    summary: string;
    errorCode?: string;
    errorMessage?: string;
    durationMs?: number;
  }): Promise<ReflectionLessonRecord> {
    return this.reflectOnOutcome({
      domain: 'operations',
      subjectRef: evt.subjectRef,
      operationRef: evt.operationRef,
      expectedOutcome: `Authorized operation "${evt.operationRef}" succeeds via ${evt.sourceSubsystem}.`,
      actualOutcome: evt.errorMessage ? `${evt.summary} (${evt.errorMessage})` : evt.summary,
      matchedExpectation: evt.succeeded,
      epistemicOrigin: 'directly_observed',
      sourceProvenance: `${evt.sourceSubsystem}_outcome_hook`,
      actorId: `sosc.${evt.sourceSubsystem}`,
    });
  }

  listLessons(filters?: { subjectRef?: string; includeStale?: boolean; limit?: number }): ReflectionLessonRecord[] {
    let list = Array.from(this.lessons.values());
    if (filters?.subjectRef) {
      list = list.filter((l) => l.subjectRef.toLowerCase().includes(filters.subjectRef!.toLowerCase()));
    }
    if (filters?.includeStale === false) {
      list = list.filter((l) => !l.stale);
    }
    list.sort((a, b) => b.recordedAt.localeCompare(a.recordedAt));
    return list.slice(0, filters?.limit ?? 80);
  }

  /**
   * Explicitly detects and flags stale (expired TTL) or contradictory knowledge across
   * observations, hypotheses, and lessons so outdated information is never treated as current.
   */
  async reevaluateStaleAndContradictoryKnowledge(nowIso = new Date().toISOString()): Promise<ReevaluationReport> {
    const nowMs = Date.parse(nowIso);
    let newlyMarkedStaleObservations = 0;
    let newlyMarkedStaleHypotheses = 0;
    let newlyMarkedStaleLessons = 0;
    const revalidationItems: ReevaluationReport['revalidationItems'] = [];

    for (const obs of this.observations.values()) {
      if (!obs.stale && obs.validUntilIso && Date.parse(obs.validUntilIso) <= nowMs) {
        const updated: ObservationRecord = {
          ...obs,
          stale: true,
          staleReason: `Validity window expired at ${obs.validUntilIso}.`,
          confidence: clampConfidence(obs.confidence * 0.5),
        };
        this.observations.set(updated.observationId, updated);
        await this.deps.storage.set(GIL_OBSERVATIONS_NS, updated.observationId, updated);
        newlyMarkedStaleObservations++;
        revalidationItems.push({
          kind: 'observation',
          id: updated.observationId,
          subjectRef: updated.subjectRef,
          reason: updated.staleReason!,
        });
      }
    }

    // Count contradiction pairs and flag supported hypotheses whose linked observations became stale or contradicted
    const seenPairs = new Set<string>();
    for (const obs of this.observations.values()) {
      for (const otherId of obs.contradictsObservationIds) {
        const pairKey = [obs.observationId, otherId].sort().join(':');
        if (!seenPairs.has(pairKey)) {
          seenPairs.add(pairKey);
          revalidationItems.push({
            kind: 'observation',
            id: obs.observationId,
            subjectRef: obs.subjectRef,
            reason: `Contradicts observation ${otherId} on "${obs.attributeKey}".`,
          });
        }
      }
    }

    for (const hyp of this.hypotheses.values()) {
      const expired = Boolean(hyp.validUntilIso && Date.parse(hyp.validUntilIso) <= nowMs);
      const hasContradictedObs = hyp.linkedObservationIds.some(
        (id) => (this.observations.get(id)?.contradictsObservationIds.length ?? 0) > 0
      );
      const hasStaleObs = hyp.linkedObservationIds.some((id) => this.observations.get(id)?.stale);

      if (!hyp.stale && (expired || hasContradictedObs || hasStaleObs)) {
        const reason = expired
          ? `Hypothesis validity expired at ${hyp.validUntilIso}.`
          : hasContradictedObs
            ? 'One or more linked observations are now contradicted by newer evidence.'
            : 'One or more linked observations have become stale and require revalidation.';
        const updated: HypothesisRecord = {
          ...hyp,
          stale: true,
          staleReason: reason,
          status: 'stale_revalidation_required',
          confidence: clampConfidence(Math.min(hyp.confidence, 0.45)),
          updatedAt: nowIso,
        };
        this.hypotheses.set(updated.hypothesisId, updated);
        await this.deps.storage.set(GIL_HYPOTHESES_NS, updated.hypothesisId, updated);
        newlyMarkedStaleHypotheses++;
        revalidationItems.push({
          kind: 'hypothesis',
          id: updated.hypothesisId,
          subjectRef: updated.subjectRef,
          reason,
        });
      }
    }

    for (const lesson of this.lessons.values()) {
      if (!lesson.stale && lesson.validUntilIso && Date.parse(lesson.validUntilIso) <= nowMs) {
        const updated: ReflectionLessonRecord = {
          ...lesson,
          stale: true,
          staleReason: `Lesson validity expired at ${lesson.validUntilIso}; revalidate before relying on it.`,
          confidence: clampConfidence(lesson.confidence * 0.5),
        };
        this.lessons.set(updated.lessonId, updated);
        await this.deps.storage.set(GIL_LESSONS_NS, updated.lessonId, updated);
        newlyMarkedStaleLessons++;
        revalidationItems.push({
          kind: 'lesson',
          id: updated.lessonId,
          subjectRef: updated.subjectRef,
          reason: updated.staleReason!,
        });
      }
    }

    return {
      evaluatedAt: nowIso,
      newlyMarkedStaleObservations,
      newlyMarkedStaleHypotheses,
      newlyMarkedStaleLessons,
      contradictionPairsDetected: seenPairs.size,
      revalidationItems,
    };
  }

  // ---------------------------------------------------------------------------
  // Optional Conceptual Cycle Sessions (Interruptible at Any Stage)
  // ---------------------------------------------------------------------------
  async startIntelligenceCycle(input: {
    domain: string;
    subjectRef: string;
    objective: string;
    readOnlyMode?: boolean;
    actorId?: string;
  }): Promise<IntelligenceCycleSession> {
    const now = new Date().toISOString();
    const cycle: IntelligenceCycleSession = {
      cycleId: `cyc_${crypto.randomBytes(6).toString('hex')}`,
      domain: input.domain.trim() || 'general',
      subjectRef: input.subjectRef.trim(),
      objective: input.objective.trim(),
      readOnlyMode: input.readOnlyMode ?? true,
      currentStage: 'observe',
      completedStages: [],
      status: 'active',
      createdBy: input.actorId?.trim() || 'operator',
      createdAt: now,
      updatedAt: now,
      observationIds: [],
      hypothesisIds: [],
      collaborativeSessionIds: [],
      recommendationIds: [],
      lessonIds: [],
      stageNotes: [
        {
          stage: 'observe',
          timestamp: now,
          actorId: input.actorId?.trim() || 'operator',
          note: `Cycle started (${input.readOnlyMode !== false ? 'read-only advisory mode' : 'operator-supervised coordination mode'}).`,
        },
      ],
    };
    this.cycles.set(cycle.cycleId, cycle);
    await this.deps.storage.set(GIL_CYCLES_NS, cycle.cycleId, cycle);
    return cycle;
  }

  async advanceIntelligenceCycle(
    cycleId: string,
    input: {
      nextStage: IntelligenceCycleStage;
      note: string;
      pauseForHuman?: boolean;
      actorId?: string;
    }
  ): Promise<IntelligenceCycleSession> {
    const existing = this.cycles.get(cycleId);
    if (!existing) throw new Error(`Intelligence cycle "${cycleId}" not found.`);
    if (existing.status === 'terminated_by_operator') {
      throw new Error(`Intelligence cycle "${cycleId}" has already been terminated.`);
    }
    if (!INTELLIGENCE_CYCLE_STAGES.includes(input.nextStage)) {
      throw new Error(`Invalid cycle stage "${input.nextStage}".`);
    }
    if (existing.readOnlyMode && input.nextStage === 'coordinate') {
      throw new Error('Read-only intelligence cycle cannot enter the coordinate stage; terminate or switch to operator-approved workflow.');
    }

    const now = new Date().toISOString();
    const completedStages = Array.from(new Set([...existing.completedStages, existing.currentStage]));
    const updated: IntelligenceCycleSession = {
      ...existing,
      currentStage: input.nextStage,
      completedStages,
      status: input.pauseForHuman ? 'paused_for_human' : input.nextStage === 'learn' ? 'completed_advisory' : 'active',
      updatedAt: now,
      stageNotes: [
        ...existing.stageNotes,
        {
          stage: input.nextStage,
          timestamp: now,
          actorId: input.actorId?.trim() || 'operator',
          note: input.note.trim() || `Advanced to ${input.nextStage}.`,
        },
      ],
    };
    this.cycles.set(updated.cycleId, updated);
    await this.deps.storage.set(GIL_CYCLES_NS, updated.cycleId, updated);
    return updated;
  }

  async terminateIntelligenceCycle(
    cycleId: string,
    reason: string,
    actorId = 'operator'
  ): Promise<IntelligenceCycleSession> {
    const existing = this.cycles.get(cycleId);
    if (!existing) throw new Error(`Intelligence cycle "${cycleId}" not found.`);
    const now = new Date().toISOString();
    const updated: IntelligenceCycleSession = {
      ...existing,
      status: 'terminated_by_operator',
      terminationReason: reason.trim() || 'Terminated by operator.',
      updatedAt: now,
      stageNotes: [
        ...existing.stageNotes,
        {
          stage: existing.currentStage,
          timestamp: now,
          actorId,
          note: `Cycle terminated at stage "${existing.currentStage}": ${reason.trim() || 'Operator stop.'}`,
        },
      ],
    };
    this.cycles.set(updated.cycleId, updated);
    await this.deps.storage.set(GIL_CYCLES_NS, updated.cycleId, updated);
    return updated;
  }

  listCycles(limit = 30): IntelligenceCycleSession[] {
    return Array.from(this.cycles.values())
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .slice(0, limit);
  }

  // ---------------------------------------------------------------------------
  // Pending Approvals Aggregator (EAC + ARE + GIL Recommendations)
  // ---------------------------------------------------------------------------
  listPendingApprovals(): PendingApprovalSummary[] {
    const approvals: PendingApprovalSummary[] = [];

    if (this.deps.eac) {
      for (const exec of this.deps.eac.listExecutions(60)) {
        if (exec.status === 'awaiting_approval') {
          const targets = Array.from(
            new Set(
              exec.stepsRequested
                .map((s) => s.targetSystemId || s.targetNodeId || s.actionId)
                .filter(Boolean)
            )
          );
          approvals.push({
            approvalId: exec.executionId,
            sourceSubsystem: 'eac',
            title: exec.title || exec.intentSummary,
            targetRef: targets.join(', ') || 'local',
            riskOrReason: exec.intentSummary || 'Requires explicit EAC operator approval.',
            requestedAt: exec.createdAt,
            status: exec.status,
          });
        }
      }
    }

    if (this.deps.operations) {
      for (const routine of this.deps.operations.are.listRoutines()) {
        if (routine.state === 'pending_approval') {
          approvals.push({
            approvalId: routine.routineId,
            sourceSubsystem: 'are',
            title: routine.name,
            targetRef: routine.steps[0]?.compileRequest.operationKey ?? routine.steps[0]?.name ?? 'routine',
            riskOrReason: `Autonomous routine (${routine.trigger.kind}) awaiting explicit operator approval.`,
            requestedAt: routine.createdAt,
            status: routine.state,
          });
        }
      }
    }

    for (const rec of this.recommendations.values()) {
      if (rec.status === 'awaiting_operator_approval') {
        approvals.push({
          approvalId: rec.recommendationId,
          sourceSubsystem: 'gil_recommendation',
          title: rec.recommendedActionSummary,
          targetRef: rec.subjectRef,
          riskOrReason: `Risk: ${rec.criteria.riskAndUncertainty.riskLevel} · Objective: ${rec.objective}`,
          requestedAt: rec.createdAt,
          status: rec.status,
        });
      }
    }

    return approvals.sort((a, b) => b.requestedAt.localeCompare(a.requestedAt));
  }

  // ---------------------------------------------------------------------------
  // Unified GIL Overview Snapshot for Console & API
  // ---------------------------------------------------------------------------
  getOverview() {
    const environment = this.buildEnvironmentUnderstanding();
    const observations = this.listObservations({ limit: 80 });
    const hypotheses = this.listHypotheses().slice(0, 60);
    const recommendations = this.listRecommendations(40);
    const lessons = this.listLessons({ limit: 60 });
    const pendingApprovals = this.listPendingApprovals();
    const cycles = this.listCycles(20);

    return {
      generatedAt: new Date().toISOString(),
      architecturalPrinciple: 'Intelligence is general. Authority is specific. Execution is controlled.',
      conceptualCycle: INTELLIGENCE_CYCLE_STAGES,
      environment,
      domainAdapters: this.listDomainAdapters(),
      observations,
      hypotheses,
      recommendations,
      lessons,
      pendingApprovals,
      cycles,
      summary: {
        directObservationsCount: observations.filter((o) => o.isDirectObservation).length,
        inferredOrSimulatedObservationsCount: observations.filter((o) => !o.isDirectObservation).length,
        staleObservationsCount: observations.filter((o) => o.stale).length,
        openHypothesesCount: hypotheses.filter((h) => h.status === 'open' || h.status === 'verification_requested').length,
        verifiedHypothesesCount: hypotheses.filter((h) => h.epistemicOrigin === 'verified').length,
        recommendationsCount: recommendations.length,
        pendingApprovalsCount: pendingApprovals.length,
        lessonsCount: lessons.length,
        activeCyclesCount: cycles.filter((c) => c.status === 'active' || c.status === 'paused_for_human').length,
      },
    };
  }

  private async pruneMapIfNeeded<T>(
    map: Map<string, T>,
    namespace: string,
    sortDesc: (a: T, b: T) => number
  ): Promise<void> {
    if (map.size <= MAX_RECORDS) return;
    const entries = Array.from(map.entries()).sort((a, b) => sortDesc(a[1], b[1]));
    for (const [id] of entries.slice(MAX_RECORDS)) {
      map.delete(id);
      await this.deps.storage.delete(namespace, id);
    }
  }
}
