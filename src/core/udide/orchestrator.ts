import crypto from 'node:crypto';
import { ManufacturerCapabilityRegistry, OEM_USB_PROFILE_REGISTRY, UniversalDeviceCapabilityRegistry } from '../discovery/index.js';
import { OperationalIntelligenceCoordinator } from '../operations/index.js';
import { SecurityEngine } from '../security/engine.js';
import { StorageAdapter } from '../storage/storage.js';
import { UniversalProtocolFabric } from '../upf/index.js';
import { UdideEvidenceEngine } from './evidence-engine.js';
import { UniversalTechnicalKnowledgeIndex } from './knowledge-index.js';
import { PersistentOperationalMemory } from './operational-memory.js';
import {
  AcademicArxivProvider,
  ArchiveWaybackProvider,
  DiscoveryProviderRegistry,
  GitHubRepositoryProvider,
  GoogleWebSearchProvider,
  InternalSoSCKnowledgeProvider,
  LinuxKernelAospProvider,
  ManufacturerDocsProvider,
  StandardsAndRfcProvider,
  UdideDiscoveryProvider,
} from './providers.js';
import {
  DEFAULT_UDIDE_SECURITY_POLICY,
  sanitizeExternalText,
  UdideAccessGovernor,
} from './security-sanitizer.js';
import {
  AdaptiveDiscoveryRequest,
  AdaptiveDiscoveryResult,
  ALL_RESEARCH_DIMENSIONS,
  CompatibilityRecommendation,
  CrossReferenceConflict,
  CrossReferenceReport,
  DeviceResearchRequest,
  DiscoveryQuery,
  EvidenceCitation,
  EvidenceState,
  KnowledgeConsultationResult,
  KnowledgeEntity,
  OperationalKnowledgeRecord,
  ProviderQueryOutcome,
  RawDiscoveryItem,
  ResearchDimension,
  ResearchSession,
  UdideFetchFn,
} from './types.js';

const SESSIONS_NS = 'udide_research_sessions';

function normalizeUrlKey(url?: string): string | undefined {
  if (!url) return undefined;
  try {
    const u = new URL(url);
    return `${u.hostname.toLowerCase()}${u.pathname.replace(/\/+$/, '').toLowerCase()}`;
  } catch {
    return url.trim().toLowerCase();
  }
}

function computeByteEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const freq = new Array<number>(256).fill(0);
  for (const byte of buf) freq[byte] = (freq[byte] ?? 0) + 1;
  let entropy = 0;
  for (const count of freq) {
    if (count === 0) continue;
    const p = count / buf.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

export interface UdideDependencies {
  storage: StorageAdapter;
  security: SecurityEngine;
  udcr: UniversalDeviceCapabilityRegistry;
  ecosystemRegistry: ManufacturerCapabilityRegistry;
  upf: UniversalProtocolFabric;
  operations?: OperationalIntelligenceCoordinator;
  fetchFn?: UdideFetchFn;
  skipDnsLookup?: boolean;
}

/**
 * Universal Device Intelligence & Discovery Engine (UDIDE)
 *
 * Coordinated research, multi-source discovery, impartial cross-referencing,
 * Universal Technical Knowledge Index (UTKI), 7+3-state Evidence Engine,
 * Persistent Operational Memory, and Adaptive Unknown-Device read-only analysis.
 *
 * Strictly separated from execution authority: NEVER executes live hardware commands
 * or bypasses SecurityEngine / SDIM / URAL / CAB / UECL.
 */
export class UniversalDeviceDiscoveryEngine {
  readonly governor: UdideAccessGovernor;
  readonly providers: DiscoveryProviderRegistry;
  readonly knowledge: UniversalTechnicalKnowledgeIndex;
  readonly evidence: UdideEvidenceEngine;
  readonly operationalMemory: PersistentOperationalMemory;

  private readonly storage: StorageAdapter;
  private readonly security: SecurityEngine;
  private readonly udcr: UniversalDeviceCapabilityRegistry;
  private readonly ecosystemRegistry: ManufacturerCapabilityRegistry;
  private readonly upf: UniversalProtocolFabric;
  private readonly operations?: OperationalIntelligenceCoordinator;
  private readonly sessions = new Map<string, ResearchSession>();

  constructor(deps: UdideDependencies) {
    this.storage = deps.storage;
    this.security = deps.security;
    this.udcr = deps.udcr;
    this.ecosystemRegistry = deps.ecosystemRegistry;
    this.upf = deps.upf;
    this.operations = deps.operations;

    this.governor = new UdideAccessGovernor({
      policy: DEFAULT_UDIDE_SECURITY_POLICY,
      fetchFn: deps.fetchFn,
      skipDnsLookup: deps.skipDnsLookup,
    });
    this.knowledge = new UniversalTechnicalKnowledgeIndex(deps.storage);
    this.evidence = new UdideEvidenceEngine(deps.storage);
    this.operationalMemory = new PersistentOperationalMemory(deps.storage);

    this.providers = new DiscoveryProviderRegistry();
    this.providers.register(
      new InternalSoSCKnowledgeProvider({
        udcr: deps.udcr,
        ecosystemRegistry: deps.ecosystemRegistry,
        upf: deps.upf,
        operations: deps.operations,
      })
    );
    this.providers.register(new GitHubRepositoryProvider(this.governor));
    this.providers.register(new LinuxKernelAospProvider(this.governor));
    this.providers.register(new StandardsAndRfcProvider(this.governor));
    this.providers.register(new AcademicArxivProvider(this.governor));
    this.providers.register(new ArchiveWaybackProvider(this.governor));
    this.providers.register(new ManufacturerDocsProvider(this.governor, deps.ecosystemRegistry));
    this.providers.register(new GoogleWebSearchProvider(this.governor));
  }

  async hydrate(): Promise<void> {
    await Promise.all([
      this.knowledge.hydrate(),
      this.evidence.hydrate(),
      this.operationalMemory.hydrate(),
    ]);
    const savedSessions = await this.storage.list<ResearchSession>(SESSIONS_NS);
    this.sessions.clear();
    for (const s of savedSessions) {
      if (s?.sessionId) this.sessions.set(s.sessionId, s);
    }
  }

  registerProvider(provider: UdideDiscoveryProvider): void {
    this.providers.register(provider);
  }

  listSessions(limit = 40): ResearchSession[] {
    return Array.from(this.sessions.values())
      .sort((a, b) => b.startedAt.localeCompare(a.startedAt))
      .slice(0, limit);
  }

  getSession(sessionId: string): ResearchSession | undefined {
    return this.sessions.get(sessionId);
  }

  /**
   * Executes parallel multi-provider discovery with deduplication, conflict detection,
   * and honest coverage reporting.
   */
  async universalSearch(
    query: DiscoveryQuery,
    actorId = 'operator.console'
  ): Promise<ResearchSession> {
    const cleanQuery = sanitizeExternalText(query.query ?? '', 260).text;
    const dimensions: ResearchDimension[] =
      query.dimensions && query.dimensions.length > 0 ? query.dimensions : [...ALL_RESEARCH_DIMENSIONS];

    const selectedProviders = this.providers.selectProviders({
      providerIds: query.providerIds,
      dimensions,
    });

    const startedAt = new Date().toISOString();
    const settled = await Promise.allSettled(
      selectedProviders.map((p) =>
        p.search({
          ...query,
          query: cleanQuery,
          dimensions,
        })
      )
    );

    const providerOutcomes: ProviderQueryOutcome[] = [];
    const allRawItems: RawDiscoveryItem[] = [];

    for (let i = 0; i < settled.length; i++) {
      const res = settled[i]!;
      const provider = selectedProviders[i]!;
      if (res.status === 'fulfilled') {
        providerOutcomes.push(res.value.outcome);
        allRawItems.push(...res.value.items);
      } else {
        const desc = provider.getDescriptor();
        providerOutcomes.push({
          providerId: desc.providerId,
          providerName: desc.displayName,
          channelKind: desc.channelKind,
          status: 'error',
          itemCount: 0,
          latencyMs: 0,
          message: `Provider threw error: ${(res.reason as Error)?.message ?? 'unknown error'}`,
          honestCoverageNote: 'Provider failed during execution and contributed 0 findings.',
        });
      }
    }

    const { deduplicated, duplicatesRemoved } = this.deduplicateItems(allRawItems);
    const crossReference = this.crossReferenceItems(deduplicated, query);
    const honestLimitations = this.buildHonestLimitations(providerOutcomes);

    const session: ResearchSession = {
      sessionId: `rsess_${crypto.randomBytes(6).toString('hex')}`,
      kind: 'universal_search',
      querySummary:
        cleanQuery ||
        [query.manufacturer, query.model, query.chipset, query.usbVendorId, query.protocolHint]
          .filter(Boolean)
          .join(' ') ||
        'Universal Discovery Query',
      actorId,
      startedAt,
      completedAt: new Date().toISOString(),
      dimensions,
      providerOutcomes,
      rawItemCount: allRawItems.length,
      deduplicatedItems: deduplicated,
      crossReference: {
        ...crossReference,
        totalRawItems: allRawItems.length,
        deduplicatedCount: deduplicated.length,
        duplicatesRemoved,
      },
      affectedEntityIds: [],
      createdClaimIds: [],
      honestLimitations,
    };

    this.sessions.set(session.sessionId, session);
    await this.storage.set(SESSIONS_NS, session.sessionId, session);

    await this.security.recordAudit({
      category: 'orchestration',
      actorId,
      action: 'udide_universal_search',
      outcome: 'recorded',
      details: {
        sessionId: session.sessionId,
        query: session.querySummary,
        providersQueried: providerOutcomes.length,
        deduplicatedCount: deduplicated.length,
        conflictsDetected: session.crossReference.conflicts.length,
      },
    });

    return session;
  }

  /**
   * Full Device Identification, Fingerprint Expansion, Multi-Source Research & UTKI Indexing.
   */
  async researchDevice(req: DeviceResearchRequest): Promise<{
    session: ResearchSession;
    entity: KnowledgeEntity;
    compatibility: CompatibilityRecommendation;
    consultation: KnowledgeConsultationResult;
  }> {
    const actorId = req.actorId?.trim() || 'operator.console';
    let manufacturer = req.manufacturer?.trim();
    let model = req.model?.trim();
    let usbVendorId = req.usbVendorId?.trim()?.toLowerCase().replace(/^0x/, '');
    let usbProductId = req.usbProductId?.trim()?.toLowerCase().replace(/^0x/, '');
    let chipset = req.chipset?.trim();
    let udcrDeviceId = req.udcrDeviceId?.trim();
    const initialInterfaces = new Set<string>();
    const initialProtocols = new Set<string>();

    // Hydrate fingerprint from live UDCR record if linked
    if (udcrDeviceId) {
      const udcrDev = this.udcr.getDevice(udcrDeviceId);
      if (udcrDev) {
        manufacturer = manufacturer || udcrDev.manufacturer;
        model = model || udcrDev.model || udcrDev.displayName;
        usbVendorId = usbVendorId || udcrDev.hardwareIdentifiers.usbVendorIdHex?.toLowerCase();
        usbProductId = usbProductId || udcrDev.hardwareIdentifiers.usbProductIdHex?.toLowerCase();
        for (const iface of udcrDev.availableInterfaces) initialInterfaces.add(iface);
        for (const proto of udcrDev.supportedProtocols) initialProtocols.add(proto);
      }
    }

    // Expand USB VID/PID via OEM USB Registry
    if (usbVendorId && OEM_USB_PROFILE_REGISTRY[usbVendorId]) {
      const oem = OEM_USB_PROFILE_REGISTRY[usbVendorId]!;
      manufacturer = manufacturer || oem.manufacturer;
      if (usbProductId && oem.productMap[usbProductId]) {
        model = model || oem.productMap[usbProductId]!.model;
        for (const p of oem.productMap[usbProductId]!.protocols) initialProtocols.add(p);
      }
      for (const p of oem.defaultProtocols) initialProtocols.add(p);
      initialInterfaces.add('USB');
    }

    const queryText = [req.query, manufacturer, model, chipset, req.protocolHint]
      .filter(Boolean)
      .join(' ')
      .trim();

    if (!queryText && !usbVendorId) {
      throw new Error('Device research requires at least a query, manufacturer/model, chipset, udcrDeviceId, or usbVendorId.');
    }

    // Step 1: Consult existing persistent knowledge first
    const preConsultation = this.consultKnowledgeForDevice({
      deviceRef: udcrDeviceId || model || queryText,
      manufacturer,
      model,
      usbVendorId,
      chipset,
      hardwareRevision: req.hardwareRevision,
      firmwareVersion: req.firmwareVersion,
    });

    // Step 2: Execute multi-channel discovery
    const session = await this.universalSearch(
      {
        query: queryText || `USB VID ${usbVendorId}`,
        manufacturer,
        model,
        productId: req.productId,
        usbVendorId,
        usbProductId,
        chipset,
        protocolHint: req.protocolHint,
        dimensions: req.dimensions,
        providerIds: req.providerIds,
      },
      actorId
    );
    session.kind = 'device_research';

    // Step 3: Merge extracted evidence into UTKI Device Entity
    const collectedProtocols = new Set<string>(initialProtocols);
    const collectedInterfaces = new Set<string>(initialInterfaces);
    const collectedSdks = new Set<string>();
    const collectedDrivers = new Set<string>();
    const detectedIsas = new Set<string>();
    const citations: EvidenceCitation[] = [];

    for (const item of session.deduplicatedItems) {
      for (const p of item.extractedMetadata.protocols ?? []) collectedProtocols.add(p);
      for (const i of item.extractedMetadata.interfaces ?? []) collectedInterfaces.add(i);
      for (const s of item.extractedMetadata.sdksOrDrivers ?? []) {
        if (item.channelKind === 'code_repository' || item.channelKind === 'kernel_os_source') {
          collectedDrivers.add(s);
        } else {
          collectedSdks.add(s);
        }
      }
      if (item.extractedMetadata.architectureIsa) detectedIsas.add(item.extractedMetadata.architectureIsa);
      if (!chipset && item.extractedMetadata.chipset) chipset = item.extractedMetadata.chipset;
      if (!manufacturer && item.extractedMetadata.manufacturer) manufacturer = item.extractedMetadata.manufacturer;
      if (!usbVendorId && item.extractedMetadata.usbVendorId) usbVendorId = item.extractedMetadata.usbVendorId;

      citations.push({
        citationId: `cit_${crypto.randomBytes(5).toString('hex')}`,
        providerId: item.providerId,
        providerName: item.providerName,
        channelKind: item.channelKind,
        sourceAuthority: item.sourceAuthority,
        title: item.title,
        url: item.url,
        license: item.license,
        retrievedAt: item.retrievedAt,
        provenanceHash: item.provenanceHash,
        excerpt: item.summary.slice(0, 260),
      });
    }

    const physicalInterfaces: string[] = [];
    const wirelessInterfaces: string[] = [];
    const diagnosticInterfaces: string[] = [];
    for (const iface of collectedInterfaces) {
      const lower = iface.toLowerCase();
      if (['ble', 'bluetooth', 'bluetooth_classic', 'wifi', 'wi-fi', 'nfc', 'zigbee', 'thread', 'lorawan'].includes(lower)) {
        wirelessInterfaces.push(iface);
      } else if (['jtag', 'swd', 'adb', 'fastboot', 'wireless_adb', 'serial_uart'].includes(lower)) {
        diagnosticInterfaces.push(iface);
      } else {
        physicalInterfaces.push(iface);
      }
    }

    const entityName = [manufacturer, model].filter(Boolean).join(' ').trim() || queryText || `Device ${usbVendorId}`;
    const initialState: Exclude<EvidenceState, 'VERIFIED'> =
      session.crossReference.conflicts.length > 0
        ? 'CONFLICTING'
        : session.crossReference.distinctProvidersContributed >= 2
          ? 'CORROBORATED'
          : citations.some((c) => c.sourceAuthority === 'standards_body' || c.sourceAuthority === 'manufacturer')
            ? 'DOCUMENTED'
            : citations.length > 0
              ? 'DISCOVERED'
              : 'UNKNOWN';

    const { entity } = await this.knowledge.upsertEntity({
      type: 'device',
      name: entityName,
      summary:
        session.deduplicatedItems[0]?.summary ||
        `Device intelligence profile compiled across ${session.providerOutcomes.length} discovery channel(s).`,
      manufacturer,
      model,
      productId: req.productId,
      hardwareRevision: req.hardwareRevision,
      chipset,
      architectureIsa: Array.from(detectedIsas)[0],
      osName: req.osName,
      firmwareVersion: req.firmwareVersion,
      usbVendorId,
      usbProductId,
      physicalInterfaces,
      wirelessInterfaces,
      diagnosticInterfaces,
      protocols: Array.from(collectedProtocols),
      sdksAndApis: Array.from(collectedSdks),
      driversAndLibraries: Array.from(collectedDrivers),
      evidenceState: initialState,
      citations,
      linkedSoSCIds: { udcrDeviceId },
      actorId,
      changeSummary: `Multi-source research session ${session.sessionId} (${session.deduplicatedItems.length} deduplicated finding(s)).`,
    });

    // Step 4: Record structured evidence claims per extracted finding
    const createdClaimIds: string[] = [];
    for (const item of session.deduplicatedItems.slice(0, 20)) {
      const cit: EvidenceCitation = {
        citationId: `cit_${crypto.randomBytes(5).toString('hex')}`,
        providerId: item.providerId,
        providerName: item.providerName,
        channelKind: item.channelKind,
        sourceAuthority: item.sourceAuthority,
        title: item.title,
        url: item.url,
        license: item.license,
        retrievedAt: item.retrievedAt,
        provenanceHash: item.provenanceHash,
        excerpt: item.summary.slice(0, 220),
      };

      const attrPairs: Array<[string, string | undefined]> = [
        ['manufacturer', item.extractedMetadata.manufacturer],
        ['chipset', item.extractedMetadata.chipset],
        ['architecture_isa', item.extractedMetadata.architectureIsa],
        ['usb_vendor_id', item.extractedMetadata.usbVendorId],
      ];
      for (const [k, v] of attrPairs) {
        if (!v) continue;
        const claim = await this.evidence.recordClaim({
          entityId: entity.entityId,
          attributeKey: k,
          value: v,
          citation: cit,
        });
        createdClaimIds.push(claim.claimId);
      }
      for (const proto of (item.extractedMetadata.protocols ?? []).slice(0, 3)) {
        const claim = await this.evidence.recordClaim({
          entityId: entity.entityId,
          attributeKey: 'protocol_support',
          value: proto,
          citation: cit,
        });
        createdClaimIds.push(claim.claimId);
      }
    }

    // Record explicit UNKNOWN gap claims for missing key technical attributes
    if (!entity.chipset) {
      const gap = await this.evidence.recordGapClaim({
        entityId: entity.entityId,
        attributeKey: 'chipset',
        state: 'UNKNOWN',
        reason: 'Processor/chipset was not confirmed by available discovery sources.',
      });
      createdClaimIds.push(gap.claimId);
    }
    if (!entity.firmwareVersion) {
      const gap = await this.evidence.recordGapClaim({
        entityId: entity.entityId,
        attributeKey: 'firmware_version',
        state: 'UNKNOWN',
        reason: 'Firmware version not observed or provided.',
      });
      createdClaimIds.push(gap.claimId);
    }

    // Step 5: Create relational edges to chipset / shared-component entities (strictly non-assuming)
    const affectedEntityIds = [entity.entityId];
    if (entity.chipset) {
      const { entity: chipEntity } = await this.knowledge.upsertEntity({
        type: 'chipset',
        name: entity.chipset,
        chipset: entity.chipset,
        architectureIsa: entity.architectureIsa,
        evidenceState: 'DISCOVERED',
        actorId,
        changeSummary: `Linked chipset from device research for ${entity.name}.`,
      });
      affectedEntityIds.push(chipEntity.entityId);
      await this.knowledge.linkEntities({
        fromEntityId: entity.entityId,
        toEntityId: chipEntity.entityId,
        relationType: 'USES_CHIPSET',
        evidenceState: 'DISCOVERED',
        rationale: `Chipset "${entity.chipset}" associated during research session ${session.sessionId}.`,
      });
    }

    const sharedMatches = this.knowledge.findSharedComponentMatches({
      excludeEntityId: entity.entityId,
      chipset: entity.chipset,
      usbVendorId: entity.usbVendorId,
      protocols: entity.protocols,
    });
    for (const match of sharedMatches.slice(0, 5)) {
      await this.knowledge.linkEntities({
        fromEntityId: entity.entityId,
        toEntityId: match.entity.entityId,
        relationType: 'SHARES_COMPONENT_WITH',
        inheritedHypothesis: true,
        rationale: match.inheritedHypothesisNote,
      });
    }

    const syncedState = this.evidence.computeAggregateEntityState(entity.entityId, initialState);
    const finalEntity = (await this.knowledge.syncEntityEvidenceState(entity.entityId, syncedState, actorId)) ?? entity;

    session.affectedEntityIds = affectedEntityIds;
    session.createdClaimIds = Array.from(new Set(createdClaimIds));
    this.sessions.set(session.sessionId, session);
    await this.storage.set(SESSIONS_NS, session.sessionId, session);

    const compatibility = this.getCompatibilityRecommendations(finalEntity.entityId);
    return {
      session,
      entity: finalEntity,
      compatibility,
      consultation: preConsultation,
    };
  }

  /**
   * 10-Step Pre-Operation Knowledge Reuse & Consultation Workflow.
   * Consults persistent Device, Protocol, Connection, and Operational stores plus LIVE
   * SecurityEngine authority checks. Historical records NEVER grant current permission.
   */
  consultKnowledgeForDevice(params: {
    deviceRef: string;
    manufacturer?: string;
    model?: string;
    usbVendorId?: string;
    chipset?: string;
    hardwareRevision?: string;
    firmwareVersion?: string;
    subjectSystemId?: string;
  }): KnowledgeConsultationResult {
    const ref = params.deviceRef.trim();
    const candidates = this.knowledge.listEntities({ type: 'device' });
    const matchedEntity = candidates.find(
      (e) =>
        e.entityId === ref ||
        e.linkedSoSCIds.udcrDeviceId === ref ||
        e.name.toLowerCase() === ref.toLowerCase() ||
        (params.model && e.model?.toLowerCase() === params.model.toLowerCase()) ||
        (params.usbVendorId && e.usbVendorId?.toLowerCase() === params.usbVendorId.toLowerCase())
    );

    const revalidationReasons: string[] = [];
    let revisionDriftDetected = false;
    let revisionDriftNote: string | undefined;

    if (matchedEntity) {
      if (params.hardwareRevision && matchedEntity.hardwareRevision && params.hardwareRevision !== matchedEntity.hardwareRevision) {
        revisionDriftDetected = true;
        const msg = `Hardware revision differs from stored profile (${matchedEntity.hardwareRevision} vs ${params.hardwareRevision}).`;
        revisionDriftNote = msg;
        revalidationReasons.push(msg);
      }
      if (params.firmwareVersion && matchedEntity.firmwareVersion && params.firmwareVersion !== matchedEntity.firmwareVersion) {
        revisionDriftDetected = true;
        const msg = `Firmware version differs from stored profile (${matchedEntity.firmwareVersion} vs ${params.firmwareVersion}).`;
        revisionDriftNote = revisionDriftNote ? `${revisionDriftNote} ${msg}` : msg;
        revalidationReasons.push(msg);
      }
    }

    const priorConnections = this.operationalMemory.listConnections({
      deviceIdentityRef: matchedEntity ? undefined : ref,
      entityId: matchedEntity?.entityId,
    });
    const connectionsByRef =
      priorConnections.length > 0
        ? priorConnections
        : this.operationalMemory.listConnections({ deviceIdentityRef: ref });

    const bestSuccessConn = connectionsByRef.find((c) => c.establishmentResult === 'succeeded' && c.evidenceState !== 'OUTDATED');
    if (bestSuccessConn?.revalidationRequired) {
      revalidationReasons.push(bestSuccessConn.revalidationReason || 'Stored connection record is flagged for revalidation.');
    }

    const ops = this.operationalMemory.listOperations({
      entityId: matchedEntity?.entityId,
    });
    const opsByRef = ops.length > 0 ? ops : this.operationalMemory.listOperations({ deviceOrSubsystemRef: ref });
    const succeededOps = opsByRef.filter((o) => o.outcome === 'succeeded');
    const failedOps = opsByRef.filter((o) => o.outcome === 'failed');

    const claims = matchedEntity ? this.evidence.listClaims({ entityId: matchedEntity.entityId }) : [];
    const verifiedCapabilities = claims
      .filter((c) => c.state === 'VERIFIED')
      .map((c) => `${c.attributeKey}=${c.value}`);
    const disputedOrOutdatedClaims = claims
      .filter((c) => c.state === 'CONFLICTING' || c.state === 'DISPUTED' || c.state === 'OUTDATED')
      .map((c) => ({ claimId: c.claimId, attributeKey: c.attributeKey, state: c.state, value: c.value }));

    if (disputedOrOutdatedClaims.length > 0) {
      revalidationReasons.push(`${disputedOrOutdatedClaims.length} technical claim(s) are disputed, conflicting, or outdated.`);
    }

    const sharedMatches = this.knowledge.findSharedComponentMatches({
      excludeEntityId: matchedEntity?.entityId,
      chipset: params.chipset ?? matchedEntity?.chipset,
      usbVendorId: params.usbVendorId ?? matchedEntity?.usbVendorId,
      protocols: matchedEntity?.protocols,
    });

    // LIVE authority check against SecurityEngine (never relying on historical records!)
    const allGrants = this.security.listGrants();
    const nowMs = Date.now();
    const activeGrants = allGrants.filter((g) => {
      if (g.status !== 'active' || g.revokedAt) return false;
      if (g.expiresAt && new Date(g.expiresAt).getTime() <= nowMs) return false;
      const matchesTarget =
        g.targetSystemId === ref ||
        (matchedEntity?.linkedSoSCIds.udcrDeviceId && g.targetSystemId === matchedEntity.linkedSoSCIds.udcrDeviceId);
      const matchesSubject = !params.subjectSystemId || g.subjectSystemId === params.subjectSystemId;
      return matchesTarget && matchesSubject;
    });
    const historicalAuthRefs = this.operationalMemory.listAuthorityReferences(ref);
    const revokedHistoryCount = historicalAuthRefs.filter((r) => r.status === 'revoked' || r.status === 'expired').length;

    const advisoryNextSteps: string[] = [];
    if (!matchedEntity) {
      advisoryNextSteps.push('Device is not yet indexed in UTKI; run multi-source UDIDE research before planning integration.');
    }
    if (revisionDriftDetected) {
      advisoryNextSteps.push('Revalidate protocols and capabilities against the new hardware/firmware revision before executing operations.');
    }
    if (activeGrants.length === 0) {
      advisoryNextSteps.push('No active SecurityEngine permission grant found for this target; request operator authorization before any operation.');
    }
    if (failedOps.length > 0) {
      advisoryNextSteps.push(`Review ${failedOps.length} prior failed operation(s) to avoid repeating known unsuccessful pathways.`);
    }
    if (bestSuccessConn && !revisionDriftDetected && activeGrants.length > 0) {
      advisoryNextSteps.push(`Prior authorized connection method "${bestSuccessConn.connectionMethod}" (${bestSuccessConn.transport}) is available as a candidate once current authority is verified.`);
    }

    return {
      consultedAt: new Date().toISOString(),
      deviceRef: ref,
      hardwareRevision: params.hardwareRevision,
      firmwareVersion: params.firmwareVersion,
      knownDevice: Boolean(matchedEntity),
      matchedEntity,
      revisionDriftDetected,
      revisionDriftNote,
      verifiedCapabilities,
      priorConnections: connectionsByRef,
      recommendedConnectionMethod: bestSuccessConn
        ? {
            method: bestSuccessConn.connectionMethod,
            transport: bestSuccessConn.transport,
            basedOnRecordId: bestSuccessConn.recordId,
            requiresRevalidation: revisionDriftDetected || bestSuccessConn.revalidationRequired,
            reason: revisionDriftDetected
              ? 'Previously succeeded on an earlier revision; revalidation required.'
              : `Last succeeded at ${bestSuccessConn.lastSuccessfulAt ?? bestSuccessConn.lastAttemptAt}.`,
          }
        : undefined,
      priorOperations: {
        succeededCount: succeededOps.length,
        failedCount: failedOps.length,
        recentFailures: failedOps.slice(0, 5).map((o) => ({
          operation: o.requestedOperation,
          failureCategory: o.failureCategory,
          errorSummary: o.errorSummary,
          timestamp: o.timestamp,
        })),
        reusableSuccesses: succeededOps.slice(0, 5).map((o) => ({
          operation: o.requestedOperation,
          executionPath: o.approvedExecutionPath,
          timestamp: o.timestamp,
        })),
      },
      sharedDeviceCandidates: sharedMatches.slice(0, 5).map((m) => ({
        entityId: m.entity.entityId,
        entityName: m.entity.name,
        sharedOn: m.sharedOn,
        inferredCandidateOnly: true,
        note: m.inheritedHypothesisNote,
      })),
      disputedOrOutdatedClaims,
      currentAuthorityCheck: {
        checkedLive: true,
        activeGrantCount: activeGrants.length,
        revokedHistoryCount,
        historicalRecordsGrantAuthority: false,
        summary:
          activeGrants.length > 0
            ? `${activeGrants.length} live non-expired SecurityEngine grant(s) currently active; historical records remain advisory only.`
            : '0 active SecurityEngine grants currently valid for this device; historical operational success does NOT authorize execution.',
      },
      revalidationNeeded: revalidationReasons.length > 0,
      revalidationReasons,
      advisoryNextSteps,
    };
  }

  /**
   * Adaptive Unknown-Device Discovery Workbench (STRICTLY READ-ONLY / ZERO LIVE HARDWARE EXECUTION).
   * Expands hardware fingerprints, profiles captured binary frames offline via UPF,
   * matches candidate specs, and searches related hardware/open-source decoders.
   */
  async analyzeUnknownDevice(req: AdaptiveDiscoveryRequest): Promise<AdaptiveDiscoveryResult> {
    const deviceLabel = sanitizeExternalText(req.deviceLabel || 'Unknown Electronic Device', 140).text;
    const actorId = req.actorId?.trim() || 'operator.console';
    const expandedFingerprints: string[] = [];

    const vid = req.usbVendorId?.trim().toLowerCase().replace(/^0x/, '');
    const pid = req.usbProductId?.trim().toLowerCase().replace(/^0x/, '');
    if (vid) {
      expandedFingerprints.push(`usb:vid=0x${vid}`);
      const oem = OEM_USB_PROFILE_REGISTRY[vid];
      if (oem) {
        expandedFingerprints.push(`oem:${oem.manufacturer}`);
        if (pid && oem.productMap[pid]) {
          expandedFingerprints.push(`usb_model:${oem.productMap[pid]!.model}`);
        }
      }
    }
    if (pid) expandedFingerprints.push(`usb:pid=0x${pid}`);
    if (req.chipsetHint?.trim()) expandedFingerprints.push(`chipset:${req.chipsetHint.trim()}`);
    if (req.interfaceHint?.trim()) expandedFingerprints.push(`interface:${req.interfaceHint.trim()}`);

    // Safe offline structural profiling of captured frame (ZERO hardware writes!)
    let structuralPayloadProfile: AdaptiveDiscoveryResult['structuralPayloadProfile'];
    if (req.sampleFrameHex?.trim() || req.sampleFrameUtf8?.trim()) {
      const cleanHex = req.sampleFrameHex?.replace(/\s+/g, '') ?? '';
      const rawBuffer =
        cleanHex && /^[0-9a-fA-F]+$/.test(cleanHex) && cleanHex.length % 2 === 0
          ? Buffer.from(cleanHex, 'hex')
          : Buffer.from(req.sampleFrameUtf8 ?? '', 'utf8');

      let printableCount = 0;
      for (const b of rawBuffer) {
        if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) printableCount++;
      }
      const printableAsciiRatio = rawBuffer.length > 0 ? Math.round((printableCount / rawBuffer.length) * 1000) / 1000 : 0;
      const detectedFramingHints: string[] = [];
      if (rawBuffer.length >= 2 && rawBuffer[0] === 0x7b && rawBuffer[rawBuffer.length - 1] === 0x7d) {
        detectedFramingHints.push('JSON object delimiters ({...})');
      }
      if (rawBuffer.length >= 7 && rawBuffer[2] === 0x00 && rawBuffer[3] === 0x00) {
        detectedFramingHints.push('Possible Modbus TCP MBAP header (ProtocolId=0x0000)');
      }
      if (rawBuffer.length >= 4 && ((rawBuffer[0]! & 0xc0) === 0x40)) {
        detectedFramingHints.push('Possible CoAP v1 binary header (Ver=01)');
      }
      if (rawBuffer.length >= 2 && (rawBuffer[rawBuffer.length - 1] === 0x0a || rawBuffer[rawBuffer.length - 1] === 0x0d)) {
        detectedFramingHints.push('Line-delimited text / AT / serial protocol');
      }
      if (rawBuffer.length === 18 && rawBuffer[0] === 0x12 && rawBuffer[1] === 0x01) {
        detectedFramingHints.push('Matches 18-byte USB Standard Device Descriptor header (bLength=0x12, bDescriptorType=0x01)');
      }

      let matchedUpfProtocolId: string | undefined;
      let decodePreview: Record<string, unknown> | undefined;
      try {
        const upfOutcome = await this.upf.receiveAndDecode({
          rawBytes: rawBuffer,
          sourceDeviceId: `udide.offline_sample.${deviceLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
        });
        if (upfOutcome.identified && upfOutcome.decoded.protocolId && upfOutcome.decoded.protocolId !== 'unknown') {
          matchedUpfProtocolId = upfOutcome.decoded.protocolId;
          decodePreview = {
            protocolId: upfOutcome.decoded.protocolId,
            protocolName: upfOutcome.decoded.protocolName,
            osiLayer: upfOutcome.decoded.osiLayer,
            confidence: upfOutcome.decoded.confidence,
            fields: upfOutcome.decoded.fields,
          };
        }
      } catch {
        // Offline decode failure is expected for unknown proprietary frames
      }

      structuralPayloadProfile = {
        byteLength: rawBuffer.length,
        entropyBitsPerByte: computeByteEntropy(rawBuffer),
        printableAsciiRatio,
        detectedFramingHints,
        matchedUpfProtocolId,
        decodePreview,
      };
    }

    // Match candidate UTKI BinaryProtocolSpecs
    const candidateSpecs: AdaptiveDiscoveryResult['candidateSpecs'] = [];
    const hintText = [
      deviceLabel,
      req.interfaceHint,
      req.chipsetHint,
      ...(structuralPayloadProfile?.detectedFramingHints ?? []),
      structuralPayloadProfile?.matchedUpfProtocolId,
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();

    for (const spec of this.knowledge.listBinarySpecs()) {
      const matchedByUpf =
        structuralPayloadProfile?.matchedUpfProtocolId &&
        spec.linkedUpfProtocolId &&
        structuralPayloadProfile.matchedUpfProtocolId.includes(spec.linkedUpfProtocolId);
      const matchedByKeyword =
        hintText.includes(spec.protocolId.toLowerCase()) ||
        hintText.includes(spec.name.toLowerCase().split(' ')[0] ?? '');

      if (matchedByUpf || matchedByKeyword) {
        candidateSpecs.push({
          specId: spec.specId,
          name: spec.name,
          osiLayer: spec.osiLayer,
          evidenceState: spec.evidenceState,
          matchReason: matchedByUpf
            ? `Matched isolated offline UPF decoder (${structuralPayloadProfile?.matchedUpfProtocolId}).`
            : `Matched device/framing hint against documented specification (${spec.protocolId}).`,
        });
      }
    }

    // Run targeted read-only multi-channel discovery for related hardware & decoders
    const researchSession = await this.universalSearch(
      {
        query: [deviceLabel, req.chipsetHint, req.interfaceHint, 'protocol decoder driver']
          .filter(Boolean)
          .join(' '),
        usbVendorId: vid,
        usbProductId: pid,
        chipset: req.chipsetHint,
        providerIds: req.providerIds,
        dimensions: ['identity', 'chipset_isa', 'protocols', 'drivers_libraries', 'binary_registers'],
      },
      actorId
    );
    researchSession.kind = 'adaptive_unknown_device';
    this.sessions.set(researchSession.sessionId, researchSession);
    await this.storage.set(SESSIONS_NS, researchSession.sessionId, researchSession);

    const isolatedValidationStatus: AdaptiveDiscoveryResult['isolatedValidationStatus'] =
      structuralPayloadProfile?.matchedUpfProtocolId
        ? 'isolated_decoder_matched'
        : candidateSpecs.length > 0 || researchSession.deduplicatedItems.length > 0
          ? 'documented_hypothesis_only'
          : 'insufficient_evidence';

    const recommendedNextSteps: string[] = [
      'Zero commands were transmitted to live hardware (strict offline analysis boundary).',
    ];
    if (structuralPayloadProfile?.matchedUpfProtocolId) {
      recommendedNextSteps.push(
        `Validate additional captured frames offline against UPF adapter "${structuralPayloadProfile.matchedUpfProtocolId}" before requesting operator authorization.`
      );
    } else if (structuralPayloadProfile) {
      recommendedNextSteps.push(
        'Binary data alone does not establish command semantics; collect documentation, register maps, or open-source decoder references before defining a custom UPF protocol spec.'
      );
    } else {
      recommendedNextSteps.push(
        'Provide a passive read-only packet capture (hex/UTF-8) or USB VID/PID descriptors to perform offline structural framing analysis.'
      );
    }

    return {
      sessionId: researchSession.sessionId,
      deviceLabel,
      timestamp: new Date().toISOString(),
      safetyBoundary: {
        liveHardwareCommandsSent: 0,
        speculativeInstructionsExecuted: false,
        executionAuthorityGranted: false,
        isolationMode: 'offline_read_only_analysis',
      },
      expandedFingerprints,
      structuralPayloadProfile,
      candidateSpecs,
      relatedDiscoveries: researchSession.deduplicatedItems,
      providerOutcomes: researchSession.providerOutcomes,
      isolatedValidationStatus,
      recommendedNextSteps,
    };
  }

  /**
   * Read-only Hardware Compatibility Explorer bridging UTKI profiles to
   * UDCR, MHCR, UPF/UPHIC, and UOIC candidate operations (strictly advisory).
   */
  getCompatibilityRecommendations(entityId: string): CompatibilityRecommendation {
    const entity = this.knowledge.getEntity(entityId);
    if (!entity) {
      throw new Error(`UTKI entity "${entityId}" not found.`);
    }

    const udcrDev = entity.linkedSoSCIds.udcrDeviceId
      ? this.udcr.getDevice(entity.linkedSoSCIds.udcrDeviceId)
      : this.udcr
          .listDevices()
          .find(
            (d) =>
              (entity.usbVendorId &&
                d.hardwareIdentifiers.usbVendorIdHex?.toLowerCase() === entity.usbVendorId.toLowerCase()) ||
              (entity.model && d.model.toLowerCase().includes(entity.model.toLowerCase()))
          );

    const mhcrMatches = this.ecosystemRegistry
      .listReferences()
      .filter((m) => {
        if (entity.manufacturer && m.name.toLowerCase().includes(entity.manufacturer.toLowerCase())) return true;
        if (entity.usbVendorId && m.usbVendorIds.some((v) => v.toLowerCase().includes(entity.usbVendorId!.toLowerCase()))) {
          return true;
        }
        return false;
      })
      .slice(0, 6)
      .map((m) => ({
        manufacturerId: m.manufacturerId,
        manufacturerName: m.name,
        sector: m.sector,
        officialSdks: m.sdkCatalogue.map((s) => s.name),
      }));

    const entityProtoTokens = new Set(entity.protocols.map((p) => p.toLowerCase()));
    const upfProtocolMatches = this.upf
      .listAdapters()
      .filter((a) => {
        const pid = a.protocolId.toLowerCase();
        const pname = a.name.toLowerCase();
        for (const token of entityProtoTokens) {
          if (pid.includes(token) || pname.includes(token) || token.includes(pid)) return true;
        }
        return false;
      })
      .slice(0, 10)
      .map((a) => ({
        protocolId: a.protocolId,
        name: a.name,
        osiLayer: a.osiLayer,
      }));

    const uoicCandidateOperations = this.operations
      ? this.operations.catalogue
          .listGenericOperations()
          .slice(0, 8)
          .map((op) => ({
            operationId: op.operationKey,
            name: op.title,
            category: op.category,
            requiresAuthorization: true,
          }))
      : [];

    const readinessSummary =
      entity.evidenceState === 'VERIFIED'
        ? `Profile has verified evidence claims and ${upfProtocolMatches.length} matching UPF adapter(s). Execution still requires live SecurityEngine/URAL/UECL authorization.`
        : `Advisory compatibility map only (evidence state: ${entity.evidenceState}). ${mhcrMatches.length} MHCR reference(s) and ${upfProtocolMatches.length} UPF protocol adapter(s) matched; hardware verification required before execution.`;

    return {
      entityId: entity.entityId,
      entityName: entity.name,
      advisoryOnly: true,
      executionAuthorityGranted: false,
      udcrLink: udcrDev
        ? {
            deviceId: udcrDev.deviceId,
            highestVerifiedStage: udcrDev.highestVerifiedStage,
            online: udcrDev.activeCommunicationPathways.some((p) => p.active),
          }
        : undefined,
      mhcrMatches,
      upfProtocolMatches,
      uoicCandidateOperations,
      readinessSummary,
      evidenceState: entity.evidenceState,
    };
  }

  /**
   * Multi-hop Knowledge Relationship Traversal uniting UTKI entities, edges,
   * binary specifications, and proven non-secret operational/connection methods.
   */
  traverseKnowledgeGraph(entityId: string, maxDepth = 2) {
    const graph = this.knowledge.traverseGraph(entityId, maxDepth);
    const relatedEntityIds = new Set(graph.nodes.map((n) => n.entity.entityId));
    const relatedRefsLower = new Set<string>();
    for (const n of graph.nodes) {
      relatedRefsLower.add(n.entity.entityId.toLowerCase());
      relatedRefsLower.add(n.entity.name.toLowerCase());
      if (n.entity.linkedSoSCIds.udcrDeviceId) {
        relatedRefsLower.add(n.entity.linkedSoSCIds.udcrDeviceId.toLowerCase());
      }
    }
    const relatedConnections = this.operationalMemory
      .listConnections()
      .filter(
        (c) =>
          (c.entityId && relatedEntityIds.has(c.entityId)) ||
          relatedRefsLower.has(c.deviceIdentityRef.toLowerCase())
      );
    const relatedOperations = this.operationalMemory
      .listOperations()
      .filter(
        (o) =>
          (o.entityId && relatedEntityIds.has(o.entityId)) ||
          relatedRefsLower.has(o.deviceOrSubsystemRef.toLowerCase())
      );

    const priorSuccessfulMethods = Array.from(
      new Set([
        ...relatedConnections
          .filter((c) => c.establishmentResult === 'succeeded' && c.evidenceState !== 'OUTDATED')
          .map((c) => `connection:${c.connectionMethod}(${c.transport})`),
        ...relatedOperations
          .filter((o) => o.outcome === 'succeeded')
          .map((o) => `operation:${o.requestedOperation}@${o.approvedExecutionPath}`),
      ])
    );

    return {
      ...graph,
      rootEntityId: graph.rootEntity.entityId,
      priorSuccessfulMethods,
      relatedConnectionCount: relatedConnections.length,
      relatedOperationCount: relatedOperations.length,
      advisoryOnly: true,
      grantsFutureAuthority: false,
    };
  }

  /**
   * Adaptive Capability Discovery: identifies concrete knowledge gaps on a UTKI entity
   * and executes bounded, strictly read-only UDIDE research targeting only missing dimensions.
   */
  async identifyKnowledgeGapsAndResearch(
    entityId: string,
    options: { providerIds?: string[]; actorId?: string } = {}
  ) {
    const entity = this.knowledge.getEntity(entityId);
    if (!entity) {
      throw new Error(`UTKI entity "${entityId}" not found.`);
    }

    const detectedGaps: Array<{
      dimension: ResearchDimension;
      field: string;
      reason: string;
    }> = [];

    if (!entity.chipset) {
      detectedGaps.push({
        dimension: 'chipset_isa',
        field: 'chipset',
        reason: 'Processor/chipset architecture is not yet indexed.',
      });
    }
    if (entity.protocols.length === 0) {
      detectedGaps.push({
        dimension: 'protocols',
        field: 'protocols',
        reason: 'No supported communication protocols recorded yet.',
      });
    }
    if (
      entity.physicalInterfaces.length === 0 &&
      entity.wirelessInterfaces.length === 0 &&
      entity.diagnosticInterfaces.length === 0
    ) {
      detectedGaps.push({
        dimension: 'interfaces',
        field: 'interfaces',
        reason: 'Physical, wireless, and diagnostic interfaces are missing.',
      });
    }
    if (entity.driversAndLibraries.length === 0 && entity.sdksAndApis.length === 0) {
      detectedGaps.push({
        dimension: 'drivers_libraries',
        field: 'drivers_and_sdks',
        reason: 'No official SDKs or open-source drivers/libraries linked yet.',
      });
    }
    const disputedClaims = this.evidence
      .listClaims({ entityId: entity.entityId })
      .filter((c) => c.state === 'DISPUTED' || c.state === 'CONFLICTING');
    if (disputedClaims.length > 0) {
      detectedGaps.push({
        dimension: 'binary_registers',
        field: 'disputed_claims',
        reason: `${disputedClaims.length} claim(s) are disputed/conflicting and need additional primary references.`,
      });
    }

    const targetDimensions = Array.from(new Set(detectedGaps.map((g) => g.dimension)));
    if (targetDimensions.length === 0) {
      return {
        entityId: entity.entityId,
        entityName: entity.name,
        gapsDetected: [],
        researchExecuted: false,
        note: 'All core technical metadata dimensions are populated; proceed to explicit operator/hardware verification.',
      };
    }

    const research = await this.researchDevice({
      query: [entity.manufacturer, entity.model, entity.name, ...targetDimensions].filter(Boolean).join(' '),
      udcrDeviceId: entity.linkedSoSCIds.udcrDeviceId,
      manufacturer: entity.manufacturer,
      model: entity.model,
      hardwareRevision: entity.hardwareRevision,
      usbVendorId: entity.usbVendorId,
      usbProductId: entity.usbProductId,
      chipset: entity.chipset,
      firmwareVersion: entity.firmwareVersion,
      dimensions: targetDimensions,
      providerIds: options.providerIds,
      actorId: options.actorId ?? 'udide.adaptive_gap_discovery',
    });

    return {
      entityId: research.entity.entityId,
      entityName: research.entity.name,
      gapsDetected: detectedGaps,
      researchExecuted: true,
      sessionId: research.session.sessionId,
      deduplicatedResultsCount: research.session.deduplicatedItems.length,
      createdClaimsCount: research.session.createdClaimIds.length,
      updatedEvidenceState: research.entity.evidenceState,
      note: 'Bounded read-only gap research completed; newly discovered attributes remain unverified until validated.',
    };
  }

  /**
   * Closed-Loop Knowledge Refinement: connects recorded operational outcomes (from CAB, UECL,
   * ARE, or OrchestrationEngine) back to the matching UTKI entity so future consultations and
   * UOIC/UECL planning learn from real operational successes and failures.
   */
  async refineKnowledgeFromOutcome(record: OperationalKnowledgeRecord): Promise<{
    refinedEntityId?: string;
    recordedOperationId: string;
  }> {
    const ref = record.deviceOrSubsystemRef.trim().toLowerCase();
    const targetEntity =
      (record.entityId ? this.knowledge.getEntity(record.entityId) : undefined) ??
      this.knowledge.listEntities().find(
        (e) =>
          e.entityId.toLowerCase() === ref ||
          e.linkedSoSCIds.udcrDeviceId?.toLowerCase() === ref ||
          e.name.toLowerCase() === ref
      );

    if (!targetEntity) {
      return { recordedOperationId: record.recordId };
    }

    const updated = await this.knowledge.recordOperationalRefinement(targetEntity.entityId, {
      operation: record.requestedOperation,
      executionPath: record.approvedExecutionPath,
      succeeded: record.outcome === 'succeeded',
      failureCategory: record.failureCategory,
      evidenceSummary: record.evidenceSummary,
      hardwareRevision: record.hardwareRevision,
      firmwareVersion: record.firmwareVersion,
    });

    return {
      refinedEntityId: updated?.entityId,
      recordedOperationId: record.recordId,
    };
  }

  getOverview() {
    const entities = this.knowledge.listEntities();
    const specs = this.knowledge.listBinarySpecs();
    const claims = this.evidence.listClaims();
    const sessions = this.listSessions(25);
    const providers = this.providers.listDescriptors();
    const connections = this.operationalMemory.listConnections();
    const operations = this.operationalMemory.listOperations();
    const authorityRefs = this.operationalMemory.listAuthorityReferences();

    return {
      securityPolicy: this.governor.policy,
      providers,
      summary: {
        totalEntities: entities.length,
        deviceProfiles: entities.filter((e) => e.type === 'device').length,
        chipsetsAndComponents: entities.filter((e) => e.type === 'chipset' || e.type === 'interface').length,
        binaryProtocolSpecs: specs.length,
        totalEvidenceClaims: claims.length,
        evidenceStateCounts: this.evidence.getStateCounts(),
        researchSessionCount: this.sessions.size,
        connectionRecords: connections.length,
        operationalRecords: operations.length,
        authorityReferences: authorityRefs.length,
        availableProviders: providers.filter((p) => p.status === 'available').length,
        unconfiguredProviders: providers.filter((p) => p.status === 'unconfigured_credentials').length,
      },
      entities,
      relations: this.knowledge.listRelations(),
      binarySpecs: specs,
      claims: claims.slice(0, 120),
      sessions,
      connections: connections.slice(0, 80),
      operations: operations.slice(0, 80),
      authorityReferences: authorityRefs.slice(0, 80),
    };
  }

  private deduplicateItems(items: RawDiscoveryItem[]): {
    deduplicated: RawDiscoveryItem[];
    duplicatesRemoved: number;
  } {
    const seenKeys = new Map<string, RawDiscoveryItem>();
    let duplicatesRemoved = 0;

    for (const item of items) {
      const urlKey = normalizeUrlKey(item.url);
      const fallbackKey = `${item.sourceDomain ?? ''}:${item.title.toLowerCase().replace(/[^a-z0-9]+/g, '')}`;
      const key = urlKey ? `url:${urlKey}` : `title:${fallbackKey}`;
      if (seenKeys.has(key)) {
        duplicatesRemoved++;
      } else {
        seenKeys.set(key, item);
      }
    }

    return { deduplicated: Array.from(seenKeys.values()), duplicatesRemoved };
  }

  private crossReferenceItems(items: RawDiscoveryItem[], query: DiscoveryQuery): CrossReferenceReport {
    const distinctProviders = new Set(items.map((i) => i.providerId));
    const attrMap = new Map<
      string,
      Map<string, { rawValue: string; providers: Set<string>; authorities: Set<RawDiscoveryItem['sourceAuthority']>; urls: Set<string> }>
    >();

    const recordAttr = (
      attrKey: string,
      val: string | undefined,
      item: RawDiscoveryItem
    ) => {
      if (!val || !val.trim()) return;
      const norm = val.trim().toLowerCase();
      let byVal = attrMap.get(attrKey);
      if (!byVal) {
        byVal = new Map();
        attrMap.set(attrKey, byVal);
      }
      let entry = byVal.get(norm);
      if (!entry) {
        entry = { rawValue: val.trim(), providers: new Set(), authorities: new Set(), urls: new Set() };
        byVal.set(norm, entry);
      }
      entry.providers.add(item.providerId);
      entry.authorities.add(item.sourceAuthority);
      if (item.url) entry.urls.add(item.url);
    };

    for (const item of items) {
      recordAttr('manufacturer', item.extractedMetadata.manufacturer, item);
      recordAttr('chipset', item.extractedMetadata.chipset, item);
      recordAttr('architecture_isa', item.extractedMetadata.architectureIsa, item);
      recordAttr('usb_vendor_id', item.extractedMetadata.usbVendorId, item);
    }

    const corroboratedAttributes: CrossReferenceReport['corroboratedAttributes'] = [];
    const conflicts: CrossReferenceConflict[] = [];

    for (const [attributeKey, byVal] of attrMap.entries()) {
      const entries = Array.from(byVal.values());
      if (entries.length > 1) {
        conflicts.push({
          conflictId: `conf_${crypto.randomBytes(4).toString('hex')}`,
          attributeKey,
          values: entries.map((e) => ({
            value: e.rawValue,
            providerIds: Array.from(e.providers),
            sourceAuthorities: Array.from(e.authorities),
            urls: Array.from(e.urls),
          })),
          resolutionStatus: 'unresolved',
          note: `Multiple distinct values reported for "${attributeKey}" across sources; preserved impartially pending verification.`,
        });
      }
      for (const e of entries) {
        if (e.providers.size >= 2) {
          corroboratedAttributes.push({
            attributeKey,
            value: e.rawValue,
            providerCount: e.providers.size,
            evidenceState: entries.length > 1 ? 'CONFLICTING' : 'CORROBORATED',
          });
        }
      }
    }

    const sharedMatches = this.knowledge.findSharedComponentMatches({
      chipset: query.chipset,
      usbVendorId: query.usbVendorId,
      protocols: query.protocolHint ? [query.protocolHint] : [],
    });

    return {
      totalRawItems: items.length,
      deduplicatedCount: items.length,
      duplicatesRemoved: 0,
      distinctProvidersContributed: distinctProviders.size,
      corroboratedAttributes,
      conflicts,
      sharedComponentMatches: sharedMatches.slice(0, 6).map((m) => ({
        entityId: m.entity.entityId,
        entityName: m.entity.name,
        entityType: m.entity.type,
        sharedOn: m.sharedOn,
        inheritedHypothesisNote: m.inheritedHypothesisNote,
      })),
    };
  }

  private buildHonestLimitations(outcomes: ProviderQueryOutcome[]): string[] {
    const notes: string[] = [];
    const unconfigured = outcomes.filter((o) => o.status === 'unconfigured_credentials');
    if (unconfigured.length > 0) {
      notes.push(
        `${unconfigured.map((u) => u.providerName).join(', ')} unavailable (missing server credentials). Coverage does not include those channels.`
      );
    }
    const throttled = outcomes.filter((o) => o.status === 'rate_limited');
    if (throttled.length > 0) {
      notes.push(
        `${throttled.map((t) => t.providerName).join(', ')} hit rate limits during this run; results from those providers are incomplete.`
      );
    }
    const errored = outcomes.filter((o) => o.status === 'error');
    if (errored.length > 0) {
      notes.push(
        `${errored.map((e) => e.providerName).join(', ')} encountered network/API errors (${errored.map((e) => e.message).join('; ')}).`
      );
    }
    notes.push('All discovered technical attributes remain unverified until explicitly validated against physical hardware or isolated conformance tests.');
    return notes;
  }
}
