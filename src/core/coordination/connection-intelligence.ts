import crypto from 'node:crypto';
import net from 'node:net';
import type { StorageAdapter } from '../storage/storage.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { ConnectorManager } from '../connectors/manager.js';
import { safeOutboundFetch, isBlockedIpAddress } from '../connectors/adapters/generic-rest.js';
import type { SecurityEngine } from '../security/engine.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import type { UniversalDeviceDiscoveryEngine } from '../udide/orchestrator.js';
import type { TopologyRelationshipGraph } from './topology-graph.js';
import type { AdaptivePathSelector } from './path-selector.js';
import type { UnifiedExperientialKnowledgeGraph, ConnectionFactSnapshot } from '../intelligence/knowledge-graph.js';

const CONN_TRANSPORTS_NS = 'sosc_conn_intel_transports';
const CONN_SESSIONS_NS = 'sosc_conn_intel_sessions';
const CONN_EVENTS_NS = 'sosc_conn_intel_events';

// ============================================================================
// AUTOMATED CONNECTION INTELLIGENCE ENGINE (STAGE 2)
// ============================================================================
// Autonomous, fail-closed transport discovery, readiness classification,
// optimal transport selection, live wire verification, session continuity,
// automatic failover, URAL contention arbitration, and mid-operation
// revocation enforcement.
//
// Strict 4-State Transport Readiness Separation:
//   - 'advertised' : Declared in manifest/contract; NOT discovered or probed.
//   - 'discovered' : Observed via discovery/connector; NOT checked for availability.
//   - 'available'  : Policy-valid & locally free in URAL; NOT live wire-verified.
//   - 'verified'   : Live wire/connector handshake SUCCEEDED with measured latency.
//   (Plus explicit failure states: 'degraded' | 'failed' | 'revoked'.)
//
// User-facing destination selectors (`getVerifiedTransportsForDestination`)
// MUST ONLY present transports with `status === 'verified'` and
// `liveProbeVerified === true`.
// ============================================================================

export type TransportReadinessState =
  | 'advertised'
  | 'discovered'
  | 'available'
  | 'verified'
  | 'degraded'
  | 'failed'
  | 'revoked';

export type ManagedTransportKind =
  | 'tcp_socket'
  | 'http_endpoint'
  | 'udca_peer_http'
  | 'in_process_connector'
  | 'serial_hardware'
  | 'ble_hardware'
  | 'usb_hardware';

export interface DiscoveredTransportRecord {
  transportId: string;
  targetSystemId: string;
  label: string;
  transportKind: ManagedTransportKind;
  endpoint: string;
  protocol: string;
  /** Strict 4-state readiness (+ degraded/failed/revoked) */
  status: TransportReadinessState;
  /** True ONLY when an actual live probe/handshake has succeeded */
  liveProbeVerified: boolean;
  /** True for transports requiring physical hardware not present in virtualized runtime */
  hardwareRequired: boolean;
  priorityWeight: number;
  latencyMs?: number;
  reliabilityScore: number; // 0..1
  consecutiveFailures: number;
  resourceKey: string;
  lastProbedAt?: string;
  lastVerifiedAt?: string;
  lastError?: string;
  discoveredVia: string;
  createdAt: string;
  updatedAt: string;
}

export interface SessionFailoverRecord {
  occurredAt: string;
  fromTransportId: string;
  toTransportId: string;
  reason: string;
  newLatencyMs?: number;
  continuityPreserved: boolean;
}

export interface ManagedConnectionSession {
  sessionId: string;
  continuityToken: string;
  subjectSystemId: string;
  targetSystemId: string;
  capabilityId: string;
  operationId: string;
  requiredScopes: string[];
  activeTransportId: string;
  activeTransportKind: ManagedTransportKind;
  activeEndpoint: string;
  activeLeaseId?: string;
  activeResourceKey: string;
  leaseMode: 'exclusive' | 'shared';
  status: 'active' | 'recovering' | 'degraded' | 'failed' | 'revoked' | 'closed';
  heartbeatCount: number;
  failoverCount: number;
  failoverHistory: SessionFailoverRecord[];
  lastLatencyMs?: number;
  lastVerifiedAt: string;
  establishedAt: string;
  updatedAt: string;
  terminationReason?: string;
}

export interface ConnectionIntelligenceEvent {
  eventId: string;
  timestamp: string;
  kind:
    | 'transport_registered'
    | 'transport_verified'
    | 'transport_failed'
    | 'session_established'
    | 'session_contention'
    | 'session_failover'
    | 'session_revoked'
    | 'session_closed'
    | 'authority_denied';
  targetSystemId: string;
  subjectSystemId?: string;
  transportId?: string;
  sessionId?: string;
  summary: string;
}

export interface RegisterTransportCandidateInput {
  transportId?: string;
  targetSystemId: string;
  label: string;
  transportKind: ManagedTransportKind;
  endpoint: string;
  protocol?: string;
  initialState?: 'advertised' | 'discovered';
  priorityWeight?: number;
  discoveredVia?: string;
}

export interface EstablishConnectionRequest {
  subjectSystemId: string;
  targetSystemId: string;
  capabilityId?: string;
  operationId?: string;
  requiredScopes?: string[];
  leaseMode?: 'exclusive' | 'shared';
  priority?: number;
  ttlSeconds?: number;
  preferredTransportId?: string;
  allowFailoverOnContention?: boolean;
  probeTimeoutMs?: number;
}

export interface EstablishConnectionResult {
  established: boolean;
  authorized: boolean;
  arbitrated: boolean;
  status: 'active' | 'denied_authority' | 'denied_contention' | 'no_verified_transport';
  session?: ManagedConnectionSession;
  selectedTransport?: DiscoveredTransportRecord;
  contendedTransportIds: string[];
  attemptedTransportIds: string[];
  reason: string;
}

export interface SessionHealthResult {
  sessionId: string;
  healthy: boolean;
  recovered: boolean;
  failedOver: boolean;
  revoked: boolean;
  status: ManagedConnectionSession['status'];
  activeTransportId: string;
  latencyMs?: number;
  reason: string;
  session: ManagedConnectionSession;
}

export interface ConnectionIntelligenceDeps {
  storage: StorageAdapter;
  registry: CapabilityRegistry;
  connectors: ConnectorManager;
  security: SecurityEngine;
  sdim: SdimSecurityKernel;
  arbitrator: ResourceArbitrator;
  saie: AdaptiveIntelligenceEngine;
  udide: UniversalDeviceDiscoveryEngine;
  topology: TopologyRelationshipGraph;
  pathSelector: AdaptivePathSelector;
  knowledgeGraph: UnifiedExperientialKnowledgeGraph;
  nodeIdProvider: () => string;
  allowPrivateLanProbes?: boolean;
}

function isCloudMetadataAddress(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return (
    clean === '169.254.169.254' ||
    clean === 'metadata.google.internal' ||
    clean === 'metadata' ||
    clean.startsWith('169.254.')
  );
}

export class AutomatedConnectionIntelligenceEngine {
  private readonly deps: ConnectionIntelligenceDeps;
  private readonly transports = new Map<string, DiscoveredTransportRecord>();
  private readonly sessions = new Map<string, ManagedConnectionSession>();
  private readonly events: ConnectionIntelligenceEvent[] = [];

  constructor(deps: ConnectionIntelligenceDeps) {
    this.deps = deps;
  }

  async hydrate(): Promise<void> {
    const [savedTransports, savedSessions, savedEvents] = await Promise.all([
      this.deps.storage.list<DiscoveredTransportRecord>(CONN_TRANSPORTS_NS),
      this.deps.storage.list<ManagedConnectionSession>(CONN_SESSIONS_NS),
      this.deps.storage.list<ConnectionIntelligenceEvent>(CONN_EVENTS_NS),
    ]);

    this.transports.clear();
    for (const t of savedTransports) {
      if (t?.transportId) {
        // After a cold restart, previously live-verified network sockets must be re-verified
        // unless they are deterministic local connectors; downgrade stale verified state to 'available'.
        if (t.status === 'verified' && t.transportKind !== 'in_process_connector') {
          this.transports.set(t.transportId, {
            ...t,
            status: 'available',
            liveProbeVerified: false,
          });
        } else {
          this.transports.set(t.transportId, t);
        }
      }
    }

    this.sessions.clear();
    for (const s of savedSessions) {
      if (s?.sessionId) this.sessions.set(s.sessionId, s);
    }

    this.events.length = 0;
    const sorted = savedEvents
      .filter((e) => Boolean(e?.eventId))
      .sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    this.events.push(...sorted.slice(-200));
  }

  // ---------------------------------------------------------------------------
  // 1. Transport Registration & Discovery (Strict 4-State Classification)
  // ---------------------------------------------------------------------------

  async registerTransportCandidate(input: RegisterTransportCandidateInput): Promise<DiscoveredTransportRecord> {
    const targetSystemId = input.targetSystemId.trim();
    const endpoint = input.endpoint.trim();
    if (!targetSystemId || !endpoint) {
      throw new Error('registerTransportCandidate requires targetSystemId and endpoint.');
    }

    const now = new Date().toISOString();
    const transportId =
      input.transportId?.trim() ||
      `tr_${crypto
        .createHash('sha256')
        .update(`${targetSystemId}|${input.transportKind}|${endpoint}`)
        .digest('hex')
        .slice(0, 14)}`;

    const hardwareRequired =
      input.transportKind === 'serial_hardware' ||
      input.transportKind === 'ble_hardware' ||
      input.transportKind === 'usb_hardware';

    const existing = this.transports.get(transportId);
    const initialState: TransportReadinessState = input.initialState ?? 'discovered';
    const record: DiscoveredTransportRecord = {
      transportId,
      targetSystemId,
      label: input.label.trim() || `${input.transportKind} @ ${endpoint}`,
      transportKind: input.transportKind,
      endpoint,
      protocol: input.protocol?.trim() || input.transportKind,
      // Registration NEVER fabricates 'verified' status!
      status: existing?.status === 'verified' ? existing.status : initialState,
      liveProbeVerified: existing?.liveProbeVerified ?? false,
      hardwareRequired,
      priorityWeight: input.priorityWeight ?? existing?.priorityWeight ?? 50,
      latencyMs: existing?.latencyMs,
      reliabilityScore: existing?.reliabilityScore ?? 0.85,
      consecutiveFailures: existing?.consecutiveFailures ?? 0,
      resourceKey: `conn:transport:${targetSystemId}:${transportId}`,
      lastProbedAt: existing?.lastProbedAt,
      lastVerifiedAt: existing?.lastVerifiedAt,
      lastError: existing?.lastError,
      discoveredVia: input.discoveredVia ?? existing?.discoveredVia ?? 'explicit_registration',
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };

    this.transports.set(transportId, record);
    await this.deps.storage.set(CONN_TRANSPORTS_NS, transportId, record);
    await this.recordEvent({
      kind: 'transport_registered',
      targetSystemId,
      transportId,
      summary: `Registered ${record.transportKind} candidate "${record.label}" in state "${record.status}" (NOT verified until live probe succeeds).`,
    });
    return record;
  }

  /**
   * Discovers candidate transports for registered USIC systems and active connectors,
   * accurately separating 'advertised' (contract declarations) from 'discovered'
   * (active connector/endpoint detections) without fabricating 'verified' status.
   */
  async discoverSystemTransports(targetSystemId?: string): Promise<DiscoveredTransportRecord[]> {
    const systems = targetSystemId
      ? [this.deps.registry.getSystem(targetSystemId)].filter((s): s is NonNullable<typeof s> => Boolean(s))
      : this.deps.registry.listSystems(false);

    const discovered: DiscoveredTransportRecord[] = [];

    for (const sys of systems) {
      const connector = this.deps.connectors.getConnectorBySystemId(sys.systemId);
      if (connector) {
        const rec = await this.registerTransportCandidate({
          transportId: `tr_${sys.systemId.replace(/[^a-zA-Z0-9._-]/g, '_')}_connector`,
          targetSystemId: sys.systemId,
          label: `${sys.contract.name} Local Connector`,
          transportKind: 'in_process_connector',
          endpoint: `connector://${connector.connectorId}`,
          protocol: sys.contract.supportedProtocols?.[0] ?? 'usic_in_process',
          initialState: 'discovered',
          priorityWeight: 85,
          discoveredVia: 'connector_manager',
        });
        discovered.push(rec);
      }

      for (const ep of sys.contract.endpoints) {
        if (!ep.uri) continue;
        const lower = ep.uri.toLowerCase();
        let kind: ManagedTransportKind = 'http_endpoint';
        if (lower.startsWith('tcp://')) kind = 'tcp_socket';
        else if (lower.startsWith('http://') || lower.startsWith('https://')) kind = 'http_endpoint';
        else if (lower.startsWith('serial://') || lower.startsWith('/dev/tty')) kind = 'serial_hardware';
        else if (lower.startsWith('ble://')) kind = 'ble_hardware';
        else if (lower.startsWith('usb://')) kind = 'usb_hardware';
        else continue;

        const rec = await this.registerTransportCandidate({
          targetSystemId: sys.systemId,
          label: `${sys.contract.name} (${ep.protocol ?? kind})`,
          transportKind: kind,
          endpoint: ep.uri,
          protocol: ep.protocol ?? kind,
          initialState: 'advertised',
          priorityWeight: 70,
          discoveredVia: 'usic_contract_manifest',
        });
        discovered.push(rec);
      }
    }

    return discovered;
  }

  /**
   * Evaluates local resource & policy availability (advancing 'advertised'/'discovered' -> 'available'
   * when eligible) WITHOUT claiming 'verified' status.
   */
  async assessTransportAvailability(transportId: string): Promise<{
    transport: DiscoveredTransportRecord;
    available: boolean;
    contendedByLeaseId?: string;
    reason: string;
  }> {
    const tr = this.transports.get(transportId);
    if (!tr) {
      throw new Error(`Unknown transportId "${transportId}".`);
    }

    if (tr.hardwareRequired) {
      return {
        transport: tr,
        available: false,
        reason: `Transport "${tr.transportKind}" requires physical host hardware not verified in this runtime.`,
      };
    }

    const activeLeases = this.deps.arbitrator
      .listLeases(false)
      .filter((l) => l.resourceKey === tr.resourceKey && l.status === 'active');

    if (activeLeases.length > 0 && activeLeases.some((l) => l.mode === 'exclusive')) {
      return {
        transport: tr,
        available: false,
        contendedByLeaseId: activeLeases[0].leaseId,
        reason: `Resource "${tr.resourceKey}" is currently held exclusively by lease ${activeLeases[0].leaseId}.`,
      };
    }

    // Advance advertised/discovered -> available (NOT verified!)
    if (tr.status === 'advertised' || tr.status === 'discovered') {
      tr.status = 'available';
      tr.updatedAt = new Date().toISOString();
      await this.deps.storage.set(CONN_TRANSPORTS_NS, tr.transportId, tr);
    }

    return {
      transport: tr,
      available: tr.status !== 'revoked',
      reason:
        tr.status === 'verified'
          ? 'Transport is locally available and live-verified.'
          : 'Transport is locally available and ready for authorized live verification probe.',
    };
  }

  // ---------------------------------------------------------------------------
  // 2. Authorized Live Wire Verification Probe
  // ---------------------------------------------------------------------------

  async probeAndVerifyTransport(input: {
    transportId: string;
    subjectSystemId: string;
    capabilityId?: string;
    operationId?: string;
    requiredScopes?: string[];
    timeoutMs?: number;
  }): Promise<{
    verified: boolean;
    authorized: boolean;
    transport: DiscoveredTransportRecord;
    latencyMs?: number;
    reason: string;
  }> {
    const tr = this.transports.get(input.transportId);
    if (!tr) {
      throw new Error(`Unknown transportId "${input.transportId}".`);
    }

    // Fail-closed SDIM + SecurityEngine authority gate!
    if (this.deps.sdim.getLifecycleState() === 'REVOKED') {
      return {
        verified: false,
        authorized: false,
        transport: tr,
        reason: 'SDIM_LOCAL_REVOKED: Local node identity is revoked; live transport probing is blocked.',
      };
    }

    const auth = await this.deps.security.authorize({
      subjectSystemId: input.subjectSystemId,
      targetSystemId: tr.targetSystemId,
      capabilityId: input.capabilityId ?? 'cap.connection.verify',
      operationId: input.operationId ?? 'op.connection.probe',
      requiredScopes: input.requiredScopes && input.requiredScopes.length > 0 ? input.requiredScopes : ['read'],
    });
    if (!auth.allowed) {
      await this.recordEvent({
        kind: 'authority_denied',
        targetSystemId: tr.targetSystemId,
        subjectSystemId: input.subjectSystemId,
        transportId: tr.transportId,
        summary: `SecurityEngine denied transport probe for ${input.subjectSystemId} -> ${tr.targetSystemId}: ${auth.missingScopes.join(', ') || auth.reason}`,
      });
      return {
        verified: false,
        authorized: false,
        transport: tr,
        reason: `PERMISSION_DENIED: ${auth.missingScopes.join(', ') || auth.reason}`,
      };
    }

    if (tr.hardwareRequired) {
      return {
        verified: false,
        authorized: true,
        transport: tr,
        reason: `Hardware transport "${tr.transportKind}" cannot be verified without physical hardware attachment.`,
      };
    }

    const probeResult = await this.executeRealTransportProbe(tr, input.timeoutMs ?? 2000);
    const now = new Date().toISOString();
    tr.lastProbedAt = now;
    tr.updatedAt = now;

    if (probeResult.ok) {
      tr.status = 'verified';
      tr.liveProbeVerified = true;
      tr.latencyMs = probeResult.latencyMs;
      tr.consecutiveFailures = 0;
      tr.lastError = undefined;
      tr.lastVerifiedAt = now;
      tr.reliabilityScore = Math.min(1, Math.round((tr.reliabilityScore * 0.75 + 0.25) * 1000) / 1000);

      await this.deps.storage.set(CONN_TRANSPORTS_NS, tr.transportId, tr);
      await this.recordEvent({
        kind: 'transport_verified',
        targetSystemId: tr.targetSystemId,
        subjectSystemId: input.subjectSystemId,
        transportId: tr.transportId,
        summary: `Live probe verified "${tr.label}" (${tr.transportKind}) in ${probeResult.latencyMs}ms.`,
      });

      await this.deps.udide.operationalMemory.recordConnection({
        deviceIdentityRef: tr.targetSystemId,
        connectionMethod: tr.transportId,
        transport: tr.transportKind,
        config: { endpoint: tr.endpoint, protocol: tr.protocol, latencyMs: probeResult.latencyMs ?? 0 },
        establishmentResult: 'succeeded',
      });

      await this.syncSingleTransportToKnowledgeGraph(tr);

      return {
        verified: true,
        authorized: true,
        transport: tr,
        latencyMs: probeResult.latencyMs,
        reason: probeResult.detail,
      };
    }

    tr.status = 'failed';
    tr.liveProbeVerified = false;
    tr.consecutiveFailures += 1;
    tr.lastError = probeResult.detail;
    tr.reliabilityScore = Math.max(0.05, Math.round(tr.reliabilityScore * 0.65 * 1000) / 1000);
    await this.deps.storage.set(CONN_TRANSPORTS_NS, tr.transportId, tr);

    await this.recordEvent({
      kind: 'transport_failed',
      targetSystemId: tr.targetSystemId,
      subjectSystemId: input.subjectSystemId,
      transportId: tr.transportId,
      summary: `Live probe failed for "${tr.label}": ${probeResult.detail}`,
    });

    await this.syncSingleTransportToKnowledgeGraph(tr);

    return {
      verified: false,
      authorized: true,
      transport: tr,
      reason: probeResult.detail,
    };
  }

  // ---------------------------------------------------------------------------
  // 3. Optimal Authorized Connection Establishment (SecurityEngine + URAL)
  // ---------------------------------------------------------------------------

  async establishOptimalConnection(req: EstablishConnectionRequest): Promise<EstablishConnectionResult> {
    const capabilityId = req.capabilityId ?? 'cap.connection.transport';
    const operationId = req.operationId ?? 'op.connection.establish';
    const requiredScopes = req.requiredScopes && req.requiredScopes.length > 0 ? req.requiredScopes : ['execute'];
    const leaseMode = req.leaseMode ?? 'exclusive';
    const allowFailoverOnContention = req.allowFailoverOnContention ?? true;

    // 1. Fail-closed SDIM + SecurityEngine Authorization
    if (this.deps.sdim.getLifecycleState() === 'REVOKED') {
      return {
        established: false,
        authorized: false,
        arbitrated: false,
        status: 'denied_authority',
        contendedTransportIds: [],
        attemptedTransportIds: [],
        reason: 'SDIM_LOCAL_REVOKED: Local identity is revoked; connection establishment denied.',
      };
    }

    const authDecision = await this.deps.security.authorize({
      subjectSystemId: req.subjectSystemId,
      targetSystemId: req.targetSystemId,
      capabilityId,
      operationId,
      requiredScopes,
    });

    if (!authDecision.allowed) {
      await this.recordEvent({
        kind: 'authority_denied',
        targetSystemId: req.targetSystemId,
        subjectSystemId: req.subjectSystemId,
        summary: `SecurityEngine denied connection establishment for ${req.subjectSystemId} -> ${req.targetSystemId}: ${authDecision.missingScopes.join(', ') || authDecision.reason}`,
      });
      return {
        established: false,
        authorized: false,
        arbitrated: false,
        status: 'denied_authority',
        contendedTransportIds: [],
        attemptedTransportIds: [],
        reason: `PERMISSION_DENIED: ${authDecision.missingScopes.join(', ') || authDecision.reason}`,
      };
    }

    // 2. Gather and rank candidate transports using Knowledge Graph advisory + latency + reliability
    const candidates = this.getRankedCandidatesForTarget(req.targetSystemId, req.preferredTransportId);
    if (candidates.length === 0) {
      return {
        established: false,
        authorized: true,
        arbitrated: false,
        status: 'no_verified_transport',
        contendedTransportIds: [],
        attemptedTransportIds: [],
        reason: `No eligible non-hardware transport candidates found for "${req.targetSystemId}".`,
      };
    }

    const contendedTransportIds: string[] = [];
    const attemptedTransportIds: string[] = [];

    for (const candidate of candidates) {
      attemptedTransportIds.push(candidate.transportId);

      // 3. Acquire URAL ResourceArbitrator lease (handles occupied port / competing sessions!)
      const leaseDec = await this.deps.arbitrator.requestLease({
        resourceKey: candidate.resourceKey,
        ownerSystemId: req.targetSystemId,
        requesterSystemId: `conn:${req.subjectSystemId}`,
        holderNodeId: this.deps.nodeIdProvider(),
        mode: leaseMode,
        priority: req.priority ?? 60,
        ttlSeconds: req.ttlSeconds ?? 120,
        purpose: `Connection session ${req.subjectSystemId} -> ${req.targetSystemId} via ${candidate.transportId}`,
      });

      if (!leaseDec.granted || !leaseDec.lease) {
        contendedTransportIds.push(candidate.transportId);
        await this.recordEvent({
          kind: 'session_contention',
          targetSystemId: req.targetSystemId,
          subjectSystemId: req.subjectSystemId,
          transportId: candidate.transportId,
          summary: `URAL arbitration denied ${leaseMode} lease on "${candidate.resourceKey}" (${leaseDec.outcome}); port/transport contended.`,
        });
        if (!allowFailoverOnContention) {
          return {
            established: false,
            authorized: true,
            arbitrated: false,
            status: 'denied_contention',
            contendedTransportIds,
            attemptedTransportIds,
            reason: `URAL_CONTENTION: Transport "${candidate.transportId}" is currently occupied (${leaseDec.outcome}).`,
          };
        }
        continue;
      }

      const leaseId = leaseDec.lease.leaseId;

      // 4. Execute live wire connectivity verification before establishing session
      const probe = await this.executeRealTransportProbe(candidate, req.probeTimeoutMs ?? 2000);
      const now = new Date().toISOString();
      candidate.lastProbedAt = now;
      candidate.updatedAt = now;

      if (!probe.ok) {
        candidate.status = 'failed';
        candidate.liveProbeVerified = false;
        candidate.consecutiveFailures += 1;
        candidate.lastError = probe.detail;
        candidate.reliabilityScore = Math.max(0.05, Math.round(candidate.reliabilityScore * 0.65 * 1000) / 1000);
        await this.deps.storage.set(CONN_TRANSPORTS_NS, candidate.transportId, candidate);
        await this.deps.arbitrator.releaseLeaseWithPromotion(leaseId, {
          actorSystemId: `conn:${req.subjectSystemId}`,
        });
        await this.syncSingleTransportToKnowledgeGraph(candidate);
        continue;
      }

      // Live verification succeeded!
      candidate.status = 'verified';
      candidate.liveProbeVerified = true;
      candidate.latencyMs = probe.latencyMs;
      candidate.consecutiveFailures = 0;
      candidate.lastError = undefined;
      candidate.lastVerifiedAt = now;
      candidate.reliabilityScore = Math.min(1, Math.round((candidate.reliabilityScore * 0.8 + 0.2) * 1000) / 1000);
      await this.deps.storage.set(CONN_TRANSPORTS_NS, candidate.transportId, candidate);

      const session: ManagedConnectionSession = {
        sessionId: `csess_${crypto.randomUUID().slice(0, 14)}`,
        continuityToken: `ctok_${crypto.randomBytes(12).toString('hex')}`,
        subjectSystemId: req.subjectSystemId,
        targetSystemId: req.targetSystemId,
        capabilityId,
        operationId,
        requiredScopes: [...requiredScopes],
        activeTransportId: candidate.transportId,
        activeTransportKind: candidate.transportKind,
        activeEndpoint: candidate.endpoint,
        activeLeaseId: leaseId,
        activeResourceKey: candidate.resourceKey,
        leaseMode,
        status: 'active',
        heartbeatCount: 1,
        failoverCount: 0,
        failoverHistory: [],
        lastLatencyMs: probe.latencyMs,
        lastVerifiedAt: now,
        establishedAt: now,
        updatedAt: now,
      };

      this.sessions.set(session.sessionId, session);
      await this.deps.storage.set(CONN_SESSIONS_NS, session.sessionId, session);

      await this.recordEvent({
        kind: 'session_established',
        targetSystemId: req.targetSystemId,
        subjectSystemId: req.subjectSystemId,
        transportId: candidate.transportId,
        sessionId: session.sessionId,
        summary: `Established authorized session ${session.sessionId} over verified ${candidate.transportKind} (${candidate.endpoint}) in ${probe.latencyMs}ms.`,
      });

      await this.deps.saie.recordOutcomeFeedback({
        actorId: req.subjectSystemId,
        sourceNodeId: this.deps.nodeIdProvider(),
        systemId: req.targetSystemId,
        capabilityId,
        resourceKey: candidate.resourceKey,
        actionType: 'capability_verify',
        succeeded: true,
        latencyMs: probe.latencyMs ?? 1,
        contentionOccurred: contendedTransportIds.length > 0,
      });

      await this.syncSingleTransportToKnowledgeGraph(candidate);

      return {
        established: true,
        authorized: true,
        arbitrated: true,
        status: 'active',
        session,
        selectedTransport: candidate,
        contendedTransportIds,
        attemptedTransportIds,
        reason:
          contendedTransportIds.length > 0
            ? `Primary candidate(s) contended in URAL (${contendedTransportIds.join(', ')}); automatically established verified connection via alternate transport "${candidate.transportId}" (${probe.latencyMs}ms).`
            : `Established verified connection via "${candidate.transportId}" (${probe.latencyMs}ms).`,
      };
    }

    const allContended = contendedTransportIds.length === attemptedTransportIds.length && contendedTransportIds.length > 0;
    return {
      established: false,
      authorized: true,
      arbitrated: !allContended,
      status: allContended ? 'denied_contention' : 'no_verified_transport',
      contendedTransportIds,
      attemptedTransportIds,
      reason: allContended
        ? `All eligible transports for "${req.targetSystemId}" are currently held by competing URAL leases (${contendedTransportIds.join(', ')}).`
        : `No candidate transport for "${req.targetSystemId}" passed live connectivity verification.`,
    };
  }

  // ---------------------------------------------------------------------------
  // 4. Connection Continuity, Failure Detection & Automatic Failover
  // ---------------------------------------------------------------------------

  async verifyOrRecoverSession(sessionId: string, timeoutMs = 2000): Promise<SessionHealthResult> {
    const session = this.sessions.get(sessionId);
    if (!session) {
      throw new Error(`Unknown connection session "${sessionId}".`);
    }

    if (session.status === 'revoked') {
      return {
        sessionId,
        healthy: false,
        recovered: false,
        failedOver: false,
        revoked: true,
        status: 'revoked',
        activeTransportId: session.activeTransportId,
        reason: session.terminationReason ?? 'Session was revoked by SecurityEngine.',
        session,
      };
    }

    if (session.status === 'closed') {
      return {
        sessionId,
        healthy: false,
        recovered: false,
        failedOver: false,
        revoked: false,
        status: 'closed',
        activeTransportId: session.activeTransportId,
        reason: 'Session is already closed.',
        session,
      };
    }

    // MANDATORY: Revalidate SecurityEngine permissions BEFORE any health check or failover!
    const auth = await this.deps.security.authorize({
      subjectSystemId: session.subjectSystemId,
      targetSystemId: session.targetSystemId,
      capabilityId: session.capabilityId,
      operationId: session.operationId,
      requiredScopes: session.requiredScopes,
    });

    if (!auth.allowed) {
      await this.revokeSingleSession(
        session,
        `Mid-operation permission revalidation failed: ${auth.missingScopes.join(', ') || auth.reason}`
      );
      return {
        sessionId,
        healthy: false,
        recovered: false,
        failedOver: false,
        revoked: true,
        status: 'revoked',
        activeTransportId: session.activeTransportId,
        reason: session.terminationReason ?? 'Permission revoked.',
        session,
      };
    }

    // Probe current active transport live
    const currentTransport = this.transports.get(session.activeTransportId);
    if (currentTransport) {
      const probe = await this.executeRealTransportProbe(currentTransport, timeoutMs);
      const now = new Date().toISOString();
      currentTransport.lastProbedAt = now;
      currentTransport.updatedAt = now;

      if (probe.ok) {
        currentTransport.status = 'verified';
        currentTransport.liveProbeVerified = true;
        currentTransport.latencyMs = probe.latencyMs;
        currentTransport.lastVerifiedAt = now;
        currentTransport.consecutiveFailures = 0;
        await this.deps.storage.set(CONN_TRANSPORTS_NS, currentTransport.transportId, currentTransport);

        session.status = 'active';
        session.heartbeatCount += 1;
        session.lastLatencyMs = probe.latencyMs;
        session.lastVerifiedAt = now;
        session.updatedAt = now;
        await this.deps.storage.set(CONN_SESSIONS_NS, session.sessionId, session);

        return {
          sessionId,
          healthy: true,
          recovered: false,
          failedOver: false,
          revoked: false,
          status: 'active',
          activeTransportId: session.activeTransportId,
          latencyMs: probe.latencyMs,
          reason: `Active transport "${session.activeTransportId}" verified healthy (${probe.latencyMs}ms).`,
          session,
        };
      }

      // Active transport FAILED! Mark failed & release old URAL lease before failover
      currentTransport.status = 'failed';
      currentTransport.liveProbeVerified = false;
      currentTransport.consecutiveFailures += 1;
      currentTransport.lastError = probe.detail;
      currentTransport.reliabilityScore = Math.max(0.05, Math.round(currentTransport.reliabilityScore * 0.6 * 1000) / 1000);
      await this.deps.storage.set(CONN_TRANSPORTS_NS, currentTransport.transportId, currentTransport);
      await this.syncSingleTransportToKnowledgeGraph(currentTransport);
    }

    const oldTransportId = session.activeTransportId;
    if (session.activeLeaseId) {
      await this.deps.arbitrator.releaseLeaseWithPromotion(session.activeLeaseId, {
        actorSystemId: `conn:${session.subjectSystemId}`,
      });
      session.activeLeaseId = undefined;
    }

    session.status = 'recovering';
    session.updatedAt = new Date().toISOString();

    // Attempt automatic failover to the best alternative authorized, non-contended, live-verified transport!
    const alternatives = this.getRankedCandidatesForTarget(session.targetSystemId).filter(
      (c) => c.transportId !== oldTransportId
    );

    for (const alt of alternatives) {
      const leaseDec = await this.deps.arbitrator.requestLease({
        resourceKey: alt.resourceKey,
        ownerSystemId: session.targetSystemId,
        requesterSystemId: `conn:${session.subjectSystemId}`,
        holderNodeId: this.deps.nodeIdProvider(),
        mode: session.leaseMode,
        priority: 75,
        ttlSeconds: 120,
        purpose: `Failover recovery for session ${session.sessionId} -> ${alt.transportId}`,
      });
      if (!leaseDec.granted || !leaseDec.lease) {
        continue;
      }

      const probe = await this.executeRealTransportProbe(alt, timeoutMs);
      const now = new Date().toISOString();
      alt.lastProbedAt = now;
      alt.updatedAt = now;

      if (!probe.ok) {
        alt.status = 'failed';
        alt.liveProbeVerified = false;
        alt.consecutiveFailures += 1;
        alt.lastError = probe.detail;
        await this.deps.storage.set(CONN_TRANSPORTS_NS, alt.transportId, alt);
        await this.deps.arbitrator.releaseLeaseWithPromotion(leaseDec.lease.leaseId, {
          actorSystemId: `conn:${session.subjectSystemId}`,
        });
        await this.syncSingleTransportToKnowledgeGraph(alt);
        continue;
      }

      // Failover transport verified! Preserve sessionId and continuityToken!
      alt.status = 'verified';
      alt.liveProbeVerified = true;
      alt.latencyMs = probe.latencyMs;
      alt.lastVerifiedAt = now;
      alt.consecutiveFailures = 0;
      alt.lastError = undefined;
      await this.deps.storage.set(CONN_TRANSPORTS_NS, alt.transportId, alt);

      session.activeTransportId = alt.transportId;
      session.activeTransportKind = alt.transportKind;
      session.activeEndpoint = alt.endpoint;
      session.activeLeaseId = leaseDec.lease.leaseId;
      session.activeResourceKey = alt.resourceKey;
      session.status = 'active';
      session.failoverCount += 1;
      session.heartbeatCount += 1;
      session.lastLatencyMs = probe.latencyMs;
      session.lastVerifiedAt = now;
      session.updatedAt = now;
      session.failoverHistory.push({
        occurredAt: now,
        fromTransportId: oldTransportId,
        toTransportId: alt.transportId,
        reason: `Primary transport "${oldTransportId}" lost connectivity; failed over to verified "${alt.transportId}".`,
        newLatencyMs: probe.latencyMs,
        continuityPreserved: true,
      });

      await this.deps.storage.set(CONN_SESSIONS_NS, session.sessionId, session);
      await this.recordEvent({
        kind: 'session_failover',
        targetSystemId: session.targetSystemId,
        subjectSystemId: session.subjectSystemId,
        transportId: alt.transportId,
        sessionId: session.sessionId,
        summary: `Session ${session.sessionId} automatically failed over from "${oldTransportId}" to verified "${alt.transportId}" (${probe.latencyMs}ms) with continuity preserved.`,
      });

      await this.deps.saie.recordOutcomeFeedback({
        actorId: session.subjectSystemId,
        sourceNodeId: this.deps.nodeIdProvider(),
        systemId: session.targetSystemId,
        capabilityId: session.capabilityId,
        resourceKey: alt.resourceKey,
        actionType: 'capability_failover',
        succeeded: true,
        latencyMs: probe.latencyMs ?? 1,
      });

      await this.syncSingleTransportToKnowledgeGraph(alt);

      return {
        sessionId,
        healthy: true,
        recovered: true,
        failedOver: true,
        revoked: false,
        status: 'active',
        activeTransportId: alt.transportId,
        latencyMs: probe.latencyMs,
        reason: `Automatic failover succeeded: migrated from "${oldTransportId}" to verified "${alt.transportId}" (${probe.latencyMs}ms) with session continuity preserved.`,
        session,
      };
    }

    // No healthy alternative available
    session.status = 'degraded';
    session.updatedAt = new Date().toISOString();
    await this.deps.storage.set(CONN_SESSIONS_NS, session.sessionId, session);

    await this.deps.saie.recordOutcomeFeedback({
      actorId: session.subjectSystemId,
      sourceNodeId: this.deps.nodeIdProvider(),
      systemId: session.targetSystemId,
      capabilityId: session.capabilityId,
      actionType: 'capability_failover',
      succeeded: false,
      latencyMs: timeoutMs,
    });

    return {
      sessionId,
      healthy: false,
      recovered: false,
      failedOver: false,
      revoked: false,
      status: 'degraded',
      activeTransportId: session.activeTransportId,
      reason: `Primary transport "${oldTransportId}" failed and no alternative verified transport was reachable.`,
      session,
    };
  }

  async closeSession(sessionId: string, reason = 'Closed by operator'): Promise<ManagedConnectionSession> {
    const session = this.sessions.get(sessionId);
    if (!session) {
      throw new Error(`Unknown connection session "${sessionId}".`);
    }
    if (session.activeLeaseId) {
      await this.deps.arbitrator.releaseLeaseWithPromotion(session.activeLeaseId, {
        actorSystemId: `conn:${session.subjectSystemId}`,
      });
      session.activeLeaseId = undefined;
    }
    session.status = 'closed';
    session.terminationReason = reason;
    session.updatedAt = new Date().toISOString();
    await this.deps.storage.set(CONN_SESSIONS_NS, session.sessionId, session);
    await this.recordEvent({
      kind: 'session_closed',
      targetSystemId: session.targetSystemId,
      subjectSystemId: session.subjectSystemId,
      transportId: session.activeTransportId,
      sessionId: session.sessionId,
      summary: `Closed session ${session.sessionId}: ${reason}`,
    });
    return session;
  }

  /**
   * Called immediately by SoSCPlatform when SecurityEngine or DACP revokes a grant!
   * Terminates every matching active session fail-closed and releases all URAL leases.
   */
  async handleRevocationInterrupt(
    subjectSystemId: string,
    reason: string,
    targetSystemId?: string
  ): Promise<{ revokedSessionIds: string[] }> {
    const revokedSessionIds: string[] = [];
    for (const session of this.sessions.values()) {
      if (session.subjectSystemId !== subjectSystemId) continue;
      if (targetSystemId && targetSystemId !== '*' && session.targetSystemId !== targetSystemId) continue;
      if (session.status === 'closed' || session.status === 'revoked') continue;

      await this.revokeSingleSession(session, reason);
      revokedSessionIds.push(session.sessionId);
    }
    return { revokedSessionIds };
  }

  // ---------------------------------------------------------------------------
  // 5. Verified-Only Destination Query (Everyday Mode & Action Routing)
  // ---------------------------------------------------------------------------

  /**
   * Returns STRICTLY verified transport methods for a destination system/device.
   * NEVER exposes 'advertised', 'discovered', 'available', 'degraded', 'failed',
   * or 'revoked' transports as selectable options.
   */
  getVerifiedTransportsForDestination(targetSystemId: string): {
    targetSystemId: string;
    verifiedTransports: DiscoveredTransportRecord[];
    unverifiedExcludedCount: number;
    stateBreakdown: Record<TransportReadinessState, number>;
  } {
    const allForTarget = Array.from(this.transports.values()).filter((t) => t.targetSystemId === targetSystemId);
    const stateBreakdown: Record<TransportReadinessState, number> = {
      advertised: 0,
      discovered: 0,
      available: 0,
      verified: 0,
      degraded: 0,
      failed: 0,
      revoked: 0,
    };

    const verifiedTransports: DiscoveredTransportRecord[] = [];
    for (const t of allForTarget) {
      stateBreakdown[t.status]++;
      if (t.status === 'verified' && t.liveProbeVerified) {
        verifiedTransports.push(t);
      }
    }

    verifiedTransports.sort(
      (a, b) =>
        (a.latencyMs ?? 9999) - (b.latencyMs ?? 9999) ||
        b.reliabilityScore - a.reliabilityScore ||
        b.priorityWeight - a.priorityWeight
    );

    return {
      targetSystemId,
      verifiedTransports,
      unverifiedExcludedCount: allForTarget.length - verifiedTransports.length,
      stateBreakdown,
    };
  }

  getConnectionFactSnapshots(): ConnectionFactSnapshot[] {
    return Array.from(this.transports.values()).map((t) => ({
      systemId: t.targetSystemId,
      transportId: t.transportId,
      transportKind: t.transportKind,
      endpoint: t.endpoint,
      status: t.status,
      latencyMs: t.latencyMs,
      protocol: t.protocol,
    }));
  }

  listTransports(targetSystemId?: string): DiscoveredTransportRecord[] {
    const all = Array.from(this.transports.values());
    return targetSystemId ? all.filter((t) => t.targetSystemId === targetSystemId) : all;
  }

  listSessions(activeOnly = false): ManagedConnectionSession[] {
    const all = Array.from(this.sessions.values());
    return activeOnly ? all.filter((s) => s.status === 'active' || s.status === 'recovering') : all;
  }

  getSession(sessionId: string): ManagedConnectionSession | undefined {
    return this.sessions.get(sessionId);
  }

  getOverview() {
    const transports = Array.from(this.transports.values());
    const byState: Record<TransportReadinessState, number> = {
      advertised: 0,
      discovered: 0,
      available: 0,
      verified: 0,
      degraded: 0,
      failed: 0,
      revoked: 0,
    };
    for (const t of transports) {
      byState[t.status]++;
    }
    const sessions = Array.from(this.sessions.values());
    return {
      totalTransports: transports.length,
      transportsByState: byState,
      verifiedTransportCount: byState.verified,
      activeSessionCount: sessions.filter((s) => s.status === 'active').length,
      revokedSessionCount: sessions.filter((s) => s.status === 'revoked').length,
      totalFailovers: sessions.reduce((acc, s) => acc + s.failoverCount, 0),
      transports,
      sessions: sessions.slice(-25).reverse(),
      recentEvents: this.events.slice(-25).reverse(),
    };
  }

  // ---------------------------------------------------------------------------
  // Internal Helpers: Ranking, Real Wire Probes, Revocation & KG Sync
  // ---------------------------------------------------------------------------

  private getRankedCandidatesForTarget(
    targetSystemId: string,
    preferredTransportId?: string
  ): DiscoveredTransportRecord[] {
    const advisory = this.deps.knowledgeGraph.getAdvisoryForTarget(targetSystemId);
    const verifiedKgIds = new Set(advisory.verifiedTransports.map((v) => v.transportNodeId));

    const eligible = Array.from(this.transports.values()).filter(
      (t) => t.targetSystemId === targetSystemId && !t.hardwareRequired && t.status !== 'revoked'
    );

    const scoreOf = (t: DiscoveredTransportRecord): number => {
      let score = t.priorityWeight;
      if (t.transportId === preferredTransportId) score += 200;
      if (t.status === 'verified' && t.liveProbeVerified) score += 80;
      else if (t.status === 'available') score += 35;
      else if (t.status === 'discovered') score += 20;
      else if (t.status === 'failed') score -= 40;

      if (verifiedKgIds.has(`transport:${t.transportId}`)) score += 15;
      score += Math.round(t.reliabilityScore * 40);
      if (typeof t.latencyMs === 'number') {
        score -= Math.min(35, Math.round(t.latencyMs / 25));
      }
      score -= t.consecutiveFailures * 15;
      return score;
    };

    return eligible.sort((a, b) => scoreOf(b) - scoreOf(a));
  }

  private async executeRealTransportProbe(
    tr: DiscoveredTransportRecord,
    timeoutMs: number
  ): Promise<{ ok: boolean; latencyMs?: number; detail: string }> {
    const t0 = performance.now();

    if (tr.transportKind === 'in_process_connector') {
      const connector = this.deps.connectors.getConnectorBySystemId(tr.targetSystemId);
      if (!connector) {
        return { ok: false, detail: `Connector for "${tr.targetSystemId}" is not attached.` };
      }
      const status = connector.getStatus();
      if (status !== 'connected' && status !== 'authenticated') {
        return { ok: false, detail: `Connector for "${tr.targetSystemId}" is in state "${status}".` };
      }
      try {
        const health = await connector.reportState();
        const latencyMs = Math.max(0.1, Math.round((performance.now() - t0) * 100) / 100);
        if (health.healthStatus === 'healthy' || health.healthStatus === 'degraded') {
          return {
            ok: true,
            latencyMs,
            detail: `Connector health check passed (${health.healthStatus}) in ${latencyMs}ms.`,
          };
        }
        return { ok: false, detail: `Connector health check reported "${health.healthStatus}".` };
      } catch (err) {
        return { ok: false, detail: `Connector health check error: ${(err as Error).message}` };
      }
    }

    if (tr.transportKind === 'tcp_socket') {
      let parsed: URL;
      try {
        parsed = new URL(tr.endpoint.startsWith('tcp://') ? tr.endpoint : `tcp://${tr.endpoint}`);
      } catch {
        return { ok: false, detail: `Malformed TCP endpoint "${tr.endpoint}".` };
      }
      const host = parsed.hostname.replace(/^\[|\]$/g, '');
      const port = Number(parsed.port);
      if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
        return { ok: false, detail: `Invalid TCP host/port in "${tr.endpoint}".` };
      }
      if (isCloudMetadataAddress(host)) {
        return { ok: false, detail: `Blocked cloud metadata address "${host}".` };
      }
      const ipCheck = net.isIP(host) !== 0 ? isBlockedIpAddress(host) : { blocked: host === 'localhost' };
      if (ipCheck.blocked && !this.deps.allowPrivateLanProbes) {
        return {
          ok: false,
          detail: `Private/loopback TCP probe to "${host}" denied because allowPrivateLanProbes is disabled.`,
        };
      }

      return new Promise((resolve) => {
        const socket = new net.Socket();
        let settled = false;
        const finish = (ok: boolean, detail: string) => {
          if (settled) return;
          settled = true;
          socket.destroy();
          const latencyMs = Math.max(0.1, Math.round((performance.now() - t0) * 100) / 100);
          resolve({ ok, latencyMs: ok ? latencyMs : undefined, detail });
        };

        socket.setTimeout(timeoutMs);
        socket.once('connect', () => {
          finish(true, `Live TCP handshake succeeded to ${host}:${port}.`);
        });
        socket.once('timeout', () => {
          finish(false, `TCP probe timed out after ${timeoutMs}ms to ${host}:${port}.`);
        });
        socket.once('error', (err) => {
          finish(false, `TCP probe error to ${host}:${port}: ${err.message}`);
        });
        socket.connect(port, host);
      });
    }

    if (tr.transportKind === 'http_endpoint' || tr.transportKind === 'udca_peer_http') {
      let parsed: URL;
      try {
        parsed = new URL(tr.endpoint);
      } catch {
        return { ok: false, detail: `Malformed HTTP endpoint "${tr.endpoint}".` };
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return { ok: false, detail: `Unsupported protocol "${parsed.protocol}".` };
      }
      const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      if (isCloudMetadataAddress(host)) {
        return { ok: false, detail: `Blocked cloud metadata address "${host}".` };
      }

      const isPrivateOrLoopback =
        host === 'localhost' || (net.isIP(host) !== 0 && isBlockedIpAddress(host).blocked);

      try {
        if (isPrivateOrLoopback) {
          if (!this.deps.allowPrivateLanProbes) {
            return {
              ok: false,
              detail: `Private/loopback HTTP probe to "${host}" denied by SSRF policy.`,
            };
          }
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), timeoutMs);
          try {
            const resp = await fetch(parsed.toString(), {
              method: 'GET',
              redirect: 'manual',
              signal: controller.signal,
            });
            const latencyMs = Math.max(0.1, Math.round((performance.now() - t0) * 100) / 100);
            if (resp.status >= 200 && resp.status < 400) {
              return { ok: true, latencyMs, detail: `Live HTTP probe returned ${resp.status} in ${latencyMs}ms.` };
            }
            return { ok: false, detail: `HTTP probe returned non-success status ${resp.status}.` };
          } finally {
            clearTimeout(timer);
          }
        }

        // Public endpoints ALWAYS use full hop-by-hop SSRF-protected safeOutboundFetch
        const { response } = await safeOutboundFetch(parsed.toString(), { timeoutMs });
        const latencyMs = Math.max(0.1, Math.round((performance.now() - t0) * 100) / 100);
        if (response.status >= 200 && response.status < 400) {
          return { ok: true, latencyMs, detail: `SSRF-safe HTTP probe returned ${response.status} in ${latencyMs}ms.` };
        }
        return { ok: false, detail: `HTTP probe returned status ${response.status}.` };
      } catch (err) {
        return { ok: false, detail: `HTTP probe failed: ${(err as Error).message}` };
      }
    }

    return { ok: false, detail: `Unsupported transport kind "${tr.transportKind}".` };
  }

  private async revokeSingleSession(session: ManagedConnectionSession, reason: string): Promise<void> {
    if (session.activeLeaseId) {
      await this.deps.arbitrator.releaseLeaseWithPromotion(session.activeLeaseId, {
        actorSystemId: `conn:${session.subjectSystemId}`,
      });
      session.activeLeaseId = undefined;
    }
    session.status = 'revoked';
    session.terminationReason = reason;
    session.updatedAt = new Date().toISOString();
    await this.deps.storage.set(CONN_SESSIONS_NS, session.sessionId, session);
    await this.recordEvent({
      kind: 'session_revoked',
      targetSystemId: session.targetSystemId,
      subjectSystemId: session.subjectSystemId,
      transportId: session.activeTransportId,
      sessionId: session.sessionId,
      summary: `Revoked session ${session.sessionId} immediately and released URAL lease: ${reason}`,
    });
  }

  private async syncSingleTransportToKnowledgeGraph(tr: DiscoveredTransportRecord): Promise<void> {
    const sysNodeId = `system:${tr.targetSystemId}`;
    const trNodeId = `transport:${tr.transportId}`;
    const prov = tr.status === 'verified' ? 'verified' : 'observed';

    if (!this.deps.knowledgeGraph.getNode(sysNodeId)) {
      await this.deps.knowledgeGraph.upsertNode({
        nodeId: sysNodeId,
        kind: 'system',
        label: tr.targetSystemId,
        sourceSubsystem: 'connection_intelligence',
        provenance: prov,
        tags: ['system'],
      });
    }

    await this.deps.knowledgeGraph.upsertNode({
      nodeId: trNodeId,
      kind: 'transport',
      label: `${tr.label} [${tr.status}]`,
      sourceSubsystem: 'connection_intelligence',
      provenance: prov,
      confidence: tr.status === 'verified' ? 0.99 : tr.status === 'failed' ? 0.35 : 0.65,
      tags: ['transport', tr.transportKind, `state:${tr.status}`],
      attributes: {
        transportId: tr.transportId,
        transportKind: tr.transportKind,
        endpoint: tr.endpoint,
        readinessState: tr.status,
        latencyMs: tr.latencyMs ?? -1,
      },
    });

    await this.deps.knowledgeGraph.assertEdge({
      sourceNodeId: sysNodeId,
      targetNodeId: trNodeId,
      predicate: tr.status === 'verified' ? 'verified_over' : 'supports_transport',
      provenance: prov,
      sourceSubsystem: 'connection_intelligence',
      evidenceSummary: `Transport "${tr.transportId}" (${tr.transportKind}) is "${tr.status}"${typeof tr.latencyMs === 'number' ? ` (${tr.latencyMs}ms)` : ''}.`,
    });
  }

  private async recordEvent(input: Omit<ConnectionIntelligenceEvent, 'eventId' | 'timestamp'>): Promise<void> {
    const evt: ConnectionIntelligenceEvent = {
      eventId: `cevt_${crypto.randomUUID().slice(0, 12)}`,
      timestamp: new Date().toISOString(),
      ...input,
    };
    this.events.push(evt);
    if (this.events.length > 200) {
      this.events.splice(0, this.events.length - 200);
    }
    await this.deps.storage.set(CONN_EVENTS_NS, evt.eventId, evt);
  }
}
