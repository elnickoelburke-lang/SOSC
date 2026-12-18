import os from 'node:os';
import path from 'node:path';
import { ExternalTextProcessorConnector } from './connectors/adapters/external-sdk-text.js';
import {
  GenericRestConnector,
  safeOutboundFetch,
  validateSafeOutboundUrl,
} from './connectors/adapters/generic-rest.js';
import { HostRuntimeConnector } from './connectors/adapters/host-runtime.js';
import { WorkspaceInboxConnector } from './connectors/adapters/workspace-inbox.js';
import { ConnectorManager } from './connectors/manager.js';
import { ConnectorConfig, UniversalConnector } from './connectors/types.js';
import { getDeveloperDocumentation } from './developer/docs.js';
import { HybridCoordinator } from './hybrid/coordinator.js';
import { CommunicationBus } from './messaging/bus.js';
import { inspectOsiStack } from './messaging/osi-stack.js';
import {
  HttpBusTransport,
  TcpSocketTransport,
  UdpDatagramTransport,
  WebSocketBusTransport,
} from './messaging/osi-transports.js';
import { InProcessBusTransport } from './messaging/transport.js';
import { OrchestrationEngine, ORCHESTRATOR_SYSTEM_ID } from './orchestration/engine.js';
import { CapabilityRegistry } from './registry/registry.js';
import { SecurityEngine } from './security/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from './storage/storage.js';
import { ResourceArbitrator } from './udca/arbitrator.js';
import {
  NATIVE_AGENT_SPECIFICATIONS,
  runFederationConformanceSuite,
  runUdcaConformanceSuite,
} from './udca/conformance.js';
import { DistributedCoordinator } from './udca/coordination.js';
import { DISCOVERY_ADAPTER_CATALOG, PeerFederationManager } from './udca/federation.js';
import { UniversalNodeIdentityManager } from './udca/identity.js';
import { CapabilityNegotiator } from './udca/negotiator.js';
import { SignedNodeStateSnapshot, SignedUdcaNodeManifest, UDCA_SPEC_VERSION } from './udca/types.js';
import { USIC_CURRENT_VERSION } from './usic/types.js';

export interface PlatformSettings {
  logLevel: 'debug' | 'info' | 'warn' | 'error';
  registrationTtlSeconds: number;
  defaultPlanner: 'deterministic' | 'gemini';
  enforceApprovalForHighSensitivity: boolean;
}

/**
 * SoSCPlatform: Self-contained headless Systems-of-Systems Coordination engine.
 * - Zero pre-seeded or simulated endpoints on fresh startup.
 * - Full 7-layer OSI protocol & transport integration (L1–L3 live inspection,
 *   L4 TCP & UDP sockets, L5 authenticated sessions, L6 JSON/Gzip/SHA-256/TLS,
 *   L7 HTTP/REST, RFC 6455 WebSocket, and In-Process Bus).
 * - Full StorageAdapter persistence across Registry, Bus, Security, Orchestration,
 *   ConnectorManager, and HybridCoordinator.
 */
export class SoSCPlatform {
  readonly storage: StorageAdapter;
  readonly connectors: ConnectorManager;
  readonly registry: CapabilityRegistry;
  readonly bus: CommunicationBus;
  readonly security: SecurityEngine;
  readonly orchestration: OrchestrationEngine;
  readonly hybrid: HybridCoordinator;
  readonly nodeIdentity: UniversalNodeIdentityManager;
  readonly negotiator: CapabilityNegotiator;
  readonly arbitrator: ResourceArbitrator;
  readonly federation: PeerFederationManager;
  readonly coordinator: DistributedCoordinator;
  readonly workspaceRoot: string;

  private readonly tcpTransport = new TcpSocketTransport();
  private readonly udpTransport = new UdpDatagramTransport();
  private readonly httpTransport = new HttpBusTransport('http');
  private readonly restTransport = new HttpBusTransport('rest');
  private readonly wsTransport = new WebSocketBusTransport();

  private orchestratorToken?: string;
  private initialized = false;
  private startedAt = new Date().toISOString();
  private settings: PlatformSettings = {
    logLevel: 'info',
    registrationTtlSeconds: 3600,
    defaultPlanner: 'deterministic',
    enforceApprovalForHighSensitivity: true,
  };

  constructor(
    options: {
      storage?: StorageAdapter;
      signingSecret?: string;
      workspaceRoot?: string;
      allowPrivateLanFederation?: boolean;
      stalePeerTimeoutMs?: number;
    } = {}
  ) {
    this.storage = options.storage ?? new MemoryStorageAdapter();
    this.workspaceRoot = path.resolve(options.workspaceRoot ?? path.join(process.cwd(), '.sosc-workspace'));
    this.connectors = new ConnectorManager(this.storage);
    this.registry = new CapabilityRegistry(this.storage, this.settings.registrationTtlSeconds);
    this.bus = new CommunicationBus(this.storage);
    this.security = new SecurityEngine(this.storage, options.signingSecret);
    this.orchestration = new OrchestrationEngine(
      this.registry,
      this.connectors,
      this.bus,
      this.security,
      this.storage
    );
    this.hybrid = new HybridCoordinator(this.storage);
    this.nodeIdentity = new UniversalNodeIdentityManager(this.storage);
    this.negotiator = new CapabilityNegotiator(this.registry, this.bus, this.security, this.storage);
    this.arbitrator = new ResourceArbitrator(this.storage);
    this.federation = new PeerFederationManager(
      this.storage,
      (count) => {
        this.hybrid.setVerifiedPeerCount(count);
      },
      { allowPrivateLanFederation: options.allowPrivateLanFederation }
    );
    this.coordinator = new DistributedCoordinator({
      identity: this.nodeIdentity,
      registry: this.registry,
      arbitrator: this.arbitrator,
      federation: this.federation,
      hybrid: this.hybrid,
      storage: this.storage,
      options: { stalePeerTimeoutMs: options.stalePeerTimeoutMs },
    });

    // Register genuine active OSI transports across Layer 4 and Layer 7
    this.bus.registerTransport(new InProcessBusTransport());
    this.bus.registerTransport(this.tcpTransport);
    this.bus.registerTransport(this.udpTransport);
    this.bus.registerTransport(this.httpTransport);
    this.bus.registerTransport(this.restTransport);
    this.bus.registerTransport(this.wsTransport);
  }

  async initialize(): Promise<void> {
    if (this.initialized) return;

    await this.registry.hydrate();
    await this.bus.hydrate();
    await this.security.hydrate();
    await this.orchestration.hydrate();
    await this.connectors.hydrate();
    await this.hybrid.hydrate();
    await this.nodeIdentity.initialize();
    await this.negotiator.hydrate();
    await this.arbitrator.hydrate();
    await this.federation.hydrate();
    await this.coordinator.hydrate();

    // Provision core orchestrator cryptographic identity and active session
    const { issuedSecret } = await this.security.registerIdentity(
      ORCHESTRATOR_SYSTEM_ID,
      'SoSC Core Orchestration Engine',
      'local_host',
      'verified'
    );
    const auth = await this.security.authenticateSystem(ORCHESTRATOR_SYSTEM_ID, issuedSecret, 86400);
    if (auth.authenticated && auth.token) {
      this.orchestratorToken = auth.token;
    }

    // Rehydrate persisted connectors with their saved config & desiredConnected state
    const persistedBySystem = new Map(
      this.connectors.listPersistedConnectorRecords().map((r) => [r.systemId, r])
    );

    for (const saved of this.registry.listSystems(false)) {
      if (this.connectors.getConnectorBySystemId(saved.systemId)) continue;
      const meta = persistedBySystem.get(saved.systemId);
      const shouldConnect = meta ? meta.desiredConnected : saved.connected;

      if (saved.systemId === 'sys.host.linux-runtime' || meta?.connectorKind === 'host_runtime') {
        await this.attachConnectorOnly(
          new HostRuntimeConnector(
            path.join(this.workspaceRoot, 'exports'),
            saved.systemId,
            meta?.connectorId ?? saved.connectorId ?? 'conn.host.runtime-01'
          ),
          shouldConnect,
          meta?.config,
          false
        );
      } else if (saved.systemId === 'sys.storage.workspace-inbox' || meta?.connectorKind === 'workspace_inbox') {
        await this.attachConnectorOnly(
          new WorkspaceInboxConnector(
            path.join(this.workspaceRoot, 'inbox'),
            saved.systemId,
            meta?.connectorId ?? saved.connectorId ?? 'conn.storage.inbox-01'
          ),
          shouldConnect,
          meta?.config,
          false
        );
      } else if (saved.systemId === 'sys.sdk.text-processor-01' || meta?.connectorKind === 'external_sdk') {
        await this.attachConnectorOnly(
          new ExternalTextProcessorConnector(
            saved.systemId,
            meta?.connectorId ?? saved.connectorId ?? 'conn.sdk.text-processor-01'
          ),
          shouldConnect,
          meta?.config,
          false
        );
      } else if (
        saved.contract.origin === 'remote_network' &&
        (meta?.config?.endpointUri || saved.contract.endpoints[0]?.uri)
      ) {
        const uri = meta?.config?.endpointUri ?? saved.contract.endpoints[0]!.uri;
        try {
          await this.attachConnectorOnly(
            new GenericRestConnector(
              saved.systemId,
              uri,
              meta?.connectorId ?? saved.connectorId ?? `conn.${saved.systemId}`
            ),
            shouldConnect,
            meta?.config,
            false
          );
        } catch {
          // Leave connector unattached if saved URI fails SSRF validation
        }
      }
    }

    this.initialized = true;
  }

  async close(): Promise<void> {
    await this.bus.close();
    await this.hybrid.flush();
  }

  getOrchestratorSessionToken(): string | undefined {
    return this.orchestratorToken;
  }

  private async attachConnectorOnly(
    connector: UniversalConnector,
    connectNow: boolean,
    initialConfig?: Partial<ConnectorConfig>,
    persist = true
  ): Promise<void> {
    await this.connectors.registerConnector(connector, initialConfig, {
      persist,
      desiredConnected: connectNow,
    });
    if (connectNow) {
      await this.connectors.connectConnector(connector.connectorId);
    }
    const contract = await connector.identify();

    await this.bus.registerEndpoint(
      contract.systemId,
      async (message) => {
        if (message.plane === 'control' && message.messageType === 'capability_exchange') {
          const caps = await connector.discoverCapabilities();
          return {
            acknowledged: true,
            systemId: contract.systemId,
            transport: message.transport,
            capabilities: caps.map((c) => ({ capabilityId: c.capabilityId, version: c.version })),
          };
        }
        if (message.plane === 'control' && message.messageType === 'discovery') {
          const currentContract = await connector.identify();
          return {
            systemId: currentContract.systemId,
            contractVersion: currentContract.contractVersion,
            origin: currentContract.origin,
            transport: message.transport,
          };
        }
        if (
          (message.plane === 'control' && message.messageType === 'operational_instruction') ||
          message.plane === 'data'
        ) {
          const opId = String(message.payload.operationId ?? '');
          const input = (message.payload.input as Record<string, unknown>) ?? {};
          const opResult = await connector.invokeOperation({
            operationId: opId,
            input,
            correlationId: message.correlationId,
            callerSystemId: message.sourceSystemId,
          });
          return opResult as unknown as Record<string, unknown>;
        }
        return {
          acknowledged: true,
          systemId: contract.systemId,
          plane: message.plane,
          transport: message.transport,
        };
      },
      'all'
    );

    this.hybrid.registerLocalSubsystem(contract.systemId, contract.origin !== 'remote_network');

    connector.onEvent((evt) => {
      if (evt.type === 'state_change') {
        if (!this.registry.getSystem(contract.systemId)) return;
        const st = connector.getStatus();
        const isConn = st === 'connected' || st === 'authenticated';
        void this.registry.updateSystemHealth(
          contract.systemId,
          isConn ? 'ready' : 'offline',
          isConn ? 'healthy' : 'unhealthy',
          isConn
        );
      }
    });
  }

  /**
   * Registers, connects, binds to all active OSI transports on CommunicationBus,
   * provisions SecurityIdentity, and registers the USIC contract of any UniversalConnector.
   */
  async onboardConnector(connector: UniversalConnector, connectNow = true) {
    await this.attachConnectorOnly(connector, connectNow);
    const contract = await connector.identify();

    const { identity, issuedSecret } = await this.security.registerIdentity(
      contract.systemId,
      contract.name,
      contract.origin,
      'provisional'
    );
    const auth = await this.security.authenticateSystem(contract.systemId, issuedSecret);
    if (auth.authenticated && auth.token && connectNow) {
      await connector.authenticate({
        scheme: 'session_token',
        token: auth.token,
        principalId: contract.systemId,
      });
    }

    const regResult = await this.registry.registerSystem(contract, {
      connectorId: connector.connectorId,
      allowUpdate: true,
      connected: connectNow,
    });

    const summary = (await this.connectors.listConnectors()).find((c) => c.connectorId === connector.connectorId)!;

    return {
      connector: summary,
      registration: regResult.record,
      identity: {
        identityId: identity.identityId,
        systemId: identity.systemId,
        trustLevel: identity.trustLevel,
      },
    };
  }

  /**
   * Genuine Local Host Discovery: inspects actual host OS environment via `node:os`
   * and real local filesystem workspace paths. Never fabricates external devices.
   */
  async discoverLocalHost() {
    const hostname = os.hostname();
    const candidates = [
      {
        systemId: 'sys.host.linux-runtime',
        name: `Local Host Runtime (${hostname})`,
        classification: 'operating_system' as const,
        origin: 'local_host' as const,
        connectorCategory: 'linux',
        endpointUri: 'local://host/sys.host.linux-runtime',
        alreadyRegistered: Boolean(this.registry.getSystem('sys.host.linux-runtime')),
        liveDetails: {
          hostname,
          platform: os.platform(),
          release: os.release(),
          arch: os.arch(),
          cpuCount: os.cpus().length,
          totalMemMb: Math.round(os.totalmem() / (1024 * 1024)),
          freeMemMb: Math.round(os.freemem() / (1024 * 1024)),
          exportsDir: path.join(this.workspaceRoot, 'exports'),
        },
      },
      {
        systemId: 'sys.storage.workspace-inbox',
        name: 'Local Disk Archive Inbox',
        classification: 'software_application' as const,
        origin: 'local_host' as const,
        connectorCategory: 'linux',
        endpointUri: 'local://storage/sys.storage.workspace-inbox',
        alreadyRegistered: Boolean(this.registry.getSystem('sys.storage.workspace-inbox')),
        liveDetails: {
          inboxDir: path.join(this.workspaceRoot, 'inbox'),
          nodeVersion: process.version,
        },
      },
      {
        systemId: 'sys.sdk.text-processor-01',
        name: 'External SDK Text & Digest Processor',
        classification: 'third_party_technology' as const,
        origin: 'external_sdk' as const,
        connectorCategory: 'third_party',
        endpointUri: 'sdk://external/sys.sdk.text-processor-01',
        alreadyRegistered: Boolean(this.registry.getSystem('sys.sdk.text-processor-01')),
      },
    ];

    return this.registry.recordDiscoveryEvent({
      mode: 'local_host',
      source: `Live Host Inspection (${os.platform()} ${os.arch()} · ${hostname})`,
      probeSucceeded: true,
      discoveredSystems: candidates,
      notes:
        'Inspected live host OS via node:os and local filesystem workspace paths. External LAN/USB/Bluetooth hardware requires external host companion agents.',
    });
  }

  /**
   * Genuine Remote HTTP/HTTPS Endpoint Discovery with DNS-resolving & redirect-by-redirect SSRF guard.
   */
  async discoverRemoteHttpEndpoint(rawUrl: string) {
    const lexical = validateSafeOutboundUrl(rawUrl);
    if (!lexical.safe || !lexical.parsed) {
      throw new Error(`Remote HTTP discovery blocked: ${lexical.reason}`);
    }

    const started = Date.now();
    let statusCode = 0;
    let reachable = false;
    let contentType = 'unknown';
    let finalUrl = lexical.parsed.toString();
    let redirectCount = 0;
    let resolvedAddresses: string[] = [];
    let errorMessage: string | undefined;

    try {
      const result = await safeOutboundFetch(rawUrl, { timeoutMs: 8000, maxRedirects: 5 });
      statusCode = result.response.status;
      reachable = statusCode >= 100 && statusCode < 600;
      contentType = result.response.headers.get('content-type') ?? 'unknown';
      finalUrl = result.finalUrl;
      redirectCount = result.redirectCount;
      resolvedAddresses = result.resolvedAddresses;
    } catch (err) {
      const typed = err as Error & { code?: string };
      if (typed.code === 'SSRF_BLOCKED' || typed.code === 'TOO_MANY_REDIRECTS') {
        throw typed;
      }
      errorMessage = typed.message;
    }

    const parsedFinal = new URL(finalUrl);
    const baseUrl = `${parsedFinal.protocol}//${parsedFinal.host}`;
    const safeHostSlug = parsedFinal.hostname.replace(/[^a-zA-Z0-9-]/g, '-').toLowerCase();
    const systemId = `sys.rest.${safeHostSlug}`;
    const latencyMs = Math.max(1, Date.now() - started);

    return this.registry.recordDiscoveryEvent({
      mode: 'remote_http',
      source: `Live HTTP Probe (${finalUrl})`,
      probeSucceeded: reachable,
      discoveredSystems: reachable
        ? [
            {
              systemId,
              name: `HTTP/REST Service (${parsedFinal.hostname})`,
              classification: 'web_service',
              origin: 'remote_network',
              connectorCategory: 'rest_service',
              endpointUri: baseUrl,
              alreadyRegistered: Boolean(this.registry.getSystem(systemId)),
              liveDetails: {
                probedUrl: finalUrl,
                statusCode,
                latencyMs,
                redirectCount,
                resolvedAddresses,
                contentType,
              },
            },
          ]
        : [],
      notes: reachable
        ? `Live HTTP probe responded with status ${statusCode} in ${latencyMs}ms (${redirectCount} redirect(s), DNS=${resolvedAddresses.join(',')}).`
        : `Live HTTP probe failed to reach ${finalUrl}: ${errorMessage ?? 'connection error'}.`,
    });
  }

  /**
   * Registers one of the genuine built-in local/remote connectors on explicit user request.
   */
  async registerConnectorByType(
    type: 'host_runtime' | 'workspace_inbox' | 'remote_rest' | 'external_sdk',
    options?: { endpointUri?: string }
  ) {
    switch (type) {
      case 'host_runtime': {
        if (this.connectors.getConnectorBySystemId('sys.host.linux-runtime')) {
          return { alreadyRegistered: true, systemId: 'sys.host.linux-runtime' };
        }
        return this.onboardConnector(new HostRuntimeConnector(path.join(this.workspaceRoot, 'exports')));
      }
      case 'workspace_inbox': {
        if (this.connectors.getConnectorBySystemId('sys.storage.workspace-inbox')) {
          return { alreadyRegistered: true, systemId: 'sys.storage.workspace-inbox' };
        }
        return this.onboardConnector(new WorkspaceInboxConnector(path.join(this.workspaceRoot, 'inbox')));
      }
      case 'external_sdk': {
        if (this.connectors.getConnectorBySystemId('sys.sdk.text-processor-01')) {
          return { alreadyRegistered: true, systemId: 'sys.sdk.text-processor-01' };
        }
        return this.onboardConnector(new ExternalTextProcessorConnector());
      }
      case 'remote_rest': {
        const uri = options?.endpointUri?.trim();
        if (!uri) {
          throw new Error('A valid public http:// or https:// endpointUri is required to register a remote REST service.');
        }
        const check = validateSafeOutboundUrl(uri);
        if (!check.safe || !check.parsed) {
          throw new Error(`Invalid endpointUri: ${check.reason}`);
        }
        const baseUrl = `${check.parsed.protocol}//${check.parsed.host}`;
        const slug = check.parsed.hostname.replace(/[^a-zA-Z0-9-]/g, '-').toLowerCase();
        const systemId = `sys.rest.${slug}`;
        const existing = this.connectors.getConnectorBySystemId(systemId);
        if (existing) {
          await this.connectors.updateConfig(existing.connectorId, { endpointUri: baseUrl });
          return { alreadyRegistered: true, systemId };
        }
        return this.onboardConnector(new GenericRestConnector(systemId, baseUrl, `conn.rest.${slug}`));
      }
    }
  }

  /**
   * Writes an actual file to `.sosc-workspace/exports` when HostRuntimeConnector is registered.
   */
  async writeHostExportFile(fileName: string, content: string) {
    const conn = this.connectors.getConnectorBySystemId('sys.host.linux-runtime');
    if (!conn || !(conn instanceof HostRuntimeConnector)) {
      throw new Error('Local Host Runtime connector is not registered yet. Register it in System Discovery first.');
    }
    return conn.writeExportFile(fileName, content);
  }

  /**
   * Executes a multi-stage verification procedure distinguishing:
   * 1. Contract validated
   * 2. Endpoint reachable
   * 3. Capability advertised
   * 4. Operation live-tested (real non-destructive probe invocation)
   * 5. End-to-end verified (preserved once an orchestration plan completes & verifies)
   */
  async verifyCapability(systemId: string, capabilityId: string) {
    const sys = this.registry.getSystem(systemId);
    if (!sys) throw new Error(`System "${systemId}" not found in registry.`);

    const connector = this.connectors.getConnectorBySystemId(systemId);
    if (!connector) {
      return this.registry.setCapabilityVerificationStatus(
        systemId,
        capabilityId,
        'UNAVAILABLE',
        'connector_presence_check',
        'No active connector attached to execute live verification.',
        {
          contractValidated: true,
          endpointReachable: false,
          capabilityAdvertised: false,
          operationTested: false,
        }
      );
    }

    const testReport = await this.connectors.testConnector(connector.connectorId);
    if (!testReport.passed) {
      return this.registry.setCapabilityVerificationStatus(
        systemId,
        capabilityId,
        'UNAVAILABLE',
        'connector_health_and_contract_probe',
        `Verification failed: ${testReport.checks
          .filter((c) => !c.passed)
          .map((c) => c.detail)
          .join('; ')}`,
        {
          contractValidated: testReport.checks[0]?.passed ?? false,
          endpointReachable: false,
          capabilityAdvertised: false,
          operationTested: false,
        }
      );
    }

    const liveCaps = await connector.discoverCapabilities();
    const matched = liveCaps.find((c) => c.capabilityId === capabilityId);
    if (!matched) {
      return this.registry.setCapabilityVerificationStatus(
        systemId,
        capabilityId,
        'UNAVAILABLE',
        'live_capability_discovery',
        `Capability "${capabilityId}" was not advertised by live connector discovery.`,
        {
          contractValidated: true,
          endpointReachable: true,
          capabilityAdvertised: false,
          operationTested: false,
        }
      );
    }

    // Run a real non-destructive read-only operation test where applicable
    const probeMap: Record<string, { operationId: string; input: Record<string, unknown> }> = {
      'cap.host.telemetry': { operationId: 'op.host.telemetry.read', input: {} },
      'cap.workspace.file.export': { operationId: 'op.host.file.list', input: {} },
      'cap.workspace.file.receive': { operationId: 'op.inbox.file.list', input: {} },
      'cap.http.probe': { operationId: 'op.rest.get', input: { path: '/' } },
      'cap.text.normalize': { operationId: 'op.sdk.normalize', input: { text: 'SoSC capability probe' } },
    };

    const probe = probeMap[capabilityId];
    if (probe) {
      const opRes = await connector.invokeOperation({
        operationId: probe.operationId,
        input: probe.input,
        correlationId: `verify_${Date.now()}`,
        callerSystemId: ORCHESTRATOR_SYSTEM_ID,
      });

      if (!opRes.success) {
        return this.registry.setCapabilityVerificationStatus(
          systemId,
          capabilityId,
          'UNAVAILABLE',
          'live_operation_probe',
          `Live probe operation ${probe.operationId} failed: ${opRes.error?.message ?? 'execution error'}`,
          {
            contractValidated: true,
            endpointReachable: true,
            capabilityAdvertised: true,
            operationTested: false,
            testedOperationId: probe.operationId,
          }
        );
      }

      return this.registry.setCapabilityVerificationStatus(
        systemId,
        capabilityId,
        'VERIFIED',
        'live_operation_probe',
        `Validated USIC contract, confirmed endpoint reachability, and verified live execution of ${probe.operationId} (${opRes.durationMs}ms).`,
        {
          contractValidated: true,
          endpointReachable: true,
          capabilityAdvertised: true,
          operationTested: true,
          testedOperationId: probe.operationId,
        }
      );
    }

    return this.registry.setCapabilityVerificationStatus(
      systemId,
      capabilityId,
      'AVAILABLE',
      'contract_and_advertisement_check',
      'Contract validated, endpoint reachable, and capability advertised; no built-in non-destructive operation probe defined for this custom capability.',
      {
        contractValidated: true,
        endpointReachable: true,
        capabilityAdvertised: true,
        operationTested: false,
      }
    );
  }

  getOsiStackSnapshot() {
    return inspectOsiStack({
      registeredTransports: this.bus.getLiveTransportCatalog(),
      activeSessionsCount: this.security.listIdentities().length,
      dedupKeysCount: this.bus.getDedupKeyCount(),
      tcpBindingsCount: this.tcpTransport.getBindings().length,
      udpBindingsCount: this.udpTransport.getBindings().length,
      httpPort: this.httpTransport.getPort(),
      wsPort: this.wsTransport.getPort(),
    });
  }

  getSettings(): PlatformSettings {
    return { ...this.settings };
  }

  updateSettings(patch: Partial<PlatformSettings>): PlatformSettings {
    this.settings = { ...this.settings, ...patch };
    return this.getSettings();
  }

  async getOverviewSnapshot() {
    const systems = this.registry.listSystems(false);
    const capabilities = this.registry.listCapabilities();
    const connectors = await this.connectors.listConnectors();
    const commStats = this.bus.getStats();
    const secSummary = this.security.getSecuritySummary();
    const plans = this.orchestration.listPlans();
    const hybrid = this.hybrid.getState();

    const connectedCount = systems.filter((s) => s.connected).length;
    const healthyCount = systems.filter((s) => s.contract.healthStatus === 'healthy').length;

    return {
      framework: {
        name: 'Systems-of-Systems Coordination (SoSC)',
        specification: 'UIF v1.0',
        usicVersion: USIC_CURRENT_VERSION,
        operationalStatus: hybrid.centralCoordinatorReachable ? 'operational' : 'local_fallback',
        startedAt: this.startedAt,
        storageDriver: this.storage.driver,
        storageLocation: this.storage.location,
        nodeVersion: process.version,
        hostname: os.hostname(),
        hostPlatform: `${os.platform()} ${os.arch()}`,
      },
      counts: {
        registeredSystems: systems.length,
        connectedSystems: connectedCount,
        localHostSystems: systems.filter((s) => s.contract.origin === 'local_host').length,
        remoteNetworkSystems: systems.filter((s) => s.contract.origin === 'remote_network').length,
        externalSdkSystems: systems.filter((s) => s.contract.origin === 'external_sdk').length,
        totalCapabilities: capabilities.length,
        verifiedCapabilities: capabilities.filter((c) => c.verificationStatus === 'VERIFIED').length,
        availableCapabilities: capabilities.filter(
          (c) => c.verificationStatus === 'AVAILABLE' || c.verificationStatus === 'VERIFIED'
        ).length,
        activeConnectors: connectors.filter((c) => c.status === 'connected' || c.status === 'authenticated').length,
        totalConnectors: connectors.length,
        healthySystems: healthyCount,
      },
      communication: commStats,
      security: secSummary,
      orchestration: {
        totalPlans: plans.length,
        verifiedWorkflows: plans.filter((p) => p.status === 'verified').length,
        awaitingApproval: plans.filter((p) => p.status === 'awaiting_approval').length,
        failedWorkflows: plans.filter((p) => p.status === 'failed').length,
      },
      hybrid,
      recentAudits: this.security.listAuditRecords(8),
      recentPlans: plans.slice(0, 5),
    };
  }

  getSignedNodeManifest(): SignedUdcaNodeManifest {
    const activeTransports = this.bus
      .getLiveTransportCatalog()
      .filter((t) => t.status === 'active_bus_transport')
      .map((t) => t.protocol);
    return this.nodeIdentity.buildSignedManifest({
      supportedTransports: activeTransports,
      supportedEncodings: ['json', 'gzip+json'],
      registeredSystemCount: this.registry.listSystems(false).length,
      registeredCapabilityIds: this.registry.listCapabilities().map((c) => c.capability.capabilityId),
    });
  }

  getSignedNodeState(): SignedNodeStateSnapshot {
    return this.coordinator.captureSignedLocalState();
  }

  getUdcaSnapshot() {
    const manifest = this.getSignedNodeManifest();
    const localState = this.getSignedNodeState();
    const peers = this.federation.listPeers();
    const leases = this.arbitrator.listLeases(true);
    return {
      architecture: 'SoSC Universal Distributed Coordination Architecture (UDCA)',
      udcaVersion: UDCA_SPEC_VERSION,
      localNode: manifest,
      localState,
      peers,
      verifiedPeerCount: this.federation.getVerifiedPeerCount(),
      allowPrivateLanFederation: this.federation.allowPrivateLanFederation,
      negotiations: this.negotiator.listNegotiations(50),
      leases,
      activeLeasesCount: leases.filter((l) => l.status === 'active').length,
      resourcePolicies: this.arbitrator.listResourcePolicies(),
      leaseWaitQueue: this.arbitrator.listWaitQueue(true),
      contendedResources: this.arbitrator.getContendedResourceKeys(),
      coordinationEvents: this.coordinator.listCoordinationEvents(60),
      failoverPlans: this.coordinator.listFailoverPlans(),
      discoveryAdapters: DISCOVERY_ADAPTER_CATALOG,
      nativeAgentSpecs: NATIVE_AGENT_SPECIFICATIONS,
    };
  }

  async runUdcaConformance() {
    return runUdcaConformanceSuite({
      identity: this.nodeIdentity,
      registry: this.registry,
      bus: this.bus,
      security: this.security,
      negotiator: this.negotiator,
      arbitrator: this.arbitrator,
    });
  }

  async runFederationConformance() {
    return runFederationConformanceSuite({
      identity: this.nodeIdentity,
      registry: this.registry,
      arbitrator: this.arbitrator,
      federation: this.federation,
      coordinator: this.coordinator,
    });
  }

  getDeveloperDocs() {
    return getDeveloperDocumentation();
  }
}

export * from './usic/types.js';
export * from './usic/schema.js';
export * from './usic/examples.js';
export * from './connectors/types.js';
export * from './connectors/base-connector.js';
export * from './connectors/manager.js';
export * from './connectors/adapters/host-runtime.js';
export * from './connectors/adapters/workspace-inbox.js';
export * from './connectors/adapters/generic-rest.js';
export * from './connectors/adapters/external-sdk-text.js';
export * from './registry/types.js';
export * from './registry/registry.js';
export * from './messaging/types.js';
export * from './messaging/transport.js';
export * from './messaging/osi-transports.js';
export * from './messaging/osi-stack.js';
export * from './messaging/bus.js';
export * from './security/types.js';
export * from './security/engine.js';
export * from './orchestration/types.js';
export * from './orchestration/ai-provider.js';
export * from './orchestration/engine.js';
export * from './hybrid/types.js';
export * from './hybrid/coordinator.js';
export * from './storage/storage.js';
export * from './udca/types.js';
export * from './udca/identity.js';
export * from './udca/negotiator.js';
export * from './udca/arbitrator.js';
export * from './udca/federation.js';
export * from './udca/coordination.js';
export * from './udca/conformance.js';
