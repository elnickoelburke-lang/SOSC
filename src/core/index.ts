import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { GlobalConnectivityAtlasEngine } from './atlas/index.js';
import { AutonomousTaskManager } from './brain/autonomous-task-manager.js';
import { BrainCommunicationInterface } from './brain/bci.js';
import { CentralApplicationBrain } from './brain/central-brain.js';
import { CentralIntelligenceEventBus } from './brain/event-bus.js';
import { CentralIntelligenceSupervisor } from './brain/intelligence-supervisor.js';
import {
  DeviceSessionConnector,
  DeviceSessionSpec,
  DeviceSessionTransportKind,
} from './connectors/adapters/device-session-connector.js';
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
import { DacpNodeEngine } from './dacp/protocol.js';
import { getDeveloperDocumentation } from './developer/docs.js';
import {
  ManufacturerCapabilityRegistry,
  PhysicalTargetLockManager,
  UniversalDeviceCapabilityRegistry,
} from './discovery/index.js';
import { ExecutableActionsEngine } from './eac/engine.js';
import { HybridCoordinator } from './hybrid/coordinator.js';
import { CrdtHlcConvergenceEngine } from './hybrid/crdt-hlc-engine.js';
import { CommunicationBus } from './messaging/bus.js';
import { inspectHostMultipathCapabilities } from './messaging/multipath-bonding.js';
import { inspectOsiStack } from './messaging/osi-stack.js';
import {
  HttpBusTransport,
  TcpSocketTransport,
  UdpDatagramTransport,
  WebSocketBusTransport,
} from './messaging/osi-transports.js';
import { InProcessBusTransport } from './messaging/transport.js';
import { OrchestrationEngine, ORCHESTRATOR_SYSTEM_ID } from './orchestration/engine.js';
import { OperationalIntelligenceCoordinator } from './operations/index.js';
import { CapabilityRegistry } from './registry/registry.js';
import { AdaptiveIntelligenceEngine } from './saie/engine.js';
import { SaieDeviceComputeProfile } from './saie/types.js';
import { SdimSecurityKernel } from './sdim/engine.js';
import { SecurityEngine } from './security/engine.js';
import {
  HostReadOnlySecureElementProvider,
  SecureElementRegistry,
  SecureElementTelemetry,
} from './security/secure-element/index.js';
import { MemoryStorageAdapter, StorageAdapter } from './storage/storage.js';
import { ResourceArbitrator } from './udca/arbitrator.js';
import {
  NATIVE_AGENT_SPECIFICATIONS,
  runFederationConformanceSuite,
  runUdcaConformanceSuite,
} from './udca/conformance.js';
import { DistributedCoordinator } from './udca/coordination.js';
import { DistributedExtensionsHub } from './udca/distributed-extensions.js';
import { DISCOVERY_ADAPTER_CATALOG, PeerFederationManager } from './udca/federation.js';
import { UniversalNodeIdentityManager } from './udca/identity.js';
import { CapabilityNegotiator } from './udca/negotiator.js';
import { UecteAdaptiveExecutionPlanner, UmadeDeploymentEngine } from './umade/index.js';
import {
  MdlBinaryGrammarInferenceEngine,
  SemanticRegistryCompressionService,
  UniversalBinaryEngine,
} from './ubde/index.js';
import { SignedNodeStateSnapshot, SignedUdcaNodeManifest, UDCA_SPEC_VERSION } from './udca/types.js';
import { UniversalProtocolFabric } from './upf/index.js';
import { UniversalDeviceDiscoveryEngine } from './udide/index.js';
import {
  ActiveAutomataLearner,
  AdversarialRedTeamHarness,
  CapabilityDiscoveryCatalogue,
  CollaborativeIntelligenceEngine,
  GeneralIntelligenceLayer,
  UnifiedExperientialKnowledgeGraph,
} from './intelligence/index.js';
import {
  AdaptivePathSelector,
  AutomatedConnectionIntelligenceEngine,
  CspResourceScheduleOptimizer,
  MultiHopPitStopCoordinator,
  OperationContinuityManager,
  TopologyRelationshipGraph,
} from './coordination/index.js';
import { USIC_CURRENT_VERSION } from './usic/types.js';
import { WindowsHostAgentManager } from './windows/windows-host-agent.js';

export interface ConnectivityPolicySettings {
  enabledTransports: Record<string, boolean>;
  protocolPreferences: Record<string, 'preferred' | 'standard' | 'fallback'>;
  discoveryPolicy: {
    autoDiscoverLocal: boolean;
    autoVerifyCapabilities: boolean;
    allowLanDiscovery: boolean;
  };
  routingPolicy: {
    strategy: 'balanced' | 'lowest_latency' | 'highest_reliability' | 'local_preferred';
    allowMultiHopRelay: boolean;
    allowAutomaticFailover: boolean;
    allowStoreAndForward: boolean;
    maxHops: number;
  };
  hardwareIntegration: {
    allowUsb: boolean;
    allowBluetooth: boolean;
    allowSerial: boolean;
    requireHardwareAuthorization: boolean;
  };
}

export interface OperationalPreferencesSettings {
  failureRecovery: {
    autoRetryTransient: boolean;
    maxAutoRetries: number;
    fallbackToLocalOnDisconnect: boolean;
    pauseOnSecurityRevocation: boolean;
  };
  notifications: {
    notifyOnApprovalRequired: boolean;
    notifyOnTaskComplete: boolean;
    notifyOnConnectivityChange: boolean;
    voiceNarrationDefault: boolean;
  };
  resourceAllocation: {
    defaultLeasePolicy: 'shared' | 'serialized' | 'exclusive_reject';
    allowPreemptionForHighPriority: boolean;
  };
}

export interface PlatformSettings {
  logLevel: 'debug' | 'info' | 'warn' | 'error';
  registrationTtlSeconds: number;
  defaultPlanner: 'deterministic' | 'gemini';
  enforceApprovalForHighSensitivity: boolean;
  connectivityPolicy?: ConnectivityPolicySettings;
  operationalPreferences?: OperationalPreferencesSettings;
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
  readonly sdim: SdimSecurityKernel;
  readonly saie: AdaptiveIntelligenceEngine;
  readonly nodeIdentity: UniversalNodeIdentityManager;
  readonly negotiator: CapabilityNegotiator;
  readonly arbitrator: ResourceArbitrator;
  readonly federation: PeerFederationManager;
  readonly coordinator: DistributedCoordinator;
  readonly secureElement: SecureElementRegistry;
  readonly upf: UniversalProtocolFabric;
  readonly udcr: UniversalDeviceCapabilityRegistry;
  readonly ecosystemRegistry: ManufacturerCapabilityRegistry;
  readonly targetLocks: PhysicalTargetLockManager;
  readonly windowsAgent: WindowsHostAgentManager;
  readonly distributedExtensions: DistributedExtensionsHub;
  readonly dacp: DacpNodeEngine;
  readonly brain: CentralApplicationBrain;
  readonly eac: ExecutableActionsEngine;
  readonly operations: OperationalIntelligenceCoordinator;
  readonly udide: UniversalDeviceDiscoveryEngine;
  readonly intelligence: CollaborativeIntelligenceEngine;
  readonly generalIntelligence: GeneralIntelligenceLayer;
  readonly topology: TopologyRelationshipGraph;
  readonly pathSelector: AdaptivePathSelector;
  readonly multiHop: MultiHopPitStopCoordinator;
  readonly continuity: OperationContinuityManager;
  readonly eventBus: CentralIntelligenceEventBus;
  readonly umade: UmadeDeploymentEngine;
  readonly uecte: UecteAdaptiveExecutionPlanner;
  readonly ubde: UniversalBinaryEngine;
  readonly srce: SemanticRegistryCompressionService;
  readonly knowledgeGraph: UnifiedExperientialKnowledgeGraph;
  readonly connectionIntelligence: AutomatedConnectionIntelligenceEngine;
  readonly capabilityCatalogue: CapabilityDiscoveryCatalogue;
  readonly redTeamHarness: AdversarialRedTeamHarness;
  readonly mdlGrammar: MdlBinaryGrammarInferenceEngine;
  readonly automataLearner: ActiveAutomataLearner;
  readonly crdtHlc: CrdtHlcConvergenceEngine;
  readonly cspScheduler: CspResourceScheduleOptimizer;
  readonly supervisor: CentralIntelligenceSupervisor;
  readonly autonomousTasks: AutonomousTaskManager;
  readonly bci: BrainCommunicationInterface;
  readonly atlas: GlobalConnectivityAtlasEngine;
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
    connectivityPolicy: {
      enabledTransports: {
        wired_ethernet: true,
        wifi: true,
        bluetooth_ble: true,
        usb: true,
        serial_industrial: false,
        federated_http: true,
        dtn_store_and_forward: true,
      },
      protocolPreferences: {
        http_rest: 'preferred',
        websocket: 'preferred',
        mqtt: 'standard',
        coap: 'standard',
        modbus_tcp: 'standard',
        ble_gatt: 'standard',
      },
      discoveryPolicy: {
        autoDiscoverLocal: true,
        autoVerifyCapabilities: true,
        allowLanDiscovery: true,
      },
      routingPolicy: {
        strategy: 'balanced',
        allowMultiHopRelay: true,
        allowAutomaticFailover: true,
        allowStoreAndForward: true,
        maxHops: 4,
      },
      hardwareIntegration: {
        allowUsb: true,
        allowBluetooth: true,
        allowSerial: false,
        requireHardwareAuthorization: true,
      },
    },
    operationalPreferences: {
      failureRecovery: {
        autoRetryTransient: true,
        maxAutoRetries: 2,
        fallbackToLocalOnDisconnect: true,
        pauseOnSecurityRevocation: true,
      },
      notifications: {
        notifyOnApprovalRequired: true,
        notifyOnTaskComplete: true,
        notifyOnConnectivityChange: true,
        voiceNarrationDefault: false,
      },
      resourceAllocation: {
        defaultLeasePolicy: 'serialized',
        allowPreemptionForHighPriority: false,
      },
    },
  };

  constructor(
    options: {
      storage?: StorageAdapter;
      signingSecret?: string;
      sdimVaultSecret?: string;
      saieDeviceProfile?: SaieDeviceComputeProfile;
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
    this.sdim = new SdimSecurityKernel({
      storage: this.storage,
      vaultSecret: options.sdimVaultSecret,
    });
    this.saie = new AdaptiveIntelligenceEngine(this.storage, {
      deviceProfile: options.saieDeviceProfile ?? 'full_trainer',
    });
    this.nodeIdentity = new UniversalNodeIdentityManager(this.storage, this.sdim);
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
      sdim: this.sdim,
      saie: this.saie,
      options: { stalePeerTimeoutMs: options.stalePeerTimeoutMs },
    });
    const seTelemetry = new SecureElementTelemetry(this.saie);
    this.secureElement = new SecureElementRegistry({
      provider: new HostReadOnlySecureElementProvider(),
      storage: this.storage,
      arbitrator: this.arbitrator,
      security: this.security,
      sdim: this.sdim,
      telemetry: seTelemetry,
    });
    this.upf = new UniversalProtocolFabric({
      storage: this.storage,
      bus: this.bus,
      security: this.security,
      sdim: this.sdim,
      saie: this.saie,
      arbitrator: this.arbitrator,
      nodeIdProvider: () => this.nodeIdentity.getNodeId(),
    });
    this.udcr = new UniversalDeviceCapabilityRegistry(this.storage);
    this.ecosystemRegistry = new ManufacturerCapabilityRegistry(this.storage);
    this.targetLocks = new PhysicalTargetLockManager({
      udcr: this.udcr,
      arbitrator: this.arbitrator,
      security: this.security,
      sdim: this.sdim,
      storage: this.storage,
    });
    this.windowsAgent = new WindowsHostAgentManager({
      udcr: this.udcr,
      arbitrator: this.arbitrator,
      security: this.security,
      targetLocks: this.targetLocks,
      storage: this.storage,
    });
    this.crdtHlc = new CrdtHlcConvergenceEngine(() => this.nodeIdentity.getNodeId(), this.storage);
    this.distributedExtensions = new DistributedExtensionsHub(
      () => this.nodeIdentity.getNodeId(),
      this.storage,
      this.crdtHlc
    );
    this.dacp = new DacpNodeEngine({
      label: 'sosc-platform',
      storage: this.storage,
      onRevocationInterrupt: async (evt) => {
        await this.arbitrator.revokeActorAccess(
          evt.revokedPublicKeyId,
          `DACP ARR seq=${evt.arr.sequenceNumber} interrupt (scope=0x${evt.scopeBitmask.toString(16)})`
        );
        if (this.operations) {
          await this.operations.are.handleRevocationInterrupt({
            subjectId: evt.revokedPublicKeyId,
            reason: `DACP ARR seq=${evt.arr.sequenceNumber} interrupt (scope=0x${evt.scopeBitmask.toString(16)})`,
          });
        }
        if (this.connectionIntelligence) {
          await this.connectionIntelligence.handleRevocationInterrupt(
            evt.revokedPublicKeyId,
            `DACP ARR seq=${evt.arr.sequenceNumber} interrupt (scope=0x${evt.scopeBitmask.toString(16)})`
          );
        }
        if (this.atlas) {
          await this.atlas.handleRevocation(
            evt.revokedPublicKeyId,
            evt.arr.issuerDeviceId,
            `DACP ARR seq=${evt.arr.sequenceNumber} interrupt (scope=0x${evt.scopeBitmask.toString(16)})`
          );
        }
        if (this.udide) {
          await this.udide.operationalMemory.recordAuthorityReference({
            subjectId: evt.revokedPublicKeyId,
            targetDeviceOrSystemId: evt.arr.issuerDeviceId,
            permissionScopes: [`scope:0x${evt.scopeBitmask.toString(16)}`],
            status: 'revoked',
            revokedAt: new Date().toISOString(),
            reason: `DACP ARR seq=${evt.arr.sequenceNumber} interrupt`,
            sourceSubsystem: 'dacp',
          });
        }
        await this.security.recordAudit({
          category: 'permission_revocation',
          actorId: evt.arr.issuerDeviceId,
          targetSystemId: evt.revokedPublicKeyId,
          action: 'dacp_revocation_interrupt',
          outcome: 'allowed',
          details: {
            sequenceNumber: evt.arr.sequenceNumber,
            scopeBitmask: evt.scopeBitmask,
            cancelledIntentIds: evt.cancelledIntentIds,
            invalidatedGrantIds: evt.invalidatedGrantIds,
          },
        });
      },
    });
    this.brain = new CentralApplicationBrain({
      registry: this.registry,
      connectors: this.connectors,
      bus: this.bus,
      security: this.security,
      sdim: this.sdim,
      saie: this.saie,
      negotiator: this.negotiator,
      arbitrator: this.arbitrator,
      federation: this.federation,
      coordinator: this.coordinator,
      hybrid: this.hybrid,
      nodeIdentity: this.nodeIdentity,
      secureElement: this.secureElement,
      upf: this.upf,
      udcr: this.udcr,
      ecosystemRegistry: this.ecosystemRegistry,
      storage: this.storage,
    });
    this.orchestration.setBrain(this.brain);
    this.upf.setCoordinationReceiptRecorder((receipt) =>
      this.brain.recordExternalCoordinationReceipt(receipt)
    );
    this.windowsAgent.setCoordinationReceiptRecorder((receipt) =>
      this.brain.recordExternalCoordinationReceipt(receipt)
    );
    this.eac = new ExecutableActionsEngine({
      storage: this.storage,
      sdim: this.sdim,
      saie: this.saie,
      security: this.security,
      registry: this.registry,
      connectors: this.connectors,
      orchestration: this.orchestration,
      arbitrator: this.arbitrator,
      federation: this.federation,
      coordinator: this.coordinator,
      hybrid: this.hybrid,
      nodeIdentity: this.nodeIdentity,
      brain: this.brain,
      upf: this.upf,
      discoverLocalHost: () => this.discoverLocalHost(),
      verifyCapability: (systemId, capabilityId) => this.verifyCapability(systemId, capabilityId),
      revokePeerAndReclaimLeases: (targetNodeId, reason, actorId) =>
        this.revokePeerAndReclaimLeases(targetNodeId, reason, actorId),
      reconcileHybridMutations: () => this.reconcileHybridMutations(),
      getOrchestratorSessionToken: () => this.getOrchestratorSessionToken(),
    });
    this.brain.setPrivilegeRouter(this.eac.privilegeRouter);
    this.operations = new OperationalIntelligenceCoordinator({
      brain: this.brain,
      arbitrator: this.arbitrator,
      registry: this.registry,
      udcr: this.udcr,
      ecosystemRegistry: this.ecosystemRegistry,
      upf: this.upf,
      privilegeRouter: this.eac.privilegeRouter,
      sdim: this.sdim,
      security: this.security,
      saie: this.saie,
      nodeIdentity: this.nodeIdentity,
      dacp: this.dacp,
      windowsAgent: this.windowsAgent,
      storage: this.storage,
    });
    this.udide = new UniversalDeviceDiscoveryEngine({
      storage: this.storage,
      security: this.security,
      udcr: this.udcr,
      ecosystemRegistry: this.ecosystemRegistry,
      upf: this.upf,
      operations: this.operations,
    });
    this.intelligence = new CollaborativeIntelligenceEngine({
      storage: this.storage,
      security: this.security,
      udide: this.udide,
    });
    this.generalIntelligence = new GeneralIntelligenceLayer({
      storage: this.storage,
      brain: this.brain,
      registry: this.registry,
      udcr: this.udcr,
      arbitrator: this.arbitrator,
      federation: this.federation,
      security: this.security,
      sdim: this.sdim,
      saie: this.saie,
      nodeIdentity: this.nodeIdentity,
      udide: this.udide,
      collaborative: this.intelligence,
      operations: this.operations,
      eac: this.eac,
    });
    this.topology = new TopologyRelationshipGraph({
      nodeIdentity: this.nodeIdentity,
      registry: this.registry,
      udcr: this.udcr,
      federation: this.federation,
      tupleSpace: this.distributedExtensions.tupleSpace,
    });
    this.pathSelector = new AdaptivePathSelector({
      topology: this.topology,
      arbitrator: this.arbitrator,
      security: this.security,
      sdim: this.sdim,
      saie: this.saie,
      storage: this.storage,
    });
    this.multiHop = new MultiHopPitStopCoordinator({
      topology: this.topology,
      pathSelector: this.pathSelector,
      arbitrator: this.arbitrator,
      security: this.security,
      sdim: this.sdim,
      brain: this.brain,
      tupleSpace: this.distributedExtensions.tupleSpace,
      dtnQueue: this.distributedExtensions.dtnQueue,
    });
    this.continuity = new OperationContinuityManager({
      uoic: this.operations.uoic,
      uecl: this.operations.uecl,
      arbitrator: this.arbitrator,
      sdim: this.sdim,
      security: this.security,
      tupleSpace: this.distributedExtensions.tupleSpace,
      storage: this.storage,
    });
    this.eac.setCoordinationHooks({
      topology: this.topology,
      pathSelector: this.pathSelector,
      continuity: this.continuity,
      uecl: this.operations.uecl,
    });
    this.eventBus = new CentralIntelligenceEventBus(400, this.storage);
    this.umade = new UmadeDeploymentEngine(this.storage, this.security, this.arbitrator, {
      artifactRootDir: path.join(this.workspaceRoot, 'umade-artifacts'),
      eventBus: this.eventBus,
    });
    this.uecte = new UecteAdaptiveExecutionPlanner({
      umade: this.umade,
      security: this.security,
      sdim: this.sdim,
      arbitrator: this.arbitrator,
      federation: this.federation,
      saie: this.saie,
      storage: this.storage,
      eventBus: this.eventBus,
    });
    this.ubde = new UniversalBinaryEngine({
      storage: this.storage,
      hooks: {
        publishEvent: (evt) => {
          this.eventBus.publish({
            source: 'ubde',
            type: 'binary_translated',
            severity: evt.severity,
            subjectId: evt.subjectId,
            summary: evt.summary,
            payload: evt.payload,
          });
        },
        authorizeAndTransmit: async (params) => {
          const connector = this.connectors.getConnectorBySystemId(params.targetSystemId);
          const system = this.registry.getSystem(params.targetSystemId);
          if (!connector || !system) {
            return {
              authorized: false,
              arbitrated: false,
              targetSystemId: params.targetSystemId,
              operationId: params.operationId,
              verified: false,
              detail: `Target system "${params.targetSystemId}" is not connected or registered.`,
              denialReason: `Target system "${params.targetSystemId}" is not connected or registered.`,
              denialStage: 'execution',
            };
          }

          const contract = system.contract;
          const matchedOp =
            contract.operations.find((op) => op.operationId === params.operationId) ??
            contract.operations.find((op) => op.operationId === 'op.socket.exchange_frame') ??
            contract.operations[0];
          const opId = matchedOp?.operationId ?? params.operationId;
          const capabilityId = matchedOp?.capabilityId ?? 'cap.binary.transmit';
          const requiredScopes =
            matchedOp && matchedOp.requiredPermissions.length > 0 ? matchedOp.requiredPermissions : ['execute'];

          const subjectId = params.actorId || ORCHESTRATOR_SYSTEM_ID;
          const authDecision = await this.security.authorize({
            subjectSystemId: subjectId,
            targetSystemId: params.targetSystemId,
            capabilityId,
            operationId: opId,
            requiredScopes,
          });

          if (!authDecision.allowed) {
            return {
              authorized: false,
              arbitrated: false,
              targetSystemId: params.targetSystemId,
              operationId: opId,
              verified: false,
              detail: authDecision.reason,
              denialReason: `SecurityEngine denied UBDE transmission (${subjectId} -> ${params.targetSystemId}/${opId}): ${authDecision.missingScopes.join(', ') || authDecision.reason}`,
              denialStage: 'authorization',
            };
          }

          const resourceKey = `ubde:transport:${params.targetSystemId}`;
          const leaseDec = await this.arbitrator.requestLease({
            resourceKey,
            ownerSystemId: params.targetSystemId,
            requesterSystemId: `ubde:${subjectId}`,
            holderNodeId: this.nodeIdentity.getNodeId(),
            mode: 'exclusive',
            priority: 60,
            ttlSeconds: 30,
            purpose: `UBDE ${params.sourceFormat}->${params.targetFormat} transmission (${params.byteLength}B)`,
          });

          if (!leaseDec.granted || !leaseDec.lease) {
            return {
              authorized: true,
              arbitrated: false,
              targetSystemId: params.targetSystemId,
              operationId: opId,
              verified: false,
              detail: `URAL arbitration denied lease on ${resourceKey} (${leaseDec.outcome}).`,
              denialReason: `URAL arbitration denied lease on ${resourceKey} (${leaseDec.outcome}).`,
              denialStage: 'arbitration',
            };
          }

          const leaseId = leaseDec.lease.leaseId;
          try {
            const opResult = await connector.invokeOperation({
              operationId: opId,
              correlationId: `ubde_${crypto.randomUUID()}`,
              input: {
                payloadHex: params.payloadHex,
                payloadBase64: params.payloadBase64,
                format: params.targetFormat,
                sha256: params.sha256,
              },
              callerSystemId: subjectId,
            });
            const ok = opResult.success === true;
            const outObj = (opResult.output ?? {}) as Record<string, unknown>;
            const detail = ok
              ? `Transmitted ${params.byteLength}B (${params.targetFormat}) to ${params.targetSystemId} via ${opId}${
                  typeof outObj.responseBytes === 'number' ? ` (received ${outObj.responseBytes}B response)` : ''
                }.`
              : opResult.error?.message ?? `Connector operation ${opId} failed.`;
            return {
              authorized: true,
              arbitrated: true,
              targetSystemId: params.targetSystemId,
              operationId: opId,
              leaseId,
              verified: ok,
              detail,
            };
          } finally {
            await this.arbitrator.releaseLeaseWithPromotion(leaseId, {
              actorSystemId: `ubde:${subjectId}`,
            });
          }
        },
      },
    });
    this.srce = this.ubde.srce;
    this.knowledgeGraph = new UnifiedExperientialKnowledgeGraph({
      storage: this.storage,
      srce: this.srce,
      ubde: this.ubde,
      udide: this.udide,
      saie: this.saie,
      registry: this.registry,
      brain: this.brain,
    });
    this.connectionIntelligence = new AutomatedConnectionIntelligenceEngine({
      storage: this.storage,
      registry: this.registry,
      connectors: this.connectors,
      security: this.security,
      sdim: this.sdim,
      arbitrator: this.arbitrator,
      saie: this.saie,
      udide: this.udide,
      topology: this.topology,
      pathSelector: this.pathSelector,
      knowledgeGraph: this.knowledgeGraph,
      nodeIdProvider: () => this.nodeIdentity.getNodeId(),
      allowPrivateLanProbes: options.allowPrivateLanFederation ?? false,
    });
    this.knowledgeGraph.setConnectionFactProvider(() =>
      this.connectionIntelligence.getConnectionFactSnapshots()
    );
    this.capabilityCatalogue = new CapabilityDiscoveryCatalogue(this.storage);
    this.redTeamHarness = new AdversarialRedTeamHarness({
      storage: this.storage,
      security: this.security,
      arbitrator: this.arbitrator,
      ubde: this.ubde,
      knowledgeGraph: this.knowledgeGraph,
    });
    this.mdlGrammar = new MdlBinaryGrammarInferenceEngine(this.storage);
    this.automataLearner = new ActiveAutomataLearner(this.storage);
    // Note: this.crdtHlc is instantiated earlier so DistributedExtensionsHub shares the canonical HLC CRDT store.
    this.cspScheduler = new CspResourceScheduleOptimizer({
      storage: this.storage,
      arbitrator: this.arbitrator,
    });
    this.supervisor = new CentralIntelligenceSupervisor({
      eventBus: this.eventBus,
      storage: this.storage,
      brain: this.brain,
      saie: this.saie,
      gil: this.generalIntelligence,
      are: this.operations.are,
      registry: this.registry,
      arbitrator: this.arbitrator,
      security: this.security,
      sdim: this.sdim,
      federation: this.federation,
      coordinator: this.coordinator,
      nodeIdentity: this.nodeIdentity,
      topology: this.topology,
      pathSelector: this.pathSelector,
      continuity: this.continuity,
      connectors: this.connectors,
      reconcileHybridMutations: () => this.reconcileHybridMutations(),
    });
    this.autonomousTasks = new AutonomousTaskManager({
      storage: this.storage,
      eventBus: this.eventBus,
      supervisor: this.supervisor,
      brain: this.brain,
      security: this.security,
      arbitrator: this.arbitrator,
      registry: this.registry,
      knowledgeGraph: this.knowledgeGraph,
      connectionIntelligence: this.connectionIntelligence,
      cspScheduler: this.cspScheduler,
      nodeIdProvider: () => this.nodeIdentity.getNodeId(),
    });
    this.supervisor.setEnvelopeRevocationListener(async (envelopeId, reason) => {
      await this.autonomousTasks.abortTasksForEnvelope(envelopeId, reason);
    });
    this.bci = new BrainCommunicationInterface({
      storage: this.storage,
      eventBus: this.eventBus,
      brain: this.brain,
      supervisor: this.supervisor,
      taskManager: this.autonomousTasks,
      security: this.security,
      arbitrator: this.arbitrator,
      registry: this.registry,
      knowledgeGraph: this.knowledgeGraph,
      connectionIntelligence: this.connectionIntelligence,
      interpretIntent: (input) => this.intelligence.interpretUserIntent(input),
    });
    this.atlas = new GlobalConnectivityAtlasEngine({
      storage: this.storage,
      security: this.security,
      sdim: this.sdim,
      arbitrator: this.arbitrator,
      brain: this.brain,
      topology: this.topology,
      registry: this.registry,
      udcr: this.udcr,
      upf: this.upf,
      knowledgeGraph: this.knowledgeGraph,
      crdtHlc: this.crdtHlc,
      nodeIdProvider: () => this.nodeIdentity.getNodeId(),
    });

    // Close the 7-stage continuous operational learning feedback loop:
    // CAB, UOIC, and UECL consult UDIDE/UTKI + Operational Memory (advisory only)
    // and feed verified execution outcomes back into persistent operational memory, UTKI refinement, and GIL reflection.
    this.brain.setUdide(this.udide);
    this.brain.setExecutionOutcomeListener(async (evt) => {
      await this.generalIntelligence.ingestOperationalOutcome({
        sourceSubsystem: 'cab',
        subjectRef: evt.targetSystemId,
        operationRef: evt.operationId,
        succeeded: evt.succeeded,
        durationMs: evt.durationMs,
        errorCode: evt.errorCode,
        errorMessage: evt.errorMessage,
        summary: evt.summary,
      });
    });
    this.operations.setUdide(this.udide);
    this.operations.uecl.setExecutionOutcomeListener(async (evt) => {
      if (evt.delegatedToCab) return; // Recorded with full CAB arbitration context inside CentralApplicationBrain
      const opRec = await this.udide.operationalMemory.recordOperation({
        requestedOperation: evt.operationKey,
        deviceOrSubsystemRef: evt.targetDeviceId ?? evt.targetSystemId ?? evt.targetNodeId,
        requiredCapabilities: [evt.genericCapabilityId],
        approvedExecutionPath: `uecl:${evt.executedMethod}`,
        outcome: evt.succeeded
          ? 'succeeded'
          : evt.status === 'cancelled'
            ? 'aborted'
            : 'failed',
        failureCategory: evt.errorCode,
        errorSummary: evt.errorMessage,
        evidenceSummary: evt.summary,
      });
      await this.udide.refineKnowledgeFromOutcome(opRec);
      await this.generalIntelligence.ingestOperationalOutcome({
        sourceSubsystem: 'uecl',
        subjectRef: evt.targetDeviceId ?? evt.targetSystemId ?? evt.targetNodeId,
        operationRef: evt.operationKey,
        succeeded: evt.succeeded,
        errorCode: evt.errorCode,
        errorMessage: evt.errorMessage,
        summary: evt.summary,
      });
    });

    // Propagate mid-session SecurityEngine grant revocations immediately into URAL, ARE, and Authority Memory
    // so revoked actors cannot hold active leases, remain waiting in queues, or keep routines alive.
    this.security.setGrantRevocationListener(async (grant, reason) => {
      const fullReason = `SecurityEngine grant "${grant.grantId}" revoked: ${reason}`;
      await this.arbitrator.revokeActorAccess(grant.subjectSystemId, fullReason);
      this.topology.revokeRelayAuthorization(grant.subjectSystemId, fullReason);
      await this.atlas.handleRevocation(grant.subjectSystemId, 'sosc.security.revocation', fullReason);
      await this.operations.are.handleRevocationInterrupt({
        subjectId: grant.subjectSystemId,
        reason: fullReason,
      });
      await this.connectionIntelligence.handleRevocationInterrupt(
        grant.subjectSystemId,
        fullReason,
        grant.targetSystemId
      );
      await this.udide.operationalMemory.recordAuthorityReference({
        subjectId: grant.subjectSystemId,
        targetDeviceOrSystemId: grant.targetSystemId,
        permissionScopes: [...grant.scopes],
        status: 'revoked',
        revokedAt: new Date().toISOString(),
        reason: fullReason,
        sourceSubsystem: 'security_engine',
      });
      this.uecte.invalidateCache();
      this.eventBus.publish({
        source: 'security',
        type: 'security_revocation',
        severity: 'warning',
        subjectId: grant.subjectSystemId,
        summary: fullReason,
        payload: { grantId: grant.grantId, targetSystemId: grant.targetSystemId },
      });
    });

    // Connect live operational telemetry streams into SAIE (advisory only, never bypasses security)
    this.arbitrator.setArbitrationEventListener(async (evt) => {
      const sourceNodeId = evt.holderNodeId || this.nodeIdentity.getNodeId();
      const memPct =
        os.totalmem() > 0 ? Math.round(((os.totalmem() - os.freemem()) / os.totalmem()) * 1000) / 10 : 30;
      await this.saie.observeTelemetry({
        sourceNodeId,
        sourceAuthenticated: true,
        resourceKey: evt.resourceKey,
        memoryUtilizationPct: memPct,
        activeLeaseCount: this.arbitrator.listLeases(false).length,
        queueDepth: evt.queueDepth,
        contended: evt.contended,
        resourceShortage: evt.outcome === 'rejected' || evt.outcome === 'preempted' || evt.queueDepth >= 2,
        eventKind: `lease_${evt.outcome}`,
      });
      await this.saie.recordOutcomeFeedback({
        actorId: 'udca.arbitrator',
        sourceNodeId,
        systemId: evt.requesterSystemId,
        capabilityId: `resource:${evt.resourceKey}`,
        resourceKey: evt.resourceKey,
        actionType: 'lease_arbitration',
        succeeded: evt.outcome === 'granted' || evt.outcome === 'handoff' || evt.outcome === 'migrated',
        latencyMs: 2,
        contentionOccurred: evt.contended,
        contextFeatures: {
          memoryUtilizationPct: memPct,
          assuranceTier: this.sdim.getAttestation().assuranceTier,
        },
      });
      if (evt.contended || evt.outcome === 'rejected' || evt.outcome === 'preempted') {
        this.eventBus.publish({
          source: 'arbitrator',
          type: 'resource_contended',
          severity: evt.outcome === 'rejected' ? 'warning' : 'info',
          subjectId: evt.resourceKey,
          summary: `URAL contention on "${evt.resourceKey}" (outcome=${evt.outcome}, queue=${evt.queueDepth}).`,
          payload: { resourceKey: evt.resourceKey, outcome: evt.outcome, queueDepth: evt.queueDepth },
        });
      }
    });

    this.orchestration.setStepOutcomeListener(async (evt) => {
      if (evt.handledByBrain) return; // Already recorded with full node/resource/knowledge context by CAB
      const opRec = await this.udide.operationalMemory.recordOperation({
        requestedOperation: evt.operationId,
        deviceOrSubsystemRef: evt.systemId,
        requiredCapabilities: [evt.capabilityId],
        approvedExecutionPath: 'orchestration_engine',
        outcome: evt.succeeded ? 'succeeded' : 'failed',
        failureCategory: evt.errorCode,
        errorSummary: evt.errorCode ? `Step failed (${evt.errorCode})` : undefined,
        evidenceSummary: evt.succeeded
          ? `Authorized step ${evt.operationId} succeeded in ${evt.durationMs}ms.`
          : `Authorized step ${evt.operationId} failed (${evt.errorCode ?? 'error'}).`,
      });
      await this.udide.refineKnowledgeFromOutcome(opRec);
      const localNodeId = this.nodeIdentity.getNodeId();
      await this.saie.recordOutcomeFeedback({
        actorId: 'sosc.orchestrator',
        sourceNodeId: localNodeId,
        systemId: evt.systemId,
        capabilityId: evt.capabilityId,
        actionType: 'orchestration_step',
        succeeded: evt.succeeded,
        latencyMs: evt.durationMs,
        contextFeatures: {
          assuranceTier: this.sdim.getAttestation().assuranceTier,
        },
        note: evt.errorCode ? `Step failed (${evt.errorCode})` : `Step ${evt.operationId} verified`,
      });
      await this.generalIntelligence.ingestOperationalOutcome({
        sourceSubsystem: 'orchestration',
        subjectRef: evt.systemId,
        operationRef: evt.operationId,
        succeeded: evt.succeeded,
        durationMs: evt.durationMs,
        errorCode: evt.errorCode,
        errorMessage: evt.errorCode ? `Step failed (${evt.errorCode})` : undefined,
        summary: evt.succeeded
          ? `Authorized step ${evt.operationId} succeeded in ${evt.durationMs}ms.`
          : `Authorized step ${evt.operationId} failed (${evt.errorCode ?? 'error'}).`,
      });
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
    await this.saie.hydrate();
    await this.negotiator.hydrate();
    await this.arbitrator.hydrate();
    await this.federation.hydrate();
    await this.coordinator.hydrate();
    await this.secureElement.hydrate();
    await this.upf.hydrate();
    await this.udcr.hydrate();
    await this.ecosystemRegistry.hydrate();
    await this.targetLocks.hydrate();
    await this.windowsAgent.hydrate();
    await this.dacp.hydrate();
    await this.brain.hydrate();
    await this.eac.hydrate();
    await this.operations.hydrate();
    await this.udide.hydrate();
    await this.intelligence.hydrate();
    await this.generalIntelligence.hydrate();
    await this.crdtHlc.hydrate();
    await this.distributedExtensions.hydrate();
    await this.pathSelector.hydrate();
    await this.continuity.hydrate();
    await this.eventBus.hydrate();
    await this.umade.initialize();
    await this.uecte.hydrate();
    await this.ubde.hydrate();
    await this.knowledgeGraph.hydrate();
    await this.connectionIntelligence.hydrate();
    await this.capabilityCatalogue.hydrate();
    await this.redTeamHarness.hydrate();
    await this.mdlGrammar.hydrate();
    await this.automataLearner.hydrate();
    await this.cspScheduler.hydrate();
    await this.supervisor.hydrate();
    await this.autonomousTasks.hydrate();
    await this.bci.hydrate();
    await this.atlas.hydrate();
    const savedSettings = await this.storage.get<Partial<PlatformSettings>>('sosc_platform_settings', 'active');
    if (savedSettings && typeof savedSettings === 'object') {
      this.updateSettings(savedSettings);
    }
    await this.arbitrator.discoverLocalResources(this.nodeIdentity.getNodeId());
    await this.secureElement.discoverReaders();
    await this.topology.discoverLocalTopology();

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

    // Provision explicit, revocable SecurityEngine grants for core subsystem execution paths
    // (only when no grant record — active or previously revoked — exists yet for that subsystem).
    const subsystemGrants: Array<{
      targetSystemId: string;
      capabilityId: string;
      scopes: string[];
      justification: string;
    }> = [
      {
        targetSystemId: 'sosc.upf.industrial',
        capabilityId: 'cap.industrial.transport',
        scopes: ['industrial:read', 'industrial:execute'],
        justification: 'Revocable baseline orchestrator authority for authorized UPF industrial transport execution.',
      },
      {
        targetSystemId: 'sosc.eac.privilege_router',
        capabilityId: 'cap.eac.privilege_pathway',
        scopes: ['privilege:inspect', 'privilege:execute'],
        justification: 'Revocable baseline orchestrator authority for allowlisted EAC privilege pathway execution.',
      },
      {
        targetSystemId: 'sosc.uecl.runtime',
        capabilityId: 'cap.uecl.non_usic',
        scopes: ['inspect', 'execute'],
        justification: 'Revocable baseline orchestrator authority for non-USIC UECL execution branches.',
      },
      {
        targetSystemId: 'sosc.windows.host_agent',
        capabilityId: 'cap.windows.host_agent',
        scopes: ['windows:inspect', 'windows:execute'],
        justification: 'Revocable baseline orchestrator authority for native Windows Host Agent dispatch.',
      },
      {
        targetSystemId: 'sosc.autonomous.tasks',
        capabilityId: 'cap.autonomous.coordinate',
        scopes: ['read', 'discover', 'connect', 'execute'],
        justification: 'Revocable baseline orchestrator authority for autonomous builtin task steps.',
      },
      {
        targetSystemId: 'sosc.atlas.relay',
        capabilityId: 'cap.atlas.relay',
        scopes: ['relay:register'],
        justification:
          'Revocable baseline orchestrator authority to register verified participating SoSC relays (individual relays still require their own explicit relay:forward grants).',
      },
    ];
    const existingGrants = this.security.listGrants();
    for (const spec of subsystemGrants) {
      const alreadyRecorded = existingGrants.some(
        (g) =>
          g.subjectSystemId === ORCHESTRATOR_SYSTEM_ID &&
          g.targetSystemId === spec.targetSystemId &&
          g.capabilityId === spec.capabilityId
      );
      if (!alreadyRecorded) {
        const req = await this.security.requestPermission({
          subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
          targetSystemId: spec.targetSystemId,
          capabilityId: spec.capabilityId,
          requestedScopes: spec.scopes,
          justification: spec.justification,
          requestedBy: ORCHESTRATOR_SYSTEM_ID,
        });
        await this.security.approvePermissionRequest(
          req.requestId,
          'sosc.bootstrap.policy',
          'Baseline revocable subsystem grant provisioned at platform initialization'
        );
      }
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
        meta?.config?.metadata?.connectorKind === 'device_session' ||
        Boolean(saved.contract.extensions?.deviceSession)
      ) {
        const savedExt = saved.contract.extensions?.deviceSession?.data as Record<string, unknown> | undefined;
        const savedSpec = meta?.config?.metadata?.deviceSessionSpec as Partial<DeviceSessionSpec> | undefined;
        const transportKind = (savedSpec?.transportKind ??
          savedExt?.transportKind ??
          'detected_only') as DeviceSessionTransportKind;
        const uri = savedSpec?.endpointUri ?? meta?.config?.endpointUri ?? saved.contract.endpoints[0]?.uri ?? 'local://detected';
        try {
          await this.attachConnectorOnly(
            new DeviceSessionConnector({
              systemId: saved.systemId,
              name: savedSpec?.name ?? saved.contract.name,
              classification: savedSpec?.classification ?? saved.contract.classification,
              transportKind,
              endpointUri: uri,
              connectorId: meta?.connectorId ?? saved.connectorId,
              manufacturerName: savedSpec?.manufacturerName ?? saved.contract.manufacturer.name,
              adbSerial: (savedSpec?.adbSerial ?? savedExt?.adbSerial) as string | undefined,
              discoveredVia: (savedSpec?.discoveredVia ?? savedExt?.discoveredVia) as string | undefined,
              allowPrivateLanFederation:
                typeof savedSpec?.allowPrivateLanFederation === 'boolean'
                  ? savedSpec.allowPrivateLanFederation
                  : this.federation.allowPrivateLanFederation,
              liveDetails: (savedSpec?.liveDetails ?? savedExt?.liveDetails) as Record<string, unknown> | undefined,
            }),
            shouldConnect,
            meta?.config,
            false
          );
        } catch {
          // Leave connector unattached if persisted session cannot initialize
        }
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

    // Index registered USIC systems into the shared 5-layer SRCE registry (device_capability domain)
    for (const sys of this.registry.listSystems(false)) {
      const srceEntryId = `srce:device_capability:${sys.systemId}`;
      if (!this.srce.getEntry(srceEntryId)) {
        const protoNames = [...(sys.contract.supportedProtocols ?? [])];
        await this.srce.registerKnowledge({
          entryId: srceEntryId,
          title: `${sys.contract.name} (${sys.systemId})`,
          domain: 'device_capability',
          sourceRef: `usic.registry:${sys.systemId}`,
          tags: [sys.contract.classification, ...protoNames],
          specification: {
            systemId: sys.systemId,
            classification: sys.contract.classification,
            supportedProtocols: protoNames,
            capabilities: sys.contract.capabilities.map((c) => ({
              capabilityId: c.capabilityId,
              version: c.version,
              name: c.name,
            })),
            operations: sys.contract.operations.map((o) => ({
              operationId: o.operationId,
              capabilityId: o.capabilityId,
              requiredPermissions: o.requiredPermissions,
            })),
          },
          hints: {
            framingMechanisms: ['length_prefixed'],
            checksumAlgorithms: ['ed25519_signature'],
          },
        });
      }
    }

    await this.connectionIntelligence.discoverSystemTransports();
    await this.knowledgeGraph.syncFromSubsystems();

    this.arbitrator.startMaintenanceLoop(15_000);
    this.coordinator.startAutonomousLoop(30_000);
    this.supervisor.start(15_000);
    this.initialized = true;
  }

  async close(): Promise<void> {
    await this.supervisor.stopAndDrain();
    this.arbitrator.stopMaintenanceLoop();
    this.coordinator.stopAutonomousLoop();
    this.operations.close();
    this.eac.close();
    await this.bus.close();
    await this.eventBus.flush();
    await this.hybrid.flush();
  }

  /**
   * Replays queued offline hybrid mutations against verified online peer nodes via
   * signed Ed25519 state exchange, falling back cleanly to local queue acknowledgement
   * only when zero remote peers are enrolled.
   */
  async reconcileHybridMutations() {
    return this.hybrid.reconcileWithPeers(async () => {
      const syncResult = await this.coordinator.syncAllPeers();
      const syncedPeers = syncResult.outcomes.filter((o) => o.synced).map((o) => o.peerNodeId);
      const failedPeers = syncResult.outcomes.filter((o) => !o.synced).map((o) => o.peerNodeId);
      return {
        syncedPeers,
        failedPeers,
        error:
          syncedPeers.length === 0
            ? syncResult.outcomes.map((o) => `${o.peerNodeId}: ${o.error ?? 'sync failed'}`).join('; ') ||
              'No online peer responded.'
            : undefined,
      };
    });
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
          const opId = typeof message.payload.operationId === 'string' ? message.payload.operationId.trim() : '';
          // Pure data-plane information message with no operation invocation
          if (message.plane === 'data' && !opId) {
            return {
              acknowledged: true,
              deliveredDataPayload: true,
              systemId: contract.systemId,
              plane: message.plane,
              transport: message.transport,
            };
          }

          // Fail-closed SDIM + SecurityEngine + URAL enforcement for every bus operation invocation
          if (this.sdim.getLifecycleState() === 'REVOKED') {
            throw new Error('SDIM_LOCAL_REVOKED: Local identity is revoked; operation invocation denied.');
          }
          const currentContract = await connector.identify();
          const opDef = currentContract.operations.find((o) => o.operationId === opId);
          if (!opDef) {
            throw new Error(
              `OPERATION_NOT_DECLARED: Operation "${opId || '(empty)'}" is not declared on "${contract.systemId}".`
            );
          }
          if (opDef.requiredPermissions.length > 0) {
            const authDecision = await this.security.authorize({
              subjectSystemId: message.sourceSystemId,
              targetSystemId: contract.systemId,
              capabilityId: opDef.capabilityId,
              operationId: opId,
              requiredScopes: opDef.requiredPermissions,
              correlationId: message.correlationId,
            });
            if (!authDecision.allowed) {
              throw new Error(
                `PERMISSION_DENIED: Bus caller "${message.sourceSystemId}" lacks required scopes for ${contract.systemId}/${opId}: ${authDecision.missingScopes.join(', ') || authDecision.reason}`
              );
            }
          }

          const resKey = `cap:${contract.systemId}:${opDef.capabilityId}`;
          const alreadyLeasedByCab = this.arbitrator
            .listLeases(false)
            .some(
              (l) =>
                l.resourceKey === resKey &&
                l.status === 'active' &&
                l.holderSystemId.startsWith('cab:') &&
                (message.sourceSystemId === ORCHESTRATOR_SYSTEM_ID ||
                  l.holderSystemId.endsWith(`:${message.sourceSystemId}`))
            );

          let busLeaseId: string | undefined;
          if (!alreadyLeasedByCab) {
            const leaseDec = await this.arbitrator.requestLease({
              resourceKey: resKey,
              ownerSystemId: contract.systemId,
              requesterSystemId: `bus:${message.sourceSystemId}`,
              holderNodeId: this.nodeIdentity.getNodeId(),
              mode: 'exclusive',
              priority: 50,
              ttlSeconds: 30,
              purpose: `CommunicationBus operation ${opId}`,
            });
            if (!leaseDec.granted || !leaseDec.lease) {
              throw new Error(
                `URAL_ARBITRATION_DENIED: Cannot execute "${opId}" on "${contract.systemId}" (${leaseDec.outcome}).`
              );
            }
            busLeaseId = leaseDec.lease.leaseId;
          }

          try {
            const input = (message.payload.input as Record<string, unknown>) ?? {};
            const opResult = await connector.invokeOperation({
              operationId: opId,
              input,
              correlationId: message.correlationId,
              callerSystemId: message.sourceSystemId,
            });
            return opResult as unknown as Record<string, unknown>;
          } finally {
            if (busLeaseId) {
              await this.arbitrator.releaseLeaseWithPromotion(busLeaseId, {
                actorSystemId: `bus:${message.sourceSystemId}`,
              });
            }
          }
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
    await this.connectionIntelligence.discoverSystemTransports(contract.systemId);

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
   * Genuine Local Host Discovery: inspects actual host OS environment via `node:os`,
   * local network interfaces, Linux /dev hardware nodes (when accessible), and real
   * local filesystem workspace paths. Never fabricates external devices.
   */
  async discoverLocalHost() {
    const hostname = os.hostname();
    await this.arbitrator.discoverLocalResources(this.nodeIdentity.getNodeId());

    const netIfaces = Object.entries(os.networkInterfaces())
      .flatMap(([name, addrs]) =>
        (addrs ?? [])
          .filter((a) => !a.internal && a.family === 'IPv4')
          .map((a) => `${name}:${a.address}`)
      );

    // Inspect real host Linux device nodes & Bluetooth HCI adapters if present (never fabricated)
    const detectedHardwareNodes: string[] = [];
    const detectedBluetoothAdapters: string[] = [];
    if (process.platform === 'linux') {
      try {
        const devEntries = await fs.readdir('/dev');
        for (const entry of devEntries) {
          if (/^(video\d+|ttyUSB\d+|ttyACM\d+|hidraw\d+|spidev[\d.]+|i2c-\d+)$/.test(entry)) {
            detectedHardwareNodes.push(`/dev/${entry}`);
          }
        }
      } catch {
        // Unprivileged or non-Linux sandbox
      }
      try {
        const btEntries = await fs.readdir('/sys/class/bluetooth');
        for (const entry of btEntries) {
          if (/^hci\d+$/.test(entry)) detectedBluetoothAdapters.push(entry);
        }
      } catch {
        // No Bluetooth HCI controller exposed to this runtime
      }
    }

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
          ipv4Interfaces: netIfaces.length > 0 ? netIfaces.join(', ') : 'loopback-only',
          bluetoothHci: detectedBluetoothAdapters.length > 0 ? detectedBluetoothAdapters.join(', ') : 'none-in-host-runtime',
          hardwareNodes: detectedHardwareNodes.length > 0 ? detectedHardwareNodes.slice(0, 6).join(', ') : 'none-visible',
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
        `Inspected live host OS via node:os (${netIfaces.length} IPv4 interface(s), ${detectedBluetoothAdapters.length} Bluetooth HCI adapter(s), ${detectedHardwareNodes.length} host /dev node(s) visible).`,
    });
  }

  /**
   * Genuine LAN Multicast Discovery:
   * - mDNS / DNS-SD (RFC 6762) UDP 224.0.0.251:5353 (_sosc-udca._tcp.local, _http._tcp.local)
   * - SSDP / UPnP M-SEARCH UDP 239.255.255.250:1900 (ssdp:all)
   * Honestly returns 0 discovered peers when running inside an isolated cloud container.
   */
  async discoverLanMdnsServices(timeoutMs = 1200) {
    const boundedTimeout = Math.max(300, Math.min(4000, Math.floor(timeoutMs)));
    const ifaces = Object.entries(os.networkInterfaces()).flatMap(([name, addrs]) =>
      (addrs ?? [])
        .filter((a) => !a.internal && a.family === 'IPv4')
        .map((a) => ({ name, address: a.address, netmask: a.netmask }))
    );

    const buildMdnsPtrQuery = (serviceName: string): Buffer => {
      const header = Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
      const labels = serviceName.split('.').map((part) => {
        const b = Buffer.from(part, 'utf8');
        return Buffer.concat([Buffer.from([b.length]), b]);
      });
      const tail = Buffer.from([0x00, 0x00, 0x0c, 0x00, 0x01]);
      return Buffer.concat([header, ...labels, tail]);
    };

    const ssdpSearch = Buffer.from(
      [
        'M-SEARCH * HTTP/1.1',
        'HOST: 239.255.255.250:1900',
        'MAN: "ssdp:discover"',
        'MX: 1',
        'ST: ssdp:all',
        '',
        '',
      ].join('\r\n'),
      'utf8'
    );

    const responders = new Map<
      string,
      { address: string; port: number; bytes: number; protocol: 'mDNS' | 'SSDP/UPnP'; serverHeader?: string }
    >();
    let probeSucceeded = true;
    let errorNote = '';

    await new Promise<void>((resolve) => {
      const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      const timer = setTimeout(() => {
        try {
          socket.close();
        } catch {
          // ignore
        }
        resolve();
      }, boundedTimeout);
      if (typeof timer.unref === 'function') timer.unref();

      socket.on('error', (err) => {
        probeSucceeded = false;
        errorNote = err.message;
        clearTimeout(timer);
        try {
          socket.close();
        } catch {
          // ignore
        }
        resolve();
      });

      socket.on('message', (msg, rinfo) => {
        const text = msg.toString('utf8');
        const isSsdp = text.startsWith('HTTP/1.1') || text.includes('LOCATION:') || rinfo.port === 1900;
        const serverMatch = text.match(/SERVER:\s*([^\r\n]+)/i);
        const key = `${rinfo.address}:${isSsdp ? 'ssdp' : 'mdns'}`;
        if (!responders.has(key)) {
          responders.set(key, {
            address: rinfo.address,
            port: rinfo.port,
            bytes: msg.length,
            protocol: isSsdp ? 'SSDP/UPnP' : 'mDNS',
            serverHeader: serverMatch?.[1]?.trim(),
          });
        }
      });

      socket.bind(0, () => {
        try {
          socket.setMulticastTTL(2);
          socket.send(buildMdnsPtrQuery('_sosc-udca._tcp.local'), 5353, '224.0.0.251');
          socket.send(buildMdnsPtrQuery('_http._tcp.local'), 5353, '224.0.0.251');
          socket.send(ssdpSearch, 1900, '239.255.255.250');
        } catch (err) {
          probeSucceeded = false;
          errorNote = (err as Error).message;
        }
      });
    });

    const discoveredSystems = Array.from(responders.values()).map((r) => {
      const slug = `${r.address}-${r.protocol === 'SSDP/UPnP' ? 'upnp' : 'mdns'}`.replace(/[^a-zA-Z0-9-]/g, '-');
      const systemId = `sys.lan.${slug}`;
      return {
        systemId,
        name: `LAN ${r.protocol} Device (${r.address})`,
        classification: 'network_interface' as const,
        origin: 'remote_network' as const,
        connectorCategory: 'rest_service',
        endpointUri: `http://${r.address}:${r.port === 5353 || r.port === 1900 ? 3000 : r.port}`,
        alreadyRegistered: Boolean(this.registry.getSystem(systemId)),
        liveDetails: {
          ipAddress: r.address,
          udpPort: r.port,
          responseBytes: r.bytes,
          discoveryProtocol: r.protocol,
          ...(r.serverHeader ? { server: r.serverHeader } : {}),
        },
      };
    });

    return this.registry.recordDiscoveryEvent({
      mode: 'lan_mdns',
      source: `Live LAN mDNS + SSDP/UPnP Scan (${ifaces.length} IPv4 iface(s))`,
      probeSucceeded,
      discoveredSystems,
      notes: !probeSucceeded
        ? `Multicast socket could not transmit in this runtime: ${errorNote}`
        : discoveredSystems.length > 0
          ? `Received ${discoveredSystems.length} live mDNS/SSDP responder(s) on local network (${ifaces.map((i) => `${i.name}=${i.address}`).join(', ')}).`
          : `Sent live mDNS (224.0.0.251:5353) and SSDP/UPnP (239.255.255.250:1900) queries across ${ifaces.map((i) => `${i.name}=${i.address}`).join(', ') || 'default interface'} (${boundedTimeout}ms window); 0 LAN peers responded (expected inside isolated cloud containers).`,
    });
  }

  /**
   * Genuine Reverse Hotspot, USB Tethering, Wi-Fi Hotspot & WAN/VPN Gateway Discovery.
   * Inspects live host network interfaces and Linux `/proc/net/route` default gateways to detect:
   *  - USB reverse-tether links (`usb*`, `rndis*`, `enx*`, `192.168.42.x`)
   *  - Mobile Wi-Fi hotspots (`wlan*`, `ap0`, `192.168.43.x`, `172.20.10.x`)
   *  - WAN/Mesh VPN overlays (`wg*`, `tun*`, `tailscale*`, `zt*`)
   * When allowPrivateLanFederation is enabled, probes detected gateways on ports 8787 (Android agent)
   * and 3000 (SoSC node) for live listening peers.
   */
  async discoverReverseHotspotAndGateways() {
    const rawIfaces = os.networkInterfaces();
    const links: Array<{
      iface: string;
      address: string;
      netmask: string;
      linkKind: 'usb_tether' | 'wifi_hotspot' | 'vpn_wan_tunnel' | 'lan_or_wan';
      gatewayIp?: string;
    }> = [];

    // Parse real Linux routing table gateways if present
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
              const b = [
                parseInt(gwHex.slice(6, 8), 16),
                parseInt(gwHex.slice(4, 6), 16),
                parseInt(gwHex.slice(2, 4), 16),
                parseInt(gwHex.slice(0, 2), 16),
              ];
              const gwIp = b.join('.');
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

    for (const [iface, addrs] of Object.entries(rawIfaces)) {
      for (const a of addrs ?? []) {
        if (a.internal || a.family !== 'IPv4') continue;
        const lower = iface.toLowerCase();
        let linkKind: 'usb_tether' | 'wifi_hotspot' | 'vpn_wan_tunnel' | 'lan_or_wan' = 'lan_or_wan';
        if (/^(usb|rndis|enx)/.test(lower) || a.address.startsWith('192.168.42.')) {
          linkKind = 'usb_tether';
        } else if (
          /^(ap\d|wlan|wlp|softap)/.test(lower) ||
          a.address.startsWith('192.168.43.') ||
          a.address.startsWith('172.20.10.')
        ) {
          linkKind = 'wifi_hotspot';
        } else if (/^(wg|tun|tap|tailscale|zt|utun)/.test(lower) || a.address.startsWith('100.')) {
          linkKind = 'vpn_wan_tunnel';
        }
        links.push({
          iface,
          address: a.address,
          netmask: a.netmask,
          linkKind,
          gatewayIp: gatewayByIface.get(iface),
        });
      }
    }

    const discoveredSystems: Array<{
      systemId: string;
      name: string;
      classification: 'network_interface' | 'hardware_device';
      origin: 'remote_network';
      connectorCategory: string;
      endpointUri: string;
      alreadyRegistered: boolean;
      liveDetails: Record<string, unknown>;
    }> = [];

    // Probe discovered gateway IPs on Android/SoSC ports ONLY when private LAN federation is explicitly enabled
    if (this.federation.allowPrivateLanFederation) {
      const uniqueGateways = Array.from(
        new Set(links.map((l) => l.gatewayIp).filter((ip): ip is string => Boolean(ip && !ip.startsWith('169.254.'))))
      );
      for (const gwIp of uniqueGateways) {
        for (const port of [8787, 3000]) {
          const open = await new Promise<boolean>((resolve) => {
            const sock = net.createConnection({ host: gwIp, port, timeout: 600 });
            sock.on('connect', () => {
              sock.destroy();
              resolve(true);
            });
            sock.on('timeout', () => {
              sock.destroy();
              resolve(false);
            });
            sock.on('error', () => {
              sock.destroy();
              resolve(false);
            });
          });
          if (open) {
            const matchedLink = links.find((l) => l.gatewayIp === gwIp);
            const slug = `${gwIp}-${port}`.replace(/[^a-zA-Z0-9-]/g, '-');
            const systemId = `sys.hotspot.${slug}`;
            discoveredSystems.push({
              systemId,
              name: `Hotspot / Tether Peer (${gwIp}:${port})`,
              classification: 'network_interface',
              origin: 'remote_network',
              connectorCategory: port === 8787 ? 'android' : 'rest_service',
              endpointUri: `http://${gwIp}:${port}`,
              alreadyRegistered: Boolean(this.registry.getSystem(systemId)),
              liveDetails: {
                gatewayIp: gwIp,
                port,
                interface: matchedLink?.iface ?? 'unknown',
                linkKind: matchedLink?.linkKind ?? 'lan_or_wan',
              },
            });
          }
        }
      }
    }

    const linkSummary = links
      .map((l) => `${l.iface}=${l.address} [${l.linkKind}${l.gatewayIp ? `, gw=${l.gatewayIp}` : ''}]`)
      .join('; ');

    return this.registry.recordDiscoveryEvent({
      mode: 'reverse_hotspot',
      source: `Reverse Hotspot / USB Tether / WAN Interface Scan (${links.length} link(s))`,
      probeSucceeded: true,
      discoveredSystems,
      notes:
        discoveredSystems.length > 0
          ? `Found ${discoveredSystems.length} live peer(s) on tethered/hotspot gateway(s). Active links: ${linkSummary}.`
          : `Inspected ${links.length} active link(s): ${linkSummary || 'none'}. ${
              this.federation.allowPrivateLanFederation
                ? '0 live SoSC/Android peers listening on detected gateways (ports 8787/3000).'
                : 'Gateway port probing paused (enable SOSC_ALLOW_PRIVATE_LAN_FEDERATION=true when running locally on a host/hotspot to probe tethered gateways, or use ADB reverse / WAN HTTPS URL).'
            }`,
    });
  }

  /**
   * Genuine Live Multi-Transport Network Probe (TCP, UDP, WebSocket, MQTT, CoAP, HTTP)
   * with DNS-resolving SSRF guard. Always blocks cloud metadata IPs (169.254.x.x).
   */
  async discoverSocketEndpoint(params: {
    host: string;
    port: number;
    protocol: 'tcp' | 'udp' | 'websocket' | 'mqtt' | 'coap' | 'http';
    path?: string;
  }) {
    const rawHost = params.host.trim();
    const port = Math.floor(Number(params.port));
    const allowedProtos = ['tcp', 'udp', 'websocket', 'mqtt', 'coap', 'http'] as const;
    const protocol = allowedProtos.includes(params.protocol) ? params.protocol : 'tcp';

    if (!rawHost || rawHost.length > 253 || /[\s/\\@#?]/.test(rawHost)) {
      throw new Error('Invalid host name or IP address.');
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Port must be an integer between 1 and 65535.');
    }

    const isBlockedIp = (ip: string): { blocked: boolean; reason?: string } => {
      const lower = ip.toLowerCase();
      // ALWAYS block cloud metadata / link-local ranges regardless of LAN setting
      if (lower.startsWith('169.254.') || lower.startsWith('fe80:') || lower === '0.0.0.0') {
        return { blocked: true, reason: `Link-local / cloud metadata address (${ip}) is strictly prohibited.` };
      }
      if (!this.federation.allowPrivateLanFederation) {
        if (
          lower === '127.0.0.1' ||
          lower === '::1' ||
          lower.startsWith('127.') ||
          lower.startsWith('10.') ||
          lower.startsWith('192.168.') ||
          /^172\.(1[6-9]|2\d|3[0-1])\./.test(lower) ||
          lower.startsWith('fc') ||
          lower.startsWith('fd')
        ) {
          return {
            blocked: true,
            reason: `Private/loopback address (${ip}) blocked by SSRF guard (enable SOSC_ALLOW_PRIVATE_LAN_FEDERATION=true for LAN probing).`,
          };
        }
      }
      return { blocked: false };
    };

    let resolvedIp = rawHost;
    if (net.isIP(rawHost) === 0) {
      const lookup = await dns.lookup(rawHost, { all: true });
      if (lookup.length === 0) {
        throw new Error(`DNS resolution returned no addresses for "${rawHost}".`);
      }
      for (const entry of lookup) {
        const check = isBlockedIp(entry.address);
        if (check.blocked) throw new Error(check.reason);
      }
      resolvedIp = lookup[0]!.address;
    } else {
      const check = isBlockedIp(rawHost);
      if (check.blocked) throw new Error(check.reason);
    }

    const startedMs = Date.now();
    let reachable = false;
    let detail = '';

    if (protocol === 'udp' || protocol === 'coap') {
      // Genuine UDP / RFC 7252 CoAP Confirmable GET /.well-known/core datagram probe
      const payload =
        protocol === 'coap'
          ? Buffer.from([
              0x40, 0x01, 0x12, 0x34, // Ver=1, Type=CON(0), TKL=0, Code=GET(0.01), MsgID=0x1234
              0xbb, ...Buffer.from('.well-known', 'utf8'),
              0x04, ...Buffer.from('core', 'utf8'),
            ])
          : Buffer.from('SOSC_UDP_PING', 'utf8');

      await new Promise<void>((resolve) => {
        const sock = dgram.createSocket(net.isIPv6(resolvedIp) ? 'udp6' : 'udp4');
        const timer = setTimeout(() => {
          detail = `No UDP/${protocol.toUpperCase()} reply within 2000ms from ${resolvedIp}:${port}`;
          try {
            sock.close();
          } catch {
            // ignore
          }
          resolve();
        }, 2000);
        if (typeof timer.unref === 'function') timer.unref();

        sock.on('message', (msg) => {
          reachable = true;
          detail = `Received ${msg.length}-byte live ${protocol.toUpperCase()} datagram reply from ${resolvedIp}:${port}`;
          clearTimeout(timer);
          try {
            sock.close();
          } catch {
            // ignore
          }
          resolve();
        });
        sock.on('error', (err) => {
          detail = err.message;
          clearTimeout(timer);
          try {
            sock.close();
          } catch {
            // ignore
          }
          resolve();
        });
        sock.send(payload, port, resolvedIp, (err) => {
          if (err) {
            detail = err.message;
            clearTimeout(timer);
            try {
              sock.close();
            } catch {
              // ignore
            }
            resolve();
          }
        });
      });
    } else {
      await new Promise<void>((resolve) => {
        const sock = net.createConnection({ host: resolvedIp, port, timeout: 4000 });
        sock.on('connect', () => {
          reachable = true;
          detail = `Live ${protocol.toUpperCase()} transport handshake connected to ${resolvedIp}:${port}`;
          sock.destroy();
          resolve();
        });
        sock.on('timeout', () => {
          detail = `Connection timed out after 4000ms (${resolvedIp}:${port})`;
          sock.destroy();
          resolve();
        });
        sock.on('error', (err) => {
          detail = err.message;
          sock.destroy();
          resolve();
        });
      });
    }

    const latencyMs = Math.max(1, Date.now() - startedMs);
    const slug = `${rawHost}-${port}`.replace(/[^a-zA-Z0-9-]/g, '-').toLowerCase();
    const systemId = `sys.${protocol}.${slug}`;
    const scheme =
      protocol === 'websocket'
        ? port === 443
          ? 'wss'
          : 'ws'
        : protocol === 'http'
          ? port === 443
            ? 'https'
            : 'http'
          : protocol;
    const cleanPath =
      protocol === 'websocket' || protocol === 'http'
        ? params.path?.startsWith('/')
          ? params.path
          : '/'
        : '';
    const endpointUri = `${scheme}://${rawHost}:${port}${cleanPath}`;

    return this.registry.recordDiscoveryEvent({
      mode: 'socket_probe',
      source: `Live ${protocol.toUpperCase()} Probe (${endpointUri})`,
      probeSucceeded: reachable,
      discoveredSystems: reachable
        ? [
            {
              systemId,
              name: `${protocol.toUpperCase()} Endpoint (${rawHost}:${port})`,
              classification: protocol === 'mqtt' || protocol === 'coap' ? 'hardware_device' : 'network_interface',
              origin: 'remote_network',
              connectorCategory: protocol === 'websocket' ? 'websocket' : protocol,
              endpointUri,
              alreadyRegistered: Boolean(this.registry.getSystem(systemId)),
              liveDetails: {
                host: rawHost,
                resolvedIp,
                port,
                protocol,
                latencyMs,
              },
            },
          ]
        : [],
      notes: reachable
        ? `${detail} in ${latencyMs}ms.`
        : `Live ${protocol.toUpperCase()} probe did not receive a response from ${endpointUri}: ${detail}`,
    });
  }

  /**
   * Records genuinely browser-discovered hardware/peripherals (Web Bluetooth LE, WebUSB,
   * Web Serial, WebHID, MediaDevices, or Client Browser Telemetry) into Discovery History.
   */
  async recordBrowserHardwareDiscovery(params: {
    channel: 'web_bluetooth' | 'web_usb' | 'web_serial' | 'web_hid' | 'media_devices' | 'browser_client';
    source: string;
    notes: string;
    devices: Array<{
      systemId: string;
      name: string;
      classification: 'hardware_device' | 'network_interface' | 'software_application';
      connectorCategory: string;
      endpointUri: string;
      liveDetails?: Record<string, unknown>;
    }>;
  }) {
    const ifaceMap: Record<typeof params.channel, 'ble' | 'usb' | 'serial' | 'hid' | 'lan_ip'> = {
      web_bluetooth: 'ble',
      web_usb: 'usb',
      web_serial: 'serial',
      web_hid: 'hid',
      media_devices: 'usb',
      browser_client: 'lan_ip',
    };
    for (const dev of params.devices) {
      await this.udcr.ingestDiscoveredDevice({
        deviceId: dev.systemId,
        systemId: dev.systemId,
        displayName: dev.name,
        discoverySource: params.channel,
        usbVendorId: dev.liveDetails?.vendorId as string | number | undefined,
        usbProductId: dev.liveDetails?.productId as string | number | undefined,
        serialNumber: typeof dev.liveDetails?.serialNumber === 'string' ? dev.liveDetails.serialNumber : undefined,
        manufacturerHint:
          typeof dev.liveDetails?.manufacturerName === 'string'
            ? dev.liveDetails.manufacturerName
            : typeof dev.liveDetails?.manufacturer === 'string'
              ? dev.liveDetails.manufacturer
              : undefined,
        modelHint:
          typeof dev.liveDetails?.productName === 'string' ? dev.liveDetails.productName : undefined,
        interfaces: [ifaceMap[params.channel]],
        endpointUri: dev.endpointUri,
        method: `browser_${params.channel}`,
        detail: `Discovered via browser ${params.channel}; permission/connection stages tracked independently.`,
      });
    }
    return this.registry.recordDiscoveryEvent({
      mode: 'browser_hardware',
      source: params.source,
      probeSucceeded: params.devices.length > 0,
      discoveredSystems: params.devices.map((d) => ({
        ...d,
        origin: 'external_sdk' as const,
        alreadyRegistered: Boolean(this.registry.getSystem(d.systemId)),
      })),
      notes: params.notes,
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
   * Connects a discovered external device with a genuine transport-backed DeviceSessionConnector,
   * verifies the live communication session, registers its USIC contract + capabilities,
   * grants low-sensitivity read scopes (while keeping mutating scopes gated behind explicit approval),
   * and immediately exposes device-specific executable operations through EAC & Everyday Mode.
   */
  async connectDiscoveredDevice(input: {
    systemId: string;
    name: string;
    classification?: DeviceSessionSpec['classification'];
    transportKind?: DeviceSessionTransportKind;
    connectorCategory?: string;
    endpointUri: string;
    manufacturerName?: string;
    adbSerial?: string;
    authBearerToken?: string;
    discoveredVia?: string;
    liveDetails?: Record<string, unknown>;
  }) {
    const cleanSystemId = input.systemId.trim();
    const cleanName = input.name.trim() || cleanSystemId;
    const endpointUri = (input.endpointUri || '').trim() || `device://${cleanSystemId}`;

    // Route built-in local host connectors to their real native connectors
    if (cleanSystemId === 'sys.host.linux-runtime') {
      await this.registerConnectorByType('host_runtime');
      const profile = this.eac.getDeviceOperationalProfile(cleanSystemId);
      return {
        system: this.registry.getSystem(cleanSystemId),
        session: {
          connectorId: profile?.connectorId ?? 'conn.host.runtime-01',
          systemId: cleanSystemId,
          transportKind: 'local_host',
          endpointUri,
          status: 'connected',
          sessionVerified: true,
          executionReadiness: 'executable' as const,
          sessionNote: 'Connected to local host runtime connector.',
        },
        operations: profile?.operations ?? [],
      };
    }
    if (cleanSystemId === 'sys.storage.workspace-inbox') {
      await this.registerConnectorByType('workspace_inbox');
      const profile = this.eac.getDeviceOperationalProfile(cleanSystemId);
      return {
        system: this.registry.getSystem(cleanSystemId),
        session: {
          connectorId: profile?.connectorId ?? 'conn.storage.inbox-01',
          systemId: cleanSystemId,
          transportKind: 'local_host',
          endpointUri,
          status: 'connected',
          sessionVerified: true,
          executionReadiness: 'executable' as const,
          sessionNote: 'Connected to local workspace inbox connector.',
        },
        operations: profile?.operations ?? [],
      };
    }
    if (cleanSystemId === 'sys.sdk.text-processor-01') {
      await this.registerConnectorByType('external_sdk');
      const profile = this.eac.getDeviceOperationalProfile(cleanSystemId);
      return {
        system: this.registry.getSystem(cleanSystemId),
        session: {
          connectorId: profile?.connectorId ?? 'conn.sdk.text-processor-01',
          systemId: cleanSystemId,
          transportKind: 'external_sdk',
          endpointUri,
          status: 'connected',
          sessionVerified: true,
          executionReadiness: 'executable' as const,
          sessionNote: 'Connected to external SDK text processor connector.',
        },
        operations: profile?.operations ?? [],
      };
    }

    // Infer real transport kind honestly when not explicitly specified
    const inferTransport = (): DeviceSessionTransportKind => {
      if (input.transportKind) return input.transportKind;
      const cat = String(input.connectorCategory || '').toLowerCase();
      if (input.adbSerial || endpointUri.startsWith('adb://') || cat === 'adb') {
        return 'adb_android';
      }
      if (
        (cat === 'android' || cat === 'udca_peer' || cat === 'reverse_hotspot') &&
        /^https?:\/\//i.test(endpointUri)
      ) {
        return 'udca_peer_http';
      }
      if (
        cat === 'tcp' ||
        cat === 'mqtt' ||
        cat === 'websocket' ||
        /^(tcp|mqtt|ws|wss):\/\//i.test(endpointUri)
      ) {
        return 'tcp_socket';
      }
      if (/^https?:\/\//i.test(endpointUri)) {
        // Check if this looks like a local/LAN SoSC/Android agent port (3000 or 8787)
        if (/:\s*(3000|8787)(\/|$)/.test(endpointUri)) {
          return 'udca_peer_http';
        }
        return 'http_endpoint';
      }
      return 'detected_only';
    };

    const transportKind = inferTransport();
    const adbSerial =
      input.adbSerial ||
      (endpointUri.startsWith('adb://') ? endpointUri.replace(/^adb:\/\//, '').split('/')[0] : undefined);

    // Replace existing connector if re-connecting the same device systemId
    const existingConnector = this.connectors.getConnectorBySystemId(cleanSystemId);
    if (existingConnector) {
      await this.connectors.unregisterConnector(existingConnector.connectorId);
    }

    const connector = new DeviceSessionConnector({
      systemId: cleanSystemId,
      name: cleanName,
      classification: input.classification ?? 'hardware_device',
      transportKind,
      endpointUri,
      manufacturerName: input.manufacturerName,
      adbSerial,
      authBearerToken: input.authBearerToken,
      discoveredVia: input.discoveredVia ?? input.connectorCategory ?? transportKind,
      allowPrivateLanFederation: this.federation.allowPrivateLanFederation,
      liveDetails: input.liveDetails,
    });

    const onboarded = await this.onboardConnector(connector, true);
    const session = connector.getSessionSummary();

    // Grant low-sensitivity read-only scopes for ORCHESTRATOR_SYSTEM_ID so verified read operations
    // work immediately via EAC, while keeping mutating / requiresUserApproval scopes gated!
    const contract = onboarded.registration.contract;
    const autoReadScopes = contract.permissions
      .filter((p) => !p.requiresUserApproval && p.sensitivity === 'low')
      .map((p) => p.scope);

    if (autoReadScopes.length > 0) {
      for (const cap of contract.capabilities) {
        const matchingReadScopes = cap.requiredPermissions.filter((s) => autoReadScopes.includes(s));
        if (matchingReadScopes.length > 0) {
          const req = await this.security.requestPermission({
            subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
            targetSystemId: cleanSystemId,
            capabilityId: cap.capabilityId,
            requestedScopes: matchingReadScopes,
            justification: `Standard read-only session verification for connected device ${cleanName}`,
            requestedBy: 'sosc.device_session',
          });
          await this.security.approvePermissionRequest(
            req.requestId,
            'sosc.device_session',
            'Auto-approved low-sensitivity read scope on explicit device connection'
          );
        }
      }
    }

    this.eventBus.publish({
      source: 'discovery',
      type: 'device_discovered',
      severity: 'info',
      subjectId: cleanSystemId,
      summary: `Connected "${cleanName}" via ${transportKind} (${session.executionReadiness}).`,
      payload: { ...session },
    });

    const profile = this.eac.getDeviceOperationalProfile(cleanSystemId);
    return {
      system: this.registry.getSystem(cleanSystemId),
      connector: onboarded.connector,
      session,
      operations: profile?.operations ?? [],
    };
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
    const next: PlatformSettings = {
      ...this.settings,
      ...patch,
    };
    if (patch.connectivityPolicy) {
      const prev = this.settings.connectivityPolicy!;
      next.connectivityPolicy = {
        enabledTransports: {
          ...prev.enabledTransports,
          ...(patch.connectivityPolicy.enabledTransports ?? {}),
        },
        protocolPreferences: {
          ...prev.protocolPreferences,
          ...(patch.connectivityPolicy.protocolPreferences ?? {}),
        },
        discoveryPolicy: {
          ...prev.discoveryPolicy,
          ...(patch.connectivityPolicy.discoveryPolicy ?? {}),
        },
        routingPolicy: {
          ...prev.routingPolicy,
          ...(patch.connectivityPolicy.routingPolicy ?? {}),
        },
        hardwareIntegration: {
          ...prev.hardwareIntegration,
          ...(patch.connectivityPolicy.hardwareIntegration ?? {}),
        },
      };
    }
    if (patch.operationalPreferences) {
      const prev = this.settings.operationalPreferences!;
      next.operationalPreferences = {
        failureRecovery: {
          ...prev.failureRecovery,
          ...(patch.operationalPreferences.failureRecovery ?? {}),
        },
        notifications: {
          ...prev.notifications,
          ...(patch.operationalPreferences.notifications ?? {}),
        },
        resourceAllocation: {
          ...prev.resourceAllocation,
          ...(patch.operationalPreferences.resourceAllocation ?? {}),
        },
      };
    }
    this.settings = next;
    void this.storage.set('sosc_platform_settings', 'active', this.settings).catch(() => {});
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
      cab: this.brain.assessEnvironment(),
      secureElement: {
        physicalHardwareVerified: this.secureElement.getOverviewSnapshot().physicalHardwareVerified,
        readersCount: this.secureElement.listReaders().length,
        enrolledIdentities: this.secureElement.listIdentities().length,
      },
      upf: {
        registeredAdapters: this.upf.listAdapters().length,
        customProtocols: this.upf.getOverviewSnapshot().customSpecs.length,
        osiLayersCovered: 7,
      },
      udcr: {
        totalDevices: this.udcr.listDevices().length,
        ecosystemManufacturers: this.ecosystemRegistry.listReferences().length,
        verifiedPackages: this.ecosystemRegistry.listPackages().filter((p) => p.approvalStatus === 'verified_approved').length,
      },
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
      resources: this.arbitrator.listResources(),
      reservations: this.arbitrator.listReservations(true),
      handoffs: this.arbitrator.listHandoffs(),
      federationOwnership: this.arbitrator.listFederationOwnership(),
      leaseWaitQueue: this.arbitrator.listWaitQueue(true),
      contendedResources: this.arbitrator.getContendedResourceKeys(),
      coordinationEvents: this.coordinator.listCoordinationEvents(60),
      failoverPlans: this.coordinator.listFailoverPlans(),
      discoveryAdapters: DISCOVERY_ADAPTER_CATALOG,
      nativeAgentSpecs: NATIVE_AGENT_SPECIFICATIONS,
    };
  }

  getCabSnapshot() {
    return {
      architecture: 'SoSC Central Application Brain (CAB)',
      environment: this.brain.assessEnvironment(),
      recentDecisions: this.brain.listDecisions(50),
    };
  }

  getSdimSnapshot() {
    return {
      ...this.sdim.getOverviewSnapshot(),
      enrolledPeers: this.federation.listPeers().map((p) => ({
        nodeId: p.nodeId,
        displayName: p.manifest.payload.displayName,
        status: p.status,
        keyVersion: p.keyVersion ?? 1,
        assuranceTier: p.assuranceTier ?? p.manifest.payload.sdim?.assuranceTier ?? 'tier0_software',
        hardwareBacked: p.hardwareBacked ?? p.manifest.payload.sdim?.hardwareBacked ?? false,
        revoked: Boolean(p.revoked || p.status === 'revoked'),
        revokedReason: p.revokedReason ?? null,
        lastChallengeVerifiedAt: p.lastChallengeVerifiedAt ?? null,
        locators: p.locators ?? p.manifest.payload.sdim?.locators ?? [],
      })),
    };
  }

  getSaieSnapshot() {
    return this.saie.getOverviewSnapshot();
  }

  getEacSnapshot() {
    return this.eac.getOverviewSnapshot();
  }

  /**
   * Revokes a peer node across SDIM, PeerFederationManager, and ResourceArbitrator
   * (fail-closed rejection + immediate lease reclamation + security audit record).
   */
  async revokePeerAndReclaimLeases(
    targetNodeId: string,
    reason: string,
    actorId = 'operator.admin',
    scope: 'all_keys' | 'single_key_version' = 'all_keys',
    revokedKeyVersion?: number
  ) {
    const record = await this.sdim.issueRevocationRecord({
      targetNodeId,
      scope,
      revokedKeyVersion,
      reason,
    });
    const revokedPeer =
      scope === 'all_keys' ? await this.federation.revokePeer(targetNodeId, reason) : null;
    const reclaimedLeases =
      scope === 'all_keys'
        ? await this.arbitrator.reclaimLeasesForNode(
            targetNodeId,
            `SDIM credential revocation: ${reason}`
          )
        : [];
    if (scope === 'all_keys') {
      const peerSubjectId = `peer:${targetNodeId}`;
      if (this.security.getIdentity(peerSubjectId)) {
        await this.security.setTrustClassification(peerSubjectId, 'revoked', actorId, reason);
      }
      await this.operations.are.handleRevocationInterrupt({
        subjectId: targetNodeId,
        deviceId: targetNodeId,
        reason: `SDIM peer credential revocation: ${reason}`,
      });
    }
    await this.security.recordAudit({
      category: 'permission_revocation',
      actorId,
      targetSystemId: targetNodeId,
      action: 'sdim_peer_revoked',
      outcome: 'allowed',
      details: {
        revocationId: record.payload.revocationId,
        revocationEpoch: record.payload.revocationEpoch,
        scope,
        reclaimedLeaseCount: reclaimedLeases.length,
        reason,
      },
    });
    return {
      revocationRecord: record,
      revokedPeer,
      reclaimedLeaseIds: reclaimedLeases.map((l) => l.leaseId),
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
      sdim: this.sdim,
      saie: this.saie,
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

  /**
   * Coordinated hardware disconnect handler: marks the device disconnected in UDCR,
   * reclaims any active URAL leases and cancels queued waiters referencing the device or
   * its endpoints, and records an audit event so CAB intelligence stays accurate with
   * zero stale occupancy records or deadlocked waiters.
   */
  async handleDeviceDisconnect(
    deviceId: string,
    reason = 'Physical or network device disconnected',
    actorId = 'sosc.system'
  ) {
    const cleanId = deviceId.trim();
    const existing = this.udcr.getDevice(cleanId);
    const updatedDevice = await this.udcr.markDeviceDisconnected(cleanId, reason);

    const resourceTargets = new Set<string>([cleanId]);
    if (existing) {
      for (const pathway of existing.activeCommunicationPathways) {
        if (pathway.endpointUri) {
          resourceTargets.add(pathway.endpointUri);
          // Also match industrial:// equivalents when endpointUri is e.g. modbus_tcp://host:port
          if (!pathway.endpointUri.startsWith('industrial://') && pathway.endpointUri.includes('://')) {
            resourceTargets.add(`industrial://${pathway.endpointUri.replace('://', '/')}`);
          }
        }
      }
      if (existing.hardwareIdentifiers.ipAddress) {
        resourceTargets.add(existing.hardwareIdentifiers.ipAddress);
      }
    }

    const reclaimedLeaseIds = new Set<string>();
    const cancelledQueueIds = new Set<string>();
    for (const target of resourceTargets) {
      const outcome = await this.arbitrator.reclaimLeasesForResource(target, reason, {
        prefixMatch: true,
        cancelQueued: true,
      });
      for (const l of outcome.reclaimedLeases) reclaimedLeaseIds.add(l.leaseId);
      for (const q of outcome.cancelledQueueEntries) cancelledQueueIds.add(q.queueId);
    }

    const brokenTargetLockIds = await this.targetLocks.onDeviceDisconnected(cleanId, reason);
    const pausedRoutineOutcome = await this.operations.are.handleDeviceDisconnect(cleanId, reason);

    await this.security.recordAudit({
      category: 'orchestration',
      actorId,
      targetSystemId: cleanId,
      action: 'device_disconnect_reclamation',
      outcome: 'recorded',
      details: {
        deviceId: cleanId,
        reason,
        reclaimedLeases: Array.from(reclaimedLeaseIds),
        cancelledQueueEntries: Array.from(cancelledQueueIds),
        brokenTargetLockIds,
      },
    });

    return {
      deviceId: cleanId,
      device: updatedDevice,
      reclaimedLeaseCount: reclaimedLeaseIds.size,
      cancelledQueueCount: cancelledQueueIds.size,
      reclaimedLeaseIds: Array.from(reclaimedLeaseIds),
      cancelledQueueIds: Array.from(cancelledQueueIds),
      brokenTargetLockIds,
      pausedRoutineIds: pausedRoutineOutcome.pausedRoutineIds,
    };
  }

  getMultipathCapabilitiesSnapshot() {
    return inspectHostMultipathCapabilities();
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
export * from './connectors/adapters/device-session-connector.js';
export * from './registry/types.js';
export * from './registry/registry.js';
export * from './messaging/types.js';
export * from './messaging/transport.js';
export * from './messaging/osi-transports.js';
export * from './messaging/osi-stack.js';
export * from './messaging/bus.js';
export * from './messaging/multipath-bonding.js';
export * from './security/types.js';
export * from './security/engine.js';
export * from './orchestration/types.js';
export * from './orchestration/ai-provider.js';
export * from './orchestration/engine.js';
export * from './hybrid/types.js';
export * from './hybrid/coordinator.js';
export * from './hybrid/crdt-hlc-engine.js';
export * from './storage/storage.js';
export * from './udca/types.js';
export * from './udca/identity.js';
export * from './udca/negotiator.js';
export * from './udca/arbitrator.js';
export * from './udca/federation.js';
export * from './udca/coordination.js';
export * from './udca/conformance.js';
export * from './udca/distributed-extensions.js';
export * from './sdim/types.js';
export * from './sdim/key-provider.js';
export * from './sdim/engine.js';
export * from './saie/types.js';
export * from './saie/models.js';
export * from './saie/engine.js';
export * from './eac/types.js';
export * from './eac/engine.js';
export * from './brain/autonomy-types.js';
export * from './brain/autonomous-task-manager.js';
export * from './brain/bci.js';
export * from './brain/central-brain.js';
export * from './brain/event-bus.js';
export * from './brain/intelligence-supervisor.js';
export * from './brain/uia-contracts.js';
export * from './discovery/index.js';
export * from './windows/windows-host-agent.js';
export * from './upf/device-protocols.js';
export * from './upf/distributed-protocols.js';
export * from './upf/industrial-protocols.js';
export * from './upf/universal-catalogue.js';
export * from './upf/fabric.js';
export * from './dacp/protocol.js';
export * from './operations/index.js';
export * from './umade/index.js';
export * from './ubde/index.js';
export * from './intelligence/index.js';
export * from './coordination/index.js';
export * from './atlas/index.js';


